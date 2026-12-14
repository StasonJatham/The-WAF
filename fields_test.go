package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func geoFixture(t testing.TB) {
	f := t.TempDir() + "/geo.csv"
	if err := os.WriteFile(f, []byte("192.0.2.0/24,DE,EU,64501,Berlin,Berlin,true\n192.0.2.16/28,US,NA,64502,Albany,NY,false\n2001:db8::/32,DE,EU,64501,Bonn,NRW,true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAF_GEO_FILE", f)
}
func compiled(t testing.TB, expr string) *WAF {
	t.Helper()
	var w WAF
	if err := w.compile([]byte(expr)); err != nil {
		t.Fatalf("%s: %v", expr, err)
	}
	t.Cleanup(func() { w.Cleanup() })
	return &w
}
func TestExtendedFields(t *testing.T) {
	geoFixture(t)
	r := httptest.NewRequest("POST", "/shop/item.PDF?ref=%2541&size=L", strings.NewReader(`{"cart":{"count":3},"name":"Bag"}`))
	r.Header.Set("Accept-Language", "en, de;q=0.8")
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	r.Header.Set("X-Tag", "IEFiYyA=")
	r.Header.Set("Cookie", "mode=dark")
	for _, expr := range []string{
		`http.request.uri.path.extension eq "PDF" and raw.http.request.uri.path.extension eq "PDF"`,
		`any(http.request.accepted_languages[*] eq "de") and has_value(http.request.headers.names, "x-tag")`,
		`has_key(http.request.headers, "x-tag") and has_key(http.request.cookies, "mode") and not has_key(http.request.uri.args, "none")`,
		`has_value(http.request.uri.args.names, "size") and any(http.request.uri.args.values[*] eq "L")`,
		`any(raw.http.request.uri.args["ref"][*] eq "%2541") and url_decode(http.request.uri.args["ref"][0], "r") eq "A"`,
		`any(lower(http.request.headers["x-tag"][*])[*] eq "iefiyya=")`,
		`any(starts_with(http.request.uri.args["ref"][*], "%"))`,
		`http.request.body.mime eq "application/json" and http.request.body.size gt 12 and not http.request.body.truncated`,
		`lookup_json_integer(http.request.body.raw, "/cart/count") eq 3 and lookup_json_string(http.request.body.raw, "name") eq "Bag"`,
		`trim(decode_base64(http.request.headers["x-tag"][0])) eq "Abc"`,
		`substring(http.request.uri.path, 1, 5) eq "shop" and substring(http.request.uri.path, -3) eq "PDF"`,
		`concat(http.request.method, "-ok") eq "POST-ok"`,
		`any(split(http.request.uri.path, "/")[*] eq "shop")`,
		`coalesce(http.request.headers["missing"][0], "empty") eq "empty"`,
		`ip.src.country eq "DE" and ip.src.continent eq "EU" and ip.src.asnum eq 64501 and ip.src.city eq "Berlin" and ip.src.region eq "Berlin" and ip.src.is_in_european_union and waf.geo.found`,
		`cidr(ip.src, 24) eq 192.0.2.0`,
		`http.request.timestamp.sec gt 0 and http.request.timestamp.msec gt 0 and waf.utc.hour lt 24 and waf.utc.weekday le 6 and waf.utc.minute lt 60`,
		`#@list {"Name":"office","Type":"ip","Values":["192.0.2.0/24"]}
ip.src in $office`,
	} {
		t.Run(expr, func(t *testing.T) {
			w := compiled(t, expr)
			if id := w.matchIP(r, "192.0.2.1"); id != 1 {
				t.Errorf("%s matched %d", expr, id)
			}
		})
	}
	if compiled(t, `cidr6(ip.src, 32) eq 2001:db8:: and ip.src.country eq "DE"`).matchIP(r, "2001:db8::1") != 1 {
		t.Fatal("IPv6")
	}
	if compiled(t, `ip.src.country eq "US"`).matchIP(r, "192.0.2.17") != 1 {
		t.Fatal("longest prefix")
	}
	w := compiled(t, `waf.utc.date eq "2026-03-02" and waf.utc.time eq "09:05" and waf.utc.weekday eq 1`)
	b := w.encode(r, "", time.Date(2026, 3, 2, 9, 5, 0, 0, time.UTC))
	defer b.release()
	if w.nextMatch(b, 0) != 1 {
		t.Fatal("schedule")
	}
}
func TestBodyReplay(t *testing.T) {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	writer.WriteField("item", "hat")
	file, _ := writer.CreateFormFile("photo", "bag.jpg")
	file.Write([]byte("sample"))
	writer.Close()
	for _, tc := range []struct{ body, media, expr string }{
		{"item=hat&item=bag", "application/x-www-form-urlencoded", `any(http.request.body.form["item"][*] eq "bag") and has_value(http.request.body.form.names, "item")`},
		{buf.String(), writer.FormDataContentType(), `any(http.request.body.multipart.filenames[*] eq "bag.jpg") and any(http.request.body.multipart["item"][*] eq "hat") and has_value(http.request.body.multipart.content_types, "application/octet-stream")`},
		{strings.Repeat("x", inspectBytes+512), "text/plain", `http.request.body.truncated and len(http.request.body.raw) eq 131072`},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(tc.body))
		r.ContentLength = -1
		r.Header.Set("Content-Type", tc.media)
		if compiled(t, tc.expr).match(r) != 1 {
			t.Fatal(tc.expr)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != tc.body {
			t.Fatalf("body changed %v", err)
		}
	}
}
func TestDormantFilters(t *testing.T) {
	t.Setenv("WAF_GEO_FILE", "")
	w := compiled(t, `{"Disabled":true,"Action":"block","Expr":"http.request.body.raw contains \"ok\" and ip.src.country eq \"DE\""}
http.request.method eq "GET"`)
	r := httptest.NewRequest("GET", "/", strings.NewReader("ok"))
	before := r.Body
	if w.mask != 1 || w.match(r) != 2 || before != r.Body || w.geo != nil {
		t.Fatal("inactive filter used")
	}
}
func TestClientCertificate(t *testing.T) {
	w := compiled(t, `ssl and cf.tls_version eq "TLS1.3" and cf.tls_client_auth.cert_presented and cf.tls_client_auth.cert_verified and len(cf.tls_client_auth.cert_fingerprint_sha256) eq 64 and len(cf.tls_cipher) gt 0`)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		w.ServeHTTP(out, r, caddyhttp.HandlerFunc(func(out http.ResponseWriter, r *http.Request) error { out.WriteHeader(204); return nil }))
	}))
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	res, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatal("missing certificate matched")
	}
	roots := x509.NewCertPool()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	mtls := httptest.NewUnstartedServer(server.Config.Handler)
	mtls.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	mtls.StartTLS()
	defer mtls.Close()
	c := mtls.Client()
	c.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{cert}
	res, err = c.Get(mtls.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("mTLS %d", res.StatusCode)
	}
}
func BenchmarkFilters(b *testing.B) {
	geoFixture(b)
	for name, expr := range map[string]string{
		"base":     `http.request.uri.path eq "/cart"`,
		"metadata": `http.request.body.mime eq "application/json" and http.request.body.size gt 0`,
		"keys":     `has_key(http.request.headers, "content-type")`,
		"geo":      `ip.src.country eq "DE"`,
		"json":     `lookup_json_integer(http.request.body.raw, "count") eq 3`,
		"schedule": `waf.utc.hour lt 24`,
		"decode":   `url_decode(http.request.uri.query, "r") eq "q=A"`,
		"tls":      `cf.tls_version eq "TLS1.3"`,
		"lists": `#@list {"Name":"office","Type":"ip","Values":["192.0.2.0/24"]}
ip.src in $office`,
	} {
		b.Run(name, func(b *testing.B) {
			w := compiled(b, expr)
			r := httptest.NewRequest("POST", "/cart?q=%2541", nil)
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
			r.Header.Set("Content-Type", "application/json")
			data := []byte(`{"count":3}`)
			r.ContentLength = int64(len(data))
			var reader bytes.Reader
			body := io.NopCloser(&reader)
			b.ReportAllocs()
			for b.Loop() {
				reader.Reset(data)
				r.Body = body
				if w.matchIP(r, "192.0.2.1") != 1 {
					b.Fatal(name)
				}
			}
		})
	}
}

func TestInvalidFilters(t *testing.T) {
	for _, s := range []string{
		`waf.utc.hour eq 24`, `waf.utc.weekday eq 7`, `waf.utc.date eq "2026-02-31"`,
		`cidr(ip.src, 33) eq 192.0.2.0`, `url_decode(http.request.uri.path, "unknown") eq "/"`,
		`has_key(http.request.headers, "Bad Key")`, `ip.src in $absent`,
		`#@list {"Name":"office","Type":"ip","Values":["192.0.2.9/24"]}
ip.src in $office`,
		`#@list {"Name":"sites","Type":"hostname","Values":["bad..host"]}
http.host in $sites`,
		`#@list {"Name":"countries","Type":"country","Values":["us","US"]}
ip.src in $countries`,
	} {
		var w WAF
		if err := w.compile([]byte(s)); err == nil {
			w.Cleanup()
			t.Error("accepted", s)
		}
	}
	compiled(t, `http.user_agent eq "waf.utc.hour eq 40 $fake"`)
}
func BenchmarkResponseRate(b *testing.B) {
	w := compiled(b, `{"Action":"rate","Quiet":true,"Expr":"http.request.uri.path eq \"/cart\"","Limit":10000000,"Period":60,"Duration":15,"Max":15,"By":"ip","Exceed":"429","ResponseCodes":"401"}`)
	if err := w.configure(); err != nil {
		b.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/cart", nil)
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		d := w.decide(r, w.guard, now)
		if len(d.watch) != 1 {
			b.Fatal(d)
		}
		w.countResponse(d.watch, w.guard, r, now, 401, nil)
	}
}
