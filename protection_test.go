package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func testPolicy(t *testing.T) *WAF {
	t.Helper()
	w := &WAF{File: "rules.txt"}
	if err := w.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Cleanup() })
	return w
}

func request(t *testing.T, w *WAF, target, forwarded string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = "192.0.2.1:8080"
	r.Header.Set("X-Forwarded-For", forwarded)
	r.Header.Set("Cookie", "private=secret")
	out := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(out http.ResponseWriter, r *http.Request) error {
		if r.RequestURI != target {
			t.Fatal("URI changed")
		}
		out.WriteHeader(200)
		return nil
	})
	if err := w.ServeHTTP(out, r, next); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStandard(t *testing.T) {
	for _, mode := range []string{"off", "monitor", "block"} {
		t.Setenv("WAF_STANDARD", mode)
		w := testPolicy(t)
		for _, target := range []string{"/", "/docs/intro.html", "/users/o%27connor", "/files/a%252Fb", "/search?q=select+an+option", "/.well-known/security.txt", "/docs/.environment", "/api?next=https%3A%2F%2Fexample.org"} {
			if got := request(t, w, target, "").Code; got != 200 {
				t.Errorf("%s %s: %d", mode, target, got)
			}
		}
		for _, target := range []string{"/folder/%252e%252e/file", "/folder/%25252e%25252e/file", "/.git/config", "/ETC/shadow", "/search?q=%3Cscript%3E", "/index?q=union+select+", "/file%00"} {
			want := 200
			if mode == "block" {
				want = 403
			}
			if got := request(t, w, target, "").Code; got != want {
				t.Errorf("%s %s: got %d want %d", mode, target, got, want)
			}
		}
	}
}

func TestScopedStandard(t *testing.T) {
	t.Setenv("WAF_STANDARD", "block")
	t.Setenv("WAF_STANDARD_RULE", `not starts_with(http.request.uri.path, "/docs/")`)
	w := testPolicy(t)
	if request(t, w, "/docs/page?q=%3Cscript%3E", "").Code != 200 || request(t, w, "/page?q=%3Cscript%3E", "").Code != 403 {
		t.Fatal("standard scope")
	}
}

func TestScopedLimit(t *testing.T) {
	t.Setenv("WAF_RATE_RULE", `http.request.uri.path eq "/form"`)
	t.Setenv("WAF_RATE_PER_MINUTE", "1")
	w := testPolicy(t)
	if request(t, w, "/form", "203.0.113.1").Code != 200 {
		t.Fatal("first")
	}
	limited := request(t, w, "/form", "203.0.113.2")
	if limited.Code != 429 || limited.Header().Get("Retry-After") == "" {
		t.Fatal("untrusted header changed client")
	}
	if request(t, w, "/other", "").Code != 200 {
		t.Fatal("scope")
	}
	t.Setenv("WAF_TRUSTED_PROXIES", "192.0.2.1/32")
	w = testPolicy(t)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if request(t, w, "/form", ip).Code != 200 {
			t.Fatal("client isolation")
		}
		if request(t, w, "/form", "198.51.100.1, "+ip+", 192.0.2.1").Code != 429 {
			t.Fatal("proxy chain")
		}
	}
}

func TestOffenders(t *testing.T) {
	t.Setenv("WAF_GRAY_AFTER", "2")
	t.Setenv("WAF_BLACK_AFTER", "4")
	p := testPolicy(t).guard
	now := time.Now()
	for _, tc := range []struct {
		at            int
		strike        bool
		status, retry int
	}{
		{0, true, 403, 0}, {1, true, 403, 30}, {2, false, 429, 29}, {31, true, 403, 60},
		{32, true, 429, 59}, {91, true, 403, 3600}, {92, false, 403, 3599}, {3691, false, 0, 0}, {3692, true, 403, 0},
	} {
		d := decision{}
		if tc.strike {
			d.status = 403
		}
		got := p.apply("client", now.Add(time.Duration(tc.at)*time.Second), false, d)
		if got.status != tc.status || got.retry != tc.retry {
			t.Fatalf("at %d: %+v", tc.at, got)
		}
	}
}

func TestCollector(t *testing.T) {
	received := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong headers")
		}
		b, _ := io.ReadAll(r.Body)
		received <- b
	}))
	defer server.Close()
	original := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = original }()
	t.Setenv("WAF_LOG_ENDPOINT", server.URL)
	t.Setenv("WAF_LOG_TOKEN", "test-token")
	w := testPolicy(t)
	request(t, w, "/fobidden?token=secret", "")
	select {
	case line := <-received:
		var event map[string]any
		if json.Unmarshal(line, &event) != nil || event["status"] != float64(403) || event["reason"] != "rule" || strings.Contains(string(line), "secret") {
			t.Fatalf("bad event %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing log")
	}
}

func TestBadSettings(t *testing.T) {
	for k, v := range map[string]string{"WAF_RATE_PER_MINUTE": "-1", "WAF_RATE_RULE": "invalid", "WAF_LOG_ENDPOINT": "http://example.org", "WAF_STANDARD": "enforce", "WAF_TRUSTED_PROXIES": "0.0.0.0/0", "WAF_GRAY_AFTER": "invalid"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			w := new(WAF)
			defer w.Cleanup()
			if w.configure() == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}

func TestCollectorShutdown(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(stopped)
	}))
	defer server.Close()
	original := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = original }()
	t.Setenv("WAF_LOG_ENDPOINT", server.URL)
	w := testPolicy(t)
	request(t, w, "/fobidden", "")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("collector was not contacted")
	}
	w.Cleanup()
	select {
	case <-stopped:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("delivery still running after cleanup")
	}
}
