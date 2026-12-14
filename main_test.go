package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestRules(t *testing.T) {
	r := httptest.NewRequest("GET", "/Demo?a=1&a=2", nil)
	r.Host = "Example.org:8080"
	r.RemoteAddr = "[::1]:1234"
	r.Header.Add("X-Test", "first")
	r.Header.Add("X-Test", "last")
	for rule, want := range map[string]int{
		`(http.request.uri.path matches r"^/D[a-z]+$" and http.request.method in {"GET" "POST"})`:                     1,
		`http.request.uri.path strict wildcard "/demo*"`:                                                              0,
		`http.request.uri.path wildcard "/demo*"`:                                                                     1,
		`ip.src in {::1 192.0.2.0/24} and not ssl`:                                                                    1,
		`any(http.request.headers["x-test"][*] eq "last")`:                                                            1,
		`any(http.request.headers["missing"][*] eq "last")`:                                                           0,
		`all(http.request.uri.args["a"][*] in {"1" "2"})`:                                                             1,
		`lower(http.request.uri.path) eq "/demo" and upper(http.host) eq "EXAMPLE.ORG"`:                               1,
		`starts_with(http.request.uri.path, "/D") and ends_with(http.host, ".org") and len(http.host) eq 11`:          1,
		`http.request.uri.query eq "a=1&a=2" and http.request.scheme eq "http"`:                                       1,
		`raw.http.request.uri eq "/Demo?a=1&a=2" and http.request.full_uri eq "http://Example.org:8080/Demo?a=1&a=2"`: 1,
	} {
		var w WAF
		if err := w.compile([]byte(rule)); err != nil {
			t.Errorf("%s: %v", rule, err)
			continue
		}
		if got := w.match(r); got != want {
			t.Errorf("%s got %d want %d", rule, got, want)
		}
		w.Cleanup()
	}
	for _, bad := range []string{"# empty", `cf.bot_management.score lt 30`, `http.host matches "["`} {
		var w WAF
		if w.compile([]byte(bad)) == nil {
			w.Cleanup()
			t.Errorf("accepted %q", bad)
		}
	}
}

func BenchmarkAllow(b *testing.B) {
	r := httptest.NewRequest("GET", "/index.html", nil)
	r.Header.Set("User-Agent", "benchmark")
	r.Header.Set("Accept", "text/html")
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
	for _, name := range []string{"baseline", "regex", "demo"} {
		b.Run(name, func(b *testing.B) {
			w := WAF{File: "rules.txt"}
			var err error
			var handler caddyhttp.Handler = next
			if name != "baseline" {
				if name == "demo" {
					err = w.Provision(caddy.Context{})
				} else {
					err = w.compile([]byte(`http.request.uri.path matches r"^/fobidden(/.*)?$"`))
				}
				if err != nil {
					b.Fatal(err)
				}
				defer w.Cleanup()
				handler = caddyhttp.HandlerFunc(func(out http.ResponseWriter, r *http.Request) error { return w.ServeHTTP(out, r, next) })
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := handler.ServeHTTP(nil, r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestURI(t *testing.T) {
	r := httptest.NewRequest("GET", "/a//%2e%2e/%64emo%2f?q=a+b&q=%20", nil)
	var w WAF
	if err := w.compile([]byte(`http.request.uri.path eq "/demo%2F" and raw.http.request.uri.path eq "/a//%2e%2e/%64emo%2f" and http.request.uri.args["q"][0] eq "a+b" and http.request.uri.args["q"][1] eq "%20"`)); err != nil {
		t.Fatal(err)
	}
	defer w.Cleanup()
	if w.match(r) != 1 {
		t.Fatal("URI field mismatch")
	}
}

func BenchmarkLargePolicy(b *testing.B) {
	var src strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&src, "http.request.uri.path eq \"/item/%d\"\n", i)
	}
	var w WAF
	if err := w.compile([]byte(src.String())); err != nil {
		b.Fatal(err)
	}
	defer w.Cleanup()
	for _, tc := range []struct {
		name, path string
		want       int
	}{{"first", "/item/0", 1}, {"last", "/item/4999", 5000}, {"miss", "/other", 0}} {
		b.Run(tc.name, func(b *testing.B) {
			r := httptest.NewRequest("GET", tc.path, nil)
			b.ReportAllocs()
			for b.Loop() {
				if got := w.match(r); got != tc.want {
					b.Fatalf("got %d", got)
				}
			}
		})
	}
}

func TestEmbedPage(t *testing.T) {
	page, err := embedPage("")
	if err != nil || strings.Count(string(page), "<iframe ") != 20 || strings.Count(string(page), "autoplay muted loop playsinline controls") != 20 {
		t.Fatal("missing default embeds", err)
	}
	for _, bad := range []string{"dQw4w9WgXcQ", "//example.org", "https://example.org,", "javascript:alert(1)", "https://user@example.com", "https:///empty", "http://example.org"} {
		if _, err := embedPage(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	const target = "https://example.org/embed?a=1&b=2#part"
	const video = "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"
	page, err = embedPage(target + ", " + video + ", " + target)
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	src := "src=\"https://example.org/embed?a=1&amp;b=2#part\""
	middle := strings.Index(html, "src=\""+video+"\"")
	if strings.Contains(html, "srcdoc=") || strings.Count(html, src) != 2 || strings.Index(html, src) >= middle || strings.LastIndex(html, src) <= middle {
		t.Fatal("mixed target order or escaping")
	}
}

func BenchmarkHostPolicy(b *testing.B) {
	var src strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&src, "http.host eq \"host%d.example.org\"\n", i)
	}
	var w WAF
	if err := w.compile([]byte(src.String())); err != nil {
		b.Fatal(err)
	}
	defer w.Cleanup()
	r := httptest.NewRequest("GET", "http://host4999.example.org/", nil)
	b.ReportAllocs()
	for b.Loop() {
		if w.match(r) != 5000 {
			b.Fatal("wrong host match")
		}
	}
}
