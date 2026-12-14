package main

import (
	"net/http/httptest"
	"testing"
	"time"
)

// Representative mixed policy: body handling and network I/O are excluded.
func BenchmarkStorefront(b *testing.B) {
	const policy = `{"Action":"log","Expr":"http.request.uri.path eq \"/orders\""}
{"Action":"block","Expr":"http.request.uri.path eq \"/orders\" and any(http.request.cookies[\"Account\"][*] eq \"paused\")"}
{"Action":"block","Expr":"http.request.method eq \"POST\" and http.request.uri.path eq \"/checkout\" and any(http.request.headers[\"x-store\"][*] eq \"closed\")"}
{"Action":"rate","By":"ip","Limit":3,"Period":60,"Duration":60,"Max":300,"Exceed":"429","Expr":"http.request.method eq \"POST\" and http.request.uri.path eq \"/login\""}
http.request.uri.path matches r"^/staff(/.*)?$"
http.request.uri.path eq "/orders" and http.request.method in {"DELETE" "PUT"}`
	var w WAF
	defer w.Cleanup()
	if err := w.compile([]byte(policy)); err != nil {
		b.Fatal(err)
	}
	cfg := environmentSettings()
	cfg.Mode = "block"
	if err := w.configureSettings(cfg, false); err != nil {
		b.Fatal(err)
	}
	b.Run("catalog", func(b *testing.B) {
		r := httptest.NewRequest("GET", "/catalog", nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("User-Agent", "storefront")
		b.ReportAllocs()
		for b.Loop() {
			if d := w.decide(r, w.guard, time.Now()); d.status != 0 {
				b.Fatal(d)
			}
		}
	})
	b.Run("debugger", func(b *testing.B) {
		d := draft{Method: "GET", URL: "https://shop.test/orders", IP: "192.0.2.1", Headers: "Cookie: Account=paused", Settings: &cfg, Repeat: 1}
		b.ReportAllocs()
		for b.Loop() {
			if _, err := d.simulate(&w); err != nil {
				b.Fatal(err)
			}
		}
	})
}
