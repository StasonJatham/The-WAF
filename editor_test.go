package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestEditor(t *testing.T) {
	const base = "http.request.method eq \"POST\"\n"
	file := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(file, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	w := WAF{File: file, editor: &editor{source: base, key: sha256.Sum256([]byte("test"))}}
	if err := w.compile([]byte(base)); err != nil {
		t.Fatal(err)
	}
	defer w.Cleanup()
	call := func(path, key string, d draft, want int) string {
		t.Helper()
		buf, _ := json.Marshal(d)
		req := httptest.NewRequest("POST", path, bytes.NewReader(buf))
		req.Header.Set("X-WAF-Key", key)
		out := httptest.NewRecorder()
		w.edit(out, req)
		if out.Code != want {
			t.Fatalf("%s: %d %s", path, out.Code, out.Body)
		}
		return out.Body.String()
	}
	d := draft{Source: base + "http.request.uri.path eq \"/new\"\n", Base: base, URL: "https://example.com/new", Method: "GET", IP: "192.0.2.1"}
	call("/save", "", d, 401)
	call("/save", "test", draft{Source: "unknown eq 42", Base: base}, 422)
	if call("/test", "test", d, 200) != "2\n" {
		t.Fatal("wrong draft match")
	}
	r := httptest.NewRequest("GET", "/new", nil)
	if w.match(r) != 0 {
		t.Fatal("draft became active")
	}
	call("/save", "test", d, 200)
	call("/save", "test", d, 409)
	active := d
	active.Source = ""
	active.Revision = revision(d.Source)
	if call("/test", "test", active, 200) != "2\n" {
		t.Fatal("wrong live match")
	}
	active.Revision = revision(base)
	call("/test", "test", active, 409)
	data, err := os.ReadFile(file)
	if err != nil || string(data) != d.Source || w.match(r) != 2 {
		t.Fatal("save failed")
	}
}

func TestPathIndexOrder(t *testing.T) {
	var w WAF
	if err := w.compile([]byte(`http.request.uri.path matches "^/one"
http.request.uri.path eq "/one"
http.request.uri.path eq "/two"
{"Action":"log","Expr":"http.request.uri.path eq \"/two\""}
http.request.uri.path contains "two"
(http.request.uri.path eq "/three" and http.request.method eq "POST")`)); err != nil {
		t.Fatal(err)
	}
	defer w.Cleanup()
	for path, want := range map[string]int{"/one": 1, "/two": 3, "/two-more": 5, "/three": 0} {
		if got := w.match(httptest.NewRequest("GET", path, nil)); got != want {
			t.Errorf("%s matched rule %d, want %d", path, got, want)
		}
	}
}

func TestExactOrder(t *testing.T) {
	for _, extra := range []string{"", "\nhttp.request.uri.path matches \"^/later\""} {
		var w WAF
		if err := w.compile([]byte(`http.host eq "example.org"
http.request.uri.path eq "/hit"
http.request.method eq "GET"
http.user_agent eq "test"` + extra)); err != nil {
			t.Fatal(err)
		}
		defer w.Cleanup()
		for path, want := range map[string]int{"http://example.org/hit": 1, "http://other.org/hit": 2, "http://other.org/miss": 3} {
			if got := w.match(httptest.NewRequest("GET", path, nil)); got != want {
				t.Errorf("%s matched rule %d, want %d", path, got, want)
			}
		}
	}
}

// Exercise live Rust handle replacement and settings swaps while readers are active.
func TestConcurrentEdits(t *testing.T) {
	const base = `http.request.uri.path eq "/private"`
	file := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(file, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	w := &WAF{File: file, editor: &editor{source: base, key: sha256.Sum256([]byte("test")), revision: revision(base)}}
	defer w.Cleanup()
	if err := w.compile([]byte(base)); err != nil {
		t.Fatal(err)
	}
	if err := w.configure(); err != nil {
		t.Fatal(err)
	}
	next := caddyhttp.HandlerFunc(func(out http.ResponseWriter, _ *http.Request) error { out.WriteHeader(200); return nil })
	var readers sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		readers.Go(func() {
			r := httptest.NewRequest("GET", "/catalog", nil)
			for {
				select {
				case <-stop:
					return
				default:
				}
				out := httptest.NewRecorder()
				if err := w.ServeHTTP(out, r, next); err != nil || out.Code != 200 {
					t.Errorf("catalog status %d, err %v", out.Code, err)
					return
				}
			}
		})
	}
	defer func() { close(stop); readers.Wait() }()
	for i := range 20 {
		path, body := "/api/v1/policy", map[string]string{"Source": base}
		if i%2 == 0 {
			body["Source"] = `http.request.method eq "POST"`
		}
		if i%4 == 3 {
			path, body = "/api/v1/settings", map[string]string{"Mode": "monitor"}
		}
		data, _ := json.Marshal(body)
		method := "PUT"
		if path == "/api/v1/settings" {
			method = "PATCH"
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("X-WAF-Key", "test")
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		w.edit(out, req)
		if out.Code != 200 {
			t.Fatal(out.Code, out.Body.String())
		}
	}
}
