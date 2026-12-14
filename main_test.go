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
	t.Setenv("BLOCK_PAGE", "fobidden")
	t.Setenv("BLOCK_TARGETS", "")
	page, err := renderBlockPage()
	if err != nil || strings.Count(string(page), "<iframe ") != 20 || strings.Count(string(page), "autoplay muted loop playsinline controls") != 20 {
		t.Fatal("missing default embeds", err)
	}
	for _, bad := range []string{"dQw4w9WgXcQ", "//example.org", "https://example.org,", "javascript:alert(1)", "https://user@example.com", "https:///empty", "http://example.org"} {
		t.Setenv("BLOCK_TARGETS", bad)
		if _, err := renderBlockPage(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	const target = "https://example.org/embed?a=1&b=2#part"
	const video = "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"
	t.Setenv("BLOCK_TARGETS", target+", "+video+", "+target)
	page, err = renderBlockPage()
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

func TestBlockSettings(t *testing.T) {
	t.Setenv("BLOCK_TITLE", "Stop <script>")
	t.Setenv("BLOCK_TAB_TITLE", "Demo tab")
	t.Setenv("BLOCK_TEXT", "Try A & B")
	t.Setenv("BLOCK_SHOW_LOGO", "false")
	t.Setenv("BLOCK_BACKGROUND", "#123abc")
	t.Setenv("BLOCK_LINK_URL", "https://example.org/help")
	t.Setenv("BLOCK_LINK_TEXT", "Get help")
	t.Setenv("BLOCK_TARGETS", "https://example.org/demo.mp4")
	t.Setenv("BLOCK_TARGET_LABELS", "Test clip")
	t.Setenv("BLOCK_AUTOPLAY", "false")
	t.Setenv("BLOCK_LOOP", "false")
	t.Setenv("BLOCK_GAP", "0")
	for _, mode := range []string{"default", "fobidden"} {
		t.Setenv("BLOCK_PAGE", mode)
		b, err := renderBlockPage()
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, part := range []string{"<title>Demo tab</title>", "Stop &lt;script&gt;", "Try A &amp; B", "#123abc", "https://example.org/help", "Get help"} {
			if !strings.Contains(s, part) {
				t.Errorf("%s missing %s", mode, part)
			}
		}
		if strings.Contains(s, "<svg") || strings.Contains(s, "ZgotmplZ") {
			t.Fatal("unexpected output", s)
		}
		if mode == "fobidden" && (!strings.Contains(s, "Test clip") || strings.Contains(s, "autoplay") || !strings.Contains(s, "gap:0px") || !strings.Contains(s, "muted playsinline controls")) {
			t.Fatal(s)
		}
	}
	for key, value := range map[string]string{"BLOCK_GAP": "-1", "BLOCK_TILE_WIDTH": "0", "BLOCK_BACKGROUND": "red;", "BLOCK_SHOW_LINKS": "maybe", "BLOCK_LINK_URL": "javascript:x", "BLOCK_TARGET_LABELS": "a,b"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := renderBlockPage(); err == nil {
				t.Fatal("accepted invalid option")
			}
		})
	}
}

func TestWebsiteFrames(t *testing.T) {
	t.Setenv("BLOCK_PAGE", "fobidden")
	t.Setenv("BLOCK_FRAME_MODE", "iframe")
	t.Setenv("BLOCK_TARGETS", "https://example.org/docs?first=1&last=2#details,https://example.org/demo.mp4")
	t.Setenv("BLOCK_SHOW_LINKS", "false")
	page, err := renderBlockPage()
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)
	if strings.Count(s, "<iframe ") != 2 || strings.Contains(s, "srcdoc=") || strings.Contains(s, "<a ") || !strings.Contains(s, `src="https://example.org/docs?first=1&amp;last=2#details"`) || !strings.Contains(s, `src="https://example.org/demo.mp4"`) {
		t.Fatal(s)
	}
	t.Setenv("BLOCK_FRAME_MODE", "unknown")
	if _, err := renderBlockPage(); err == nil {
		t.Fatal("invalid mode accepted")
	}
}
