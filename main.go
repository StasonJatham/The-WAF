package main

/*
#cgo LDFLAGS: -lwaf -ldl -lm -lpthread
#include <stdint.h>
void *waf_new(void*, size_t, void*, size_t, uint64_t*, char*);
int waf_check(void*, void*, size_t, int);
void waf_free(void*);
*/
import "C"

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"golang.org/x/net/http/httpguts"
	"math/bits"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() { caddycmd.Main() }

//go:embed assets/logo.svg
var logo []byte

type WAF struct {
	File         string `json:"file"`
	editor       *editor
	guard        *protection
	actions      map[int]actionRule
	settings     protectionSettings
	settingsFile string
	page         []byte
	handle       unsafe.Pointer
	mask         uint64
	geo          geoTable
}

func init() {
	caddy.RegisterModule(WAF{})
	httpcaddyfile.RegisterDirective("waf", func(h httpcaddyfile.Helper) ([]httpcaddyfile.ConfigValue, error) {
		h.Next()
		var w WAF
		if !h.AllArgs(&w.File) || h.NextBlock(0) {
			return nil, h.ArgErr()
		}
		return h.NewRoute(nil, &w), nil
	})
}

func (WAF) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf", New: func() caddy.Module { return new(WAF) }}
}

func (w *WAF) Provision(caddy.Context) error {
	data, err := os.ReadFile(w.File)
	if err != nil {
		return err
	}
	if err := w.compile(data); err != nil {
		return err
	}
	if err := w.configure(); err != nil {
		w.Cleanup()
		return err
	}
	if key := os.Getenv("WAF_UI_SECRET"); key != "" {
		if err := w.startEditor(key, string(data)); err != nil {
			w.Cleanup()
			return err
		}
	}
	return nil
}

// Skip quoted expression literals when checking indexed HTTP field names.
var mapKey = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|http\.request\.(headers|cookies)\s*\[\s*("(?:[^"\\]|\\.)*")\s*\]`)

func validateKeys(data []byte) error {
	if !bytes.Contains(data, []byte("http.request.headers")) && !bytes.Contains(data, []byte("http.request.cookies")) {
		return nil
	}
	line := 0
	for raw := range bytes.SplitSeq(data, []byte("\n")) {
		line++
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("#")) || !bytes.Contains(raw, []byte("[")) {
			continue
		}
		for _, m := range mapKey.FindAllSubmatch(raw, -1) {
			if m[1] == nil {
				continue
			}
			name, err := strconv.Unquote(string(m[2]))
			if err != nil || !httpguts.ValidHeaderFieldName(name) {
				return fmt.Errorf("waf: line %d: Enter a valid %s name without spaces.", line, strings.TrimSuffix(string(m[1]), "s"))
			}
			if string(m[1]) == "headers" && name != strings.ToLower(name) {
				return fmt.Errorf("waf: line %d: Header names must be lowercase in expressions.", line)
			}
		}
	}
	return nil
}

func (w *WAF) compile(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("empty rules file")
	}
	data, err := w.parseActions(data)
	if err != nil {
		return err
	}
	if err := validateKeys(data); err != nil {
		return err
	}
	flags := make([]byte, bytes.Count(data, []byte("\n"))+2)
	for id, a := range w.actions {
		if a.Disabled {
			flags[id] = 1
		}
	}
	var msg [4096]C.char
	var mask C.uint64_t
	w.handle = C.waf_new(unsafe.Pointer(&data[0]), C.size_t(len(data)), unsafe.Pointer(&flags[0]), C.size_t(len(flags)), &mask, &msg[0])
	if w.handle == nil {
		return fmt.Errorf("waf: %s", C.GoString(&msg[0]))
	}
	w.mask = uint64(mask)
	if w.mask&geoMask != 0 {
		w.geo, err = loadGeo()
		if err != nil {
			w.Cleanup()
			return err
		}
	}
	return nil
}

func (w *WAF) Cleanup() error {
	if e := w.editor; e != nil {
		e.server.Close()
		e.mu.Lock()
		defer e.mu.Unlock()
		e.closed = true
	}
	if p := w.guard; p != nil {
		if p.scope != nil {
			p.scope.Cleanup()
		}
		if p.standardScope != nil {
			p.standardScope.Cleanup()
		}
		if p.logs != nil && p.logs.cancel != nil {
			p.logs.cancel()
			<-p.logs.done
		}
		w.guard = nil
	}
	if w.handle != nil {
		C.waf_free(w.handle)
		w.handle = nil
	}
	return nil
}

type buffer []byte

func (b *buffer) number(n int) { *b = binary.LittleEndian.AppendUint32(*b, uint32(n)) }
func (b *buffer) str(s string) { b.number(len(s)); *b = append(*b, s...) }
func (b *buffer) pairs(m map[string][]string, headers bool) {
	b.number(len(m))
	for k, vs := range m {
		b.str(k)
		if headers {
			key := (*b)[len(*b)-len(k):]
			for i, c := range key {
				if c >= 'A' && c <= 'Z' {
					key[i] = c + 32
				}
			}
		}
		b.number(len(vs))
		for _, v := range vs {
			b.str(v)
		}
	}
}

// Preserve escaped reserved bytes. Clean separators and dot segments only for matching.
func normalize(r *http.Request) string {
	raw, _, _ := strings.Cut(r.RequestURI, "?")
	if !strings.HasPrefix(raw, "/") {
		raw = r.URL.EscapedPath()
	}
	raw = strings.ReplaceAll(raw, "\\", "/")
	if strings.Contains(raw, "%") {
		const hex = "0123456789ABCDEF"
		var out strings.Builder
		out.Grow(len(raw))
		// net/http has validated the percent escapes in the path.
		for i := 0; i < len(raw); i++ {
			if raw[i] != '%' || i+2 >= len(raw) {
				out.WriteByte(raw[i])
				continue
			}
			hi, lo := hexDigit(raw[i+1]), hexDigit(raw[i+2])
			if hi < 0 || lo < 0 {
				out.WriteByte('%')
				continue
			}
			c := byte(hi*16 + lo)
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
				out.WriteByte(c)
			} else {
				out.WriteByte('%')
				out.WriteByte(hex[hi])
				out.WriteByte(hex[lo])
			}
			i += 2
		}
		raw = out.String()
	}
	clean := path.Clean(raw)
	if clean != "/" && (strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, "/.") || strings.HasSuffix(raw, "/..")) {
		clean += "/"
	}
	return clean
}

var pool = sync.Pool{New: func() any { b := make(buffer, 0, 512); return &b }}

func (w *WAF) match(r *http.Request) int {
	return w.matchIP(r, "")
}
func (w *WAF) matchIP(r *http.Request, ip string) int {
	b := w.encode(r, ip, time.Time{})
	if b == nil {
		return -1
	}
	defer b.release()
	return w.nextMatch(b, 0)
}
func (w *WAF) encode(r *http.Request, ip string, now time.Time) *buffer {
	b := pool.Get().(*buffer)
	*b = (*b)[:0]
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	var normalized, uri string
	if w.mask&((1<<1)|(1<<3)|(1<<9)|(1<<19)) != 0 {
		normalized = normalize(r)
		if w.mask&((1<<3)|(1<<9)) != 0 {
			uri = normalized
			if r.URL.ForceQuery || r.URL.RawQuery != "" {
				uri += "?" + r.URL.RawQuery
			}
		}
	}
	for mask := w.mask & ((1 << 19) - 1); mask != 0; mask &= mask - 1 {
		switch bits.TrailingZeros64(mask) {
		case 0:
			b.str(r.Method)
		case 1:
			b.str(normalized)
		case 2, 16:
			b.str(r.URL.RawQuery)
		case 3:
			b.str(uri)
		case 4:
			host := r.Host
			if strings.Contains(host, ":") {
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				} else {
					host = strings.Trim(host, "[]")
				}
			}
			b.str(strings.ToLower(host))
		case 5:
			b.str(r.UserAgent())
		case 6:
			b.str(r.Referer())
		case 7:
			b.str(strings.Join(r.Header.Values("Cookie"), "; "))
		case 8:
			b.str(scheme)
		case 9:
			b.str(scheme + "://" + r.Host + uri)
		case 10:
			if r.ProtoMajor >= 2 {
				b.str(strings.TrimSuffix(r.Proto, ".0"))
			} else {
				b.str(r.Proto)
			}
		case 11:
			if ip == "" {
				ip, _, _ = net.SplitHostPort(r.RemoteAddr)
				if ip == "" {
					ip = r.RemoteAddr
				}
			}
			b.str(ip)
		case 12:
			if r.TLS != nil {
				b.number(1)
			} else {
				b.number(0)
			}
		case 13:
			b.pairs(r.Header, true)
		case 14:
			b.args(r.URL.RawQuery)
		case 15:
			b.str(r.URL.EscapedPath())
		case 17:
			b.str(r.RequestURI)
		case 18:
			cookies := make(map[string][]string)
			for _, c := range r.Cookies() {
				cookies[c.Name] = append(cookies[c.Name], c.Value)
			}
			b.pairs(cookies, false)
		}
	}
	if w.mask>>19 != 0 && w.extra(b, r, ip, now, normalized, scheme) != nil {
		b.release()
		return nil
	}
	return b
}
func (w *WAF) nextMatch(b *buffer, after int) int {
	return int(C.waf_check(w.handle, unsafe.Pointer(unsafe.SliceData(*b)), C.size_t(len(*b)), C.int(after)))
}
func (b *buffer) release() {
	if cap(*b) <= 65536 {
		pool.Put(b)
	}
}

func (w *WAF) ServeHTTP(out http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	e := w.editor
	if e != nil {
		e.mu.RLock()
	}
	var now time.Time
	if w.guard != nil && (w.guard.clients != nil || len(w.actions) > 0) {
		now = time.Now()
	}
	d := w.decide(r, w.guard, now)
	page := w.page
	var revision string
	guard := w.guard
	if e != nil && len(d.watch) != 0 {
		revision = e.revision
	}
	if e != nil {
		e.mu.RUnlock()
	}
	if d.retry > 0 {
		out.Header().Set("Retry-After", strconv.Itoa(d.retry))
		out.Header().Set("Cache-Control", "no-store")
	}
	switch d.status {
	case 0:
		if len(d.watch) == 0 {
			return next.ServeHTTP(out, r)
		}
		recorder := caddyhttp.NewResponseRecorder(out, nil, nil)
		err := next.ServeHTTP(recorder, r)
		if err == nil {
			if e != nil {
				e.mu.RLock()
				defer e.mu.RUnlock()
			}
			if guard == w.guard && (e == nil || !e.closed && revision == e.revision) {
				status := recorder.Status()
				if status == 0 {
					status = 200
				}
				w.countResponse(d.watch, guard, r, time.Now(), status, recorder.Header())
			}
		}
		return err
	case 429:
		http.Error(out, "Too many requests", 429)
	case 403:
		out.Header().Set("Content-Type", "text/html; charset=utf-8")
		out.Header().Set("Cache-Control", "no-store")
		out.WriteHeader(http.StatusForbidden)
		if r.Method != "HEAD" {
			_, err := out.Write(page)
			return err
		}
	default:
		http.Error(out, "Request evaluation failed", http.StatusBadRequest)
	}
	return nil
}
