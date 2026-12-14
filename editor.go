package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"fmt"
	"golang.org/x/net/http/httpguts"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed assets/editor.html
var editorHTML []byte

var editorPage = bytes.Replace(editorHTML, []byte("<!-- logo -->"), logo, 1)

type editor struct {
	server           http.Server
	mu               sync.RWMutex
	writer           sync.Mutex
	closed           bool
	source           string
	revision         string
	settingsRevision string
	key              [32]byte
}

func revision(source string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(source))) }

func (w *WAF) startEditor(secret, source string) error {
	listener, err := net.Listen("tcp", ":9090")
	if err != nil {
		return err
	}
	e := &editor{settingsRevision: rand.Text(), source: source, revision: revision(source), key: sha256.Sum256([]byte(secret))}
	w.editor = e
	e.server = http.Server{Handler: http.HandlerFunc(w.edit), ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		if err := e.server.Serve(listener); err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "rule editor:", err)
		}
	}()
	return nil
}

type draft struct {
	Body, ResponseHeaders string
	ResponseStatus        int
	Revision              string
	Source                string
	Base                  string
	Method                string
	URL                   string
	IP                    string
	Headers               string
	Settings              *protectionSettings
	Repeat, Interval      int
}

// Construct a synthetic request only. Never contact the supplied URL.
func (d draft) simulate(policy *WAF) (any, error) {
	if d.ResponseStatus == 0 {
		d.ResponseStatus = 200
	}
	if d.ResponseStatus < 200 || d.ResponseStatus > 599 || len(d.Body) > inspectBytes+1 {
		return nil, fmt.Errorf("Use a response code from 200 to 599 and at most 131073 body bytes")
	}
	var response http.Header
	if d.ResponseHeaders != "" {
		response = http.Header{}
	}
	var body io.Reader
	if d.Body != "" {
		body = strings.NewReader(d.Body)
	}
	r, err := http.NewRequest(d.Method, d.URL, body)
	if err != nil || r.Host == "" || r.URL.User != nil || r.URL.Fragment != "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		return 0, fmt.Errorf("enter an HTTP or HTTPS URL with a host")
	}
	if net.ParseIP(d.IP) == nil {
		return 0, fmt.Errorf("enter a valid client IP address")
	}
	r.RemoteAddr = net.JoinHostPort(d.IP, "1234")
	r.RequestURI = r.URL.RequestURI()
	if r.URL.Scheme == "https" {
		r.TLS = &tls.ConnectionState{}
	}
	for _, item := range []struct {
		text   string
		target http.Header
	}{{d.Headers, r.Header}, {d.ResponseHeaders, response}} {
		for line := range strings.SplitSeq(item.text, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok || !httpguts.ValidHeaderFieldName(strings.TrimSpace(name)) || !httpguts.ValidHeaderFieldValue(value) {
				return 0, fmt.Errorf("use Name: value for each header")
			}
			item.target.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	if d.Settings != nil {
		if d.Repeat < 1 || d.Repeat > 100 || d.Interval < 0 || d.Interval > 3600 {
			return nil, fmt.Errorf("Use 1–100 requests and 0–3600 seconds between requests")
		}
		var preview WAF
		defer preview.Cleanup()
		if err := preview.configureSettings(*d.Settings, false); err != nil {
			return nil, err
		}
		results := make([]map[string]any, 0, d.Repeat)
		now := time.Now()
		for i := 0; i < d.Repeat; i++ {
			preview.guard.trace = []string{}
			if r.GetBody != nil {
				r.Body, _ = r.GetBody()
			}
			decision := policy.decide(r, preview.guard, now)
			if decision.status == 0 && len(decision.watch) > 0 {
				policy.countResponse(decision.watch, preview.guard, r, now, d.ResponseStatus, response)
			}
			results = append(results, map[string]any{"status": decision.status, "reason": decision.reason, "retry": decision.retry, "rule": decision.rule, "trace": preview.guard.trace})
			now = now.Add(time.Duration(d.Interval) * time.Second)
		}
		return results, nil
	}
	n := policy.match(r)
	if n < 0 {
		return 0, fmt.Errorf("could not evaluate request")
	}
	return n, nil
}

func (w *WAF) edit(out http.ResponseWriter, r *http.Request) {
	out.Header().Set("Cache-Control", "no-store")
	out.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Method == "GET" && r.URL.Path == "/docs" {
		out.Header().Set("Content-Type", "text/html; charset=utf-8")
		out.Write(apiDocs)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		out.Header().Set("Content-Type", "text/html; charset=utf-8")
		out.Write(editorPage)
		return
	}
	e := w.editor
	got := sha256.Sum256([]byte(r.Header.Get("X-WAF-Key")))
	if subtle.ConstantTimeCompare(got[:], e.key[:]) != 1 {
		if isAPI(r.URL.Path) {
			apiError(out, 401, "Incorrect editor key")
		} else {
			http.Error(out, "Incorrect editor key", 401)
		}
		return
	}
	out.Header().Set("Content-Type", "application/json")
	if isAPI(r.URL.Path) {
		w.api(out, r)
		return
	}
	enc := json.NewEncoder(out)
	if r.URL.Path == "/events" || r.URL.Path == "/clients" || r.URL.Path == "/unblock" {
		w.activity(out, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/protection") {
		w.editProtection(out, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/rules" {
		e.mu.RLock()
		out.Header().Set("X-Policy-Revision", e.revision)
		source := e.source
		e.mu.RUnlock()
		enc.Encode(source)
		return
	}
	if r.Method != "POST" || (r.URL.Path != "/validate" && r.URL.Path != "/save" && r.URL.Path != "/test") {
		http.NotFound(out, r)
		return
	}
	var d draft
	if err := json.NewDecoder(http.MaxBytesReader(out, r.Body, 16<<20)).Decode(&d); err != nil || len(d.Source) > 4<<20 {
		http.Error(out, "Invalid input or policy exceeds 4 MiB", 400)
		return
	}
	if r.URL.Path == "/test" && d.Revision != "" {
		e.mu.RLock()
		if e.closed || d.Revision != e.revision || d.Source != "" {
			e.mu.RUnlock()
			http.Error(out, "Rules changed. Reload the editor before testing.", 409)
			return
		}
		n, err := d.simulate(w)
		e.mu.RUnlock()
		if err != nil {
			http.Error(out, err.Error(), 422)
			return
		}
		enc.Encode(n)
		return
	}
	var candidate WAF
	if err := candidate.compile([]byte(d.Source)); err != nil {
		http.Error(out, err.Error(), 422)
		return
	}
	defer candidate.Cleanup()
	var match any = 0
	switch r.URL.Path {
	case "/test":
		n, err := d.simulate(&candidate)
		if err != nil {
			http.Error(out, err.Error(), 422)
			return
		}
		match = n
	case "/save":
		d.Revision = revision(d.Source)
		if err := w.save(d, &candidate); err != nil {
			http.Error(out, err.Error(), 409)
			return
		}
		out.Header().Set("X-Policy-Revision", d.Revision)
	}
	enc.Encode(match)
}

// Serialize writers separately so disk I/O never holds up proxy requests.
func (w *WAF) save(d draft, candidate *WAF) error {
	e := w.editor
	e.writer.Lock()
	defer e.writer.Unlock()
	current, err := os.ReadFile(w.File)
	if err != nil {
		return err
	}
	if d.Base != e.source || string(current) != e.source {
		return fmt.Errorf("Rules changed. Reload the editor for other saves or restart the container for external file edits.")
	}
	tmp, err := stageFile(w.File, d.Source)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("Editor is stopping")
	}
	if err = os.Rename(tmp, w.File); err != nil {
		return err
	}
	w.handle, candidate.handle = candidate.handle, w.handle
	w.mask = candidate.mask
	w.geo = candidate.geo
	w.actions = candidate.actions
	if w.guard != nil {
		w.guard.custom = actionStore{}
	}
	e.source = d.Source
	e.revision = d.Revision
	return nil
}

func stageFile(path, data string) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".rules-*")
	if err != nil {
		return "", err
	}

	if _, err = f.WriteString(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
