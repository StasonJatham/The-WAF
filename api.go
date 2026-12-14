package main

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

//go:embed assets/api.html
var apiDocs []byte

//go:embed assets/openapi.json
var openAPI []byte

const apiRoot = "/api/v1"

func isAPI(path string) bool {
	return path == "/openapi.json" || path == apiRoot || strings.HasPrefix(path, apiRoot+"/")
}

func apiJSON(out http.ResponseWriter, status int, v any) {
	out.Header().Set("Content-Type", "application/json")
	out.WriteHeader(status)
	json.NewEncoder(out).Encode(v)
}
func apiError(out http.ResponseWriter, status int, message string) {
	out.Header().Del("ETag")
	apiJSON(out, status, map[string]string{"error": message})
}
func method(out http.ResponseWriter, r *http.Request, allowed ...string) bool {
	if slices.Contains(allowed, r.Method) {
		return true
	}
	out.Header().Set("Allow", strings.Join(allowed, ", "))
	apiError(out, 405, "Method not allowed")
	return false
}
func apiBody(out http.ResponseWriter, r *http.Request, v any, size int64) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		apiError(out, 415, "Use application/json")
		return false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(out, r.Body, size))
	if err != nil {
		apiError(out, 413, "Request too large")
		return false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		apiError(out, 400, "Expected a JSON object")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.Decode(new(any)) != io.EOF {
		apiError(out, 400, "Invalid JSON, unknown field or incorrect type")
		return false
	}
	return true
}

func checkRevision(out http.ResponseWriter, r *http.Request, rev string) bool {
	tag := strconv.Quote(rev)
	if value := r.Header.Get("If-Match"); value != "" && value != "*" && value != tag {
		apiError(out, 412, "Revision changed. Read the resource again.")
		return false
	}
	out.Header().Set("ETag", tag)
	return true
}

func (w *WAF) api(out http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, apiRoot)
	switch {
	case path == "/openapi.json":
		if method(out, r, "GET") {
			out.Write(openAPI)
		}
	case path == "/lists" || strings.HasPrefix(path, "/lists/") || path == "/rules" || strings.HasPrefix(path, "/rules/") || path == "/policy" || path == "/policy/validate":
		w.apiRules(out, r, path)
	case path == "/settings" || path == "/settings/validate":
		w.apiSettings(out, r, path)
	case path == "/simulate":
		w.apiSimulate(out, r)
	case path == "/events" || path == "/clients" || strings.HasPrefix(path, "/clients/"):
		w.apiActivity(out, r, path)
	default:
		apiError(out, 404, "Unknown endpoint")
	}
}

func (w *WAF) apiActivity(out http.ResponseWriter, r *http.Request, path string) {
	ip := ""
	if strings.HasPrefix(path, "/clients/") {
		if !method(out, r, "DELETE") {
			return
		}
		ip = strings.TrimPrefix(path, "/clients/")
		if _, err := netip.ParseAddr(ip); err != nil {
			apiError(out, 400, "Expected a client IP")
			return
		}
	} else if !method(out, r, "GET") {
		return
	}
	e := w.editor
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		apiError(out, 503, "Editor is stopping")
		return
	}
	var rows []activityEvent
	if path == "/events" {
		rows = w.guard.logs.history.read()
	} else {
		rows = w.guard.activeClients(ip)
	}
	e.mu.RUnlock()
	if ip != "" {
		out.WriteHeader(204)
		return
	}
	apiJSON(out, 200, rows)
}

func (w *WAF) apiSettings(out http.ResponseWriter, r *http.Request, path string) {
	validate := path == "/settings/validate"
	if validate {
		if !method(out, r, "POST") {
			return
		}
	} else if !method(out, r, "GET", "PUT", "PATCH", "DELETE") {
		return
	}
	e := w.editor
	e.mu.RLock()
	cfg, rev := w.settings, e.settingsRevision
	e.mu.RUnlock()
	if !checkRevision(out, r, rev) {
		return
	}
	if r.Method != "GET" {
		input := settingsRequest{Base: rev}
		if r.Method != "DELETE" {
			if r.Method != "PUT" {
				input.Settings = cfg
				input.Settings.Token = ""
				input.Settings.EnvironmentToken = false
				// JSON decoding merges maps. Detach them so validation cannot edit live state.
				input.Settings.Disabled = slices.Clone(cfg.Disabled)
				input.Settings.Modes = maps.Clone(cfg.Modes)
				input.Settings.BlockPage = maps.Clone(cfg.BlockPage)
			}
			if !apiBody(out, r, &input.Settings, 128<<10) {
				return
			}
			if input.Settings.EnvironmentToken {
				apiError(out, 400, "EnvironmentToken is internal")
				return
			}
			switch r.URL.Query().Get("clearToken") {
			case "true":
				input.ClearToken = true
			case "", "false":
			default:
				apiError(out, 400, "clearToken must be true or false")
				return
			}
		}
		var status int
		var err error
		cfg, rev, status, err = w.applySettings(input, !validate, r.Method == "DELETE")
		if err != nil {
			apiError(out, status, err.Error())
			return
		}
		if validate {
			apiJSON(out, 200, true)
			return
		}
		out.Header().Set("ETag", strconv.Quote(rev))
	}
	out.Header().Set("X-Has-Log-Token", strconv.FormatBool(cfg.token() != ""))
	cfg.Token = ""
	cfg.EnvironmentToken = false
	apiJSON(out, 200, cfg)
}

func (w *WAF) apiSimulate(out http.ResponseWriter, r *http.Request) {
	if !method(out, r, "POST") {
		return
	}
	var in struct {
		Source, Method, URL, IP, Headers, Body, ResponseHeaders string
		ResponseStatus                                          int
		Repeat, Interval                                        int
		Settings                                                *protectionSettings
	}
	in.ResponseStatus = 200
	in.Method = "GET"
	in.IP = "192.0.2.1"
	in.Repeat = 1
	if !apiBody(out, r, &in, 16<<20) {
		return
	}
	if in.ResponseStatus < 200 || in.ResponseStatus > 599 {
		apiError(out, 422, "Use a response code from 200 to 599")
		return
	}
	if len(in.Source) > 4<<20 {
		apiError(out, 413, "Policy exceeds 4 MiB")
		return
	}
	e := w.editor
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		apiError(out, 503, "Editor is stopping")
		return
	}
	cfg := w.settings
	cfg.Token = ""
	cfg.EnvironmentToken = false
	if in.Settings != nil {
		cfg = *in.Settings
	}
	d := draft{Body: in.Body, ResponseStatus: in.ResponseStatus, ResponseHeaders: in.ResponseHeaders, Method: in.Method, IP: in.IP, URL: in.URL, Headers: in.Headers, Repeat: in.Repeat, Interval: in.Interval, Settings: &cfg}
	var result any
	var err error
	if in.Source == "" {
		result, err = d.simulate(w)
		e.mu.RUnlock()
	} else {
		e.mu.RUnlock()
		var candidate WAF
		defer candidate.Cleanup()
		if err = candidate.compile([]byte(in.Source)); err == nil {
			result, err = d.simulate(&candidate)
		}
	}
	if err != nil {
		apiError(out, 422, err.Error())
		return
	}
	apiJSON(out, 200, result)
}

type ruleRow struct {
	actionRule
	line int
	raw  string
}

// Old policies have no IDs. Use deterministic IDs, retaining the ID on edit.
func ruleRows(lines []string) []ruleRow {
	seen := map[string]bool{}
	rows := []ruleRow{}
	for i, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || s[0] == '#' {
			continue
		}
		a := actionRule{Expr: s, Action: "block"}
		if s[0] == '{' {
			a = actionRule{}
			json.Unmarshal([]byte(s), &a)
		}
		if a.ID != "" {
			seen[a.ID] = true
		}
		rows = append(rows, ruleRow{a, i, raw})
	}
	counts := map[string]int{}
	for i := range rows {
		row := &rows[i]
		if row.ID != "" {
			continue
		}
		key := revision(row.raw)[:24]
		for {
			counts[key]++
			id := key + "-" + strconv.Itoa(counts[key])
			if !seen[id] {
				row.ID = id
				break
			}
		}
	}
	return rows
}

func (w *WAF) apiRules(out http.ResponseWriter, r *http.Request, path string) {
	e := w.editor
	e.mu.RLock()
	base, rev := e.source, e.revision
	e.mu.RUnlock()
	if !checkRevision(out, r, rev) {
		return
	}
	var src string
	var result any
	status := 200
	if path == "/lists" || strings.HasPrefix(path, "/lists/") {
		src, result, status = editLists(out, r, path, base)
		if status == 0 {
			return
		}
	} else {
		switch path {
		case "/policy", "/policy/validate":
			if path == "/policy/validate" {
				if !method(out, r, "POST") {
					return
				}
			} else if !method(out, r, "GET", "PUT") {
				return
			}
			var body struct{ Source string }
			if r.Method == "GET" {
				body.Source = base
				apiJSON(out, 200, body)
				return
			}
			if !apiBody(out, r, &body, 16<<20) {
				return
			}
			src = body.Source
			result = body
		default:
			collection := path == "/rules"
			if collection {
				if !method(out, r, "GET", "POST") {
					return
				}
			} else if !method(out, r, "GET", "PUT", "PATCH", "DELETE") {
				return
			}
			lines := strings.Split(base, "\n")
			rows := ruleRows(lines)
			if collection && r.Method == "GET" {
				apiJSON(out, 200, rows)
				return
			}
			id := strings.TrimPrefix(path, "/rules/")
			index := len(rows)
			if !collection {
				index = slices.IndexFunc(rows, func(row ruleRow) bool { return row.ID == id })
				if index < 0 {
					apiError(out, 404, "Rule not found")
					return
				}
				if r.Method == "GET" {
					apiJSON(out, 200, rows[index])
					return
				}
			}
			// Pin the IDs of identical legacy entries before changing occurrence order.
			counts := map[string]int{}
			for _, row := range rows {
				counts[row.raw]++
			}
			for i, row := range rows {
				if counts[row.raw] > 1 {
					encoded, _ := json.Marshal(row.actionRule)
					rows[i].raw = string(encoded)
					lines[row.line] = string(encoded)
				}
			}
			if r.Method == "DELETE" {
				if len(rows) == 1 {
					apiError(out, 409, "Keep at least one rule. Disable the last rule to suspend it.")
					return
				}
				lines = slices.Delete(lines, rows[index].line, rows[index].line+1)
				status = 204
			} else {
				var a actionRule
				if r.Method == "PATCH" {
					a = rows[index].actionRule
				}
				if !apiBody(out, r, &a, 4<<20) {
					return
				}
				if a.ID != "" && (collection || a.ID != id) {
					apiError(out, 422, "ID is assigned by the server")
					return
				}
				if collection {
					id = rand.Text()
					status = 201
				}
				a.ID = id
				if err := a.validate(); err != nil {
					apiError(out, 422, err.Error())
					return
				}
				pos := index
				if raw := r.URL.Query().Get("position"); raw != "" {
					n, err := strconv.Atoi(raw)
					if err != nil || n < 1 || n > len(rows)+1 || (!collection && n > len(rows)) {
						apiError(out, 422, "Invalid one-based position")
						return
					}
					pos = n - 1
				}
				encoded, _ := json.Marshal(a)
				if collection {
					line := rows[len(rows)-1].line + 1
					lines = slices.Insert(lines, line, "")
					rows = append(rows, ruleRow{line: line})
				}
				// Move rule contents while leaving comment and blank lines in place.
				for i := index; i != pos; {
					step := 1
					if i > pos {
						step = -1
					}
					lines[rows[i].line] = rows[i+step].raw
					i += step
				}
				lines[rows[pos].line] = string(encoded)
				result = a
			}
			src = strings.Join(lines, "\n")
		}
	}
	if len(src) > 4<<20 {
		apiError(out, 413, "Policy exceeds 4 MiB")
		return
	}
	var candidate WAF
	defer candidate.Cleanup()
	if err := candidate.compile([]byte(src)); err != nil {
		apiError(out, 422, err.Error())
		return
	}
	if path == "/policy/validate" {
		apiJSON(out, 200, true)
		return
	}
	next := revision(src)
	if err := w.save(draft{Base: base, Source: src, Revision: next}, &candidate); err != nil {
		apiError(out, 409, err.Error())
		return
	}
	out.Header().Set("ETag", strconv.Quote(next))
	if status == 204 {
		out.WriteHeader(status)
		return
	}
	if status == 201 && path == "/lists" {
		out.Header().Set("Location", apiRoot+"/lists/"+result.(ruleList).Name)
	} else if status == 201 {
		out.Header().Set("Location", apiRoot+"/rules/"+result.(actionRule).ID)
	}
	apiJSON(out, status, result)
}
