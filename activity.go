package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"time"
)

type activityEvent struct {
	Time                     time.Time
	IP, Method, Reason, Name string
	Rule, Status, Retry      int
}
type history struct {
	mu    sync.Mutex
	items [500]activityEvent
	count int
}

func (h *history) add(item activityEvent) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.items[h.count%len(h.items)] = item
	h.count++
	h.mu.Unlock()
}
func (h *history) read() []activityEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	rows := make([]activityEvent, min(len(h.items), h.count))
	for i := range rows {
		rows[i] = h.items[(h.count-i-1)%len(h.items)]
	}
	return rows
}

func (w *WAF) activity(out http.ResponseWriter, r *http.Request) {
	var release struct{ IP string }
	if r.URL.Path == "/unblock" && r.Method == "POST" {
		if decodeSettings(http.MaxBytesReader(out, r.Body, 1024), &release) != nil || release.IP == "" {
			http.Error(out, "Choose a client", 400)
			return
		}
	} else if r.Method != "GET" || r.URL.Path == "/unblock" {
		http.NotFound(out, r)
		return
	}
	w.editor.mu.RLock()
	p := w.guard
	if p == nil {
		w.editor.mu.RUnlock()
		http.Error(out, "Unavailable", 503)
		return
	}
	var rows []activityEvent
	if r.URL.Path == "/events" {
		rows = p.logs.history.read()
	} else {
		rows = p.activeClients(release.IP)
	}
	w.editor.mu.RUnlock()
	json.NewEncoder(out).Encode(rows)
}
func (p *protection) activeClients(release string) []activityEvent {
	now := time.Now()
	rows := []activityEvent{}
	p.mu.Lock()
	if release != "" {
		if e := p.clients[release]; e != nil {
			delete(p.clients, release)
			p.recent.Remove(e)
		}
	}
	for _, e := range p.clients {
		c := e.Value.(*client)
		if !c.until.After(now) {
			continue
		}
		reason := "graylist"
		if p.black > 0 && c.strikes >= p.black {
			reason = "blacklist"
		}
		rows = append(rows, activityEvent{Time: c.until, IP: c.ip, Reason: reason})
	}
	for key, e := range p.custom.entries {
		c := e.Value.(*penalty)
		if release != "" && c.ip == release {
			delete(p.custom.entries, key)
			p.custom.recent.Remove(e)
			continue
		}
		if c.until.After(now) {
			rows = append(rows, activityEvent{Time: c.until, IP: c.ip, Reason: c.reason, Rule: c.rule})
		}
	}
	p.mu.Unlock()
	slices.SortFunc(rows, func(a, b activityEvent) int { return a.Time.Compare(b.Time) })
	return rows
}
