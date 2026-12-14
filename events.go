package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// Local JSON lines are authoritative. A stalled collector cannot stall requests.
type events struct {
	history *history
	*slog.Logger
	queue   chan []byte
	cancel  context.CancelFunc
	done    chan struct{}
	dropped atomic.Uint64
}

func newEvents(endpoint, token string, live bool) (*events, error) {
	if endpoint != "" {
		u, err := httpsURL(endpoint)
		if err != nil || u.Fragment != "" || u.Port() == "0" {
			return nil, errors.New("WAF_LOG_ENDPOINT must be an HTTPS URL without credentials or fragment")
		}
	}
	// Draft validation and the debugger never emit or retain events.
	if !live {
		return nil, nil
	}
	e := &events{history: new(history)}
	var dst io.Writer = os.Stderr
	if endpoint != "" {
		e.queue = make(chan []byte, 512)
		e.done = make(chan struct{})
		dst = io.MultiWriter(dst, e)
		client := &http.Client{Transport: http.DefaultTransport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		ctx, cancel := context.WithCancel(context.Background())
		e.cancel = cancel
		go e.send(ctx, client, endpoint, token)
	}
	e.Logger = slog.New(slog.NewJSONHandler(dst, nil))
	return e, nil
}

func (e *events) Write(b []byte) (int, error) {
	select {
	case e.queue <- bytes.Clone(b):
	default:
		e.dropped.Add(1)
	}
	return len(b), nil
}

func (e *events) send(ctx context.Context, client *http.Client, endpoint, token string) {
	defer close(e.done)
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-e.queue:
			req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(line))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				resp, err := client.Do(req)
				if err == nil {
					io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					resp.Body.Close()
					if resp.StatusCode/100 == 2 {
						continue
					}
				}
			}
			e.dropped.Add(1)
		}
	}
}

func (e *events) record(ip, method string, d decision) {
	if e == nil {
		return
	}
	e.history.add(activityEvent{time.Now(), ip, method, d.reason, d.name, d.rule, d.status, d.retry})
	action := "block"
	if d.status == 0 {
		action = "monitor"
		if d.rule > 0 {
			action = d.reason
		}
	}
	attrs := []any{"action", action, "client_ip", ip, "method", method, "reason", d.reason}
	if d.name != "" {
		attrs = append(attrs, "rule_name", d.name)
	}
	if d.status != 0 {
		attrs = append(attrs, "status", d.status)
	}
	if d.rule > 0 {
		attrs = append(attrs, "rule", d.rule)
	}
	if d.retry > 0 {
		attrs = append(attrs, "retry_after", d.retry)
	}
	if n := e.dropped.Swap(0); n != 0 {
		attrs = append(attrs, "delivery_failures", n)
	}
	e.Info("waf.request", attrs...)
}
