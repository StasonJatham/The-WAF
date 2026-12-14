package main

import (
	"container/list"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type protection struct {
	mode                 string
	trusted              []netip.Prefix
	limit, gray, black   int
	scope, standardScope *WAF
	mu                   sync.Mutex
	clients              map[string]*list.Element
	recent               list.List
	logs                 *events
}

type client struct {
	ip                        string
	window, lastStrike, until time.Time
	requests, strikes         int
}

type decision struct {
	status, rule, retry int
	reason              string
}

func (w *WAF) configure() error {
	p := &protection{mode: setting("WAF_STANDARD", "monitor")}
	w.guard = p
	if p.mode != "off" && p.mode != "monitor" && p.mode != "block" {
		return fmt.Errorf("WAF_STANDARD must be off, monitor or block")
	}
	for key, dst := range map[string]*int{"WAF_RATE_PER_MINUTE": &p.limit, "WAF_GRAY_AFTER": &p.gray, "WAF_BLACK_AFTER": &p.black} {
		n, err := strconv.Atoi(setting(key, "0"))
		if err != nil || n < 0 || n > 10000000 {
			return fmt.Errorf("%s must be an integer from 0 to 10000000", key)
		}
		*dst = n
	}
	if p.black > 0 && p.gray >= p.black {
		return fmt.Errorf("WAF_BLACK_AFTER must exceed WAF_GRAY_AFTER")
	}
	if p.gray+p.black+p.limit > 0 {
		p.clients = make(map[string]*list.Element)
	}
	for key, target := range map[string]**WAF{"WAF_RATE_RULE": &p.scope, "WAF_STANDARD_RULE": &p.standardScope} {
		rule := setting(key, "")
		if rule == "" {
			continue
		}
		if key == "WAF_RATE_RULE" && p.limit == 0 {
			return fmt.Errorf("WAF_RATE_RULE requires a positive WAF_RATE_PER_MINUTE")
		}
		if strings.ContainsAny(rule, "\r\n") {
			return fmt.Errorf("%s requires one expression", key)
		}
		policy := new(WAF)
		if err := policy.compile([]byte(rule)); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		*target = policy
	}
	for s := range strings.SplitSeq(setting("WAF_TRUSTED_PROXIES", ""), ",") {
		if s == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || prefix.Bits() == 0 {
			return fmt.Errorf("WAF_TRUSTED_PROXIES requires explicit proxy CIDRs")
		}
		p.trusted = append(p.trusted, prefix)
	}
	var err error
	p.logs, err = newEvents()
	return err
}

func (p *protection) trusts(ip netip.Addr) bool {
	for _, prefix := range p.trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *protection) identity(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if len(p.trusted) == 0 {
		return peer
	}
	ip, err := netip.ParseAddr(peer)
	if err != nil || !p.trusts(ip) {
		return peer
	}
	// Walk from the known peer toward the client, stopping at the first untrusted hop.
	values := r.Header.Values("X-Forwarded-For")
	for i := len(values) - 1; i >= 0; i-- {
		rest := values[i]
		for {
			j := strings.LastIndexByte(rest, ',')
			ip, err = netip.ParseAddr(strings.TrimSpace(rest[j+1:]))
			if err != nil {
				return peer
			}
			ip = ip.Unmap()
			if !p.trusts(ip) {
				return ip.String()
			}
			if j < 0 {
				break
			}
			rest = rest[:j]
		}
	}
	return peer
}

func matchesScope(scope *WAF, r *http.Request, ip string) int {
	if scope == nil {
		return 1
	}
	return scope.matchIP(r, ip)
}

func (p *protection) evaluate(r *http.Request, ip string, d decision) decision {
	if d.status == 0 && p.mode != "off" {
		switch hit := matchesScope(p.standardScope, r, ip); {
		case hit < 0:
			d = decision{status: 400, reason: "evaluation_error"}
		case hit > 0:
			d.reason = standard(r)
			if p.mode == "block" && d.reason != "" && d.reason != "inspection_limit" {
				d.status = 403
			}
		}
	}
	if p.clients != nil {
		hit := 0
		if p.limit > 0 {
			hit = matchesScope(p.scope, r, ip)
		}
		if hit < 0 {
			d = decision{status: 400, reason: "evaluation_error"}
		}
		d = p.apply(ip, time.Now(), hit > 0, d)
	}
	if d.reason != "" {
		if ip == "" {
			ip = p.identity(r)
		}
		p.logs.record(ip, r.Method, d)
	}
	return d
}

// One short critical section per decision. Never hold the lock during matching or IO.
func (p *protection) apply(ip string, now time.Time, count bool, d decision) decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.clients[ip]
	if e == nil {
		if !count && (d.status != 403 || p.gray+p.black == 0) {
			return d
		}
		if len(p.clients) >= 65536 {
			old := p.recent.Back()
			delete(p.clients, old.Value.(*client).ip)
			p.recent.Remove(old)
		}
		e = p.recent.PushFront(&client{ip: ip})
		p.clients[ip] = e
	} else {
		p.recent.MoveToFront(e)
	}
	c := e.Value.(*client)
	if now.Before(c.until) {
		retry := int((c.until.Sub(now) + time.Second - 1) / time.Second)
		if p.black > 0 && c.strikes >= p.black {
			return decision{status: 403, reason: "blacklist", retry: retry}
		}
		return decision{status: 429, reason: "graylist", retry: retry}
	}
	if count {
		if now.Sub(c.window) >= time.Minute {
			c.window = now
			c.requests = 0
		}
		if c.requests >= p.limit && d.status == 0 {
			d = decision{status: 429, reason: "rate_limit", retry: 60 - int(now.Sub(c.window)/time.Second)}
		} else if c.requests < p.limit {
			c.requests++
		}
	}
	if (d.status == 403 || d.status == 429) && p.gray+p.black > 0 {
		if now.Sub(c.lastStrike) >= time.Hour {
			c.strikes = 0
		}
		c.lastStrike = now
		c.strikes++
		if p.black > 0 && c.strikes >= p.black {
			c.until = now.Add(time.Hour)
		} else if p.gray > 0 && c.strikes >= p.gray {
			c.until = now.Add(min(time.Hour, 30*time.Second<<min(7, c.strikes-p.gray)))
		}
		if c.until.After(now) {
			d.retry = max(d.retry, int(c.until.Sub(now)/time.Second))
		}
	}
	return d
}
