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
	trace                              []string
	custom                             actionStore
	modes                              map[string]string
	mode                               string
	disabled                           map[string]bool
	trusted                            []netip.Prefix
	limit, gray, black                 int
	graySeconds, grayCap, blackSeconds int
	scope, standardScope               *WAF
	mu                                 sync.Mutex
	clients                            map[string]*list.Element
	recent                             list.List
	logs                               *events
}

type client struct {
	ip                        string
	window, lastStrike, until time.Time
	requests, strikes         int
}

type decision struct {
	watch               []int
	name                string
	status, rule, retry int
	reason              string
}

func (w *WAF) configureSettings(cfg protectionSettings, live bool) error {
	p := &protection{mode: cfg.Mode, disabled: map[string]bool{}}
	w.guard = p
	for _, name := range cfg.Disabled {
		switch name {
		case "traversal", "script_markup", "sql_union", "sensitive_file", "null_byte":
			if p.disabled[name] {
				return fmt.Errorf("Duplicate standard check")
			}
			p.disabled[name] = true
		default:
			return fmt.Errorf("Unknown standard check")
		}
	}

	p.modes = cfg.Modes
	for k, v := range p.modes {
		switch k {
		case "traversal", "script_markup", "sql_union", "sensitive_file", "null_byte":
		default:
			return fmt.Errorf("Unknown managed check")
		}
		if v != "monitor" && v != "block" && v != "off" {
			return fmt.Errorf("Invalid managed action")
		}
		p.disabled[k] = v == "off"
	}
	if p.mode == "off" {
		for _, k := range []string{"traversal", "script_markup", "sql_union", "sensitive_file", "null_byte"} {
			p.disabled[k] = p.modes[k] == "" || p.modes[k] == "off"
		}
	}
	if p.mode != "off" && p.mode != "monitor" && p.mode != "block" {
		return fmt.Errorf("WAF_STANDARD must be off, monitor or block")
	}
	for _, item := range []struct {
		key, value string
		dst        *int
	}{
		{"Requests per minute", cfg.Limit, &p.limit}, {"Graylist threshold", cfg.Gray, &p.gray}, {"Blacklist threshold", cfg.Black, &p.black},
	} {
		key, dst := item.key, item.dst
		n, err := strconv.Atoi(item.value)
		if err != nil || n < 0 || n > 10000000 {
			return fmt.Errorf("%s must be an integer from 0 to 10000000", key)
		}
		*dst = n
	}
	for _, item := range []struct {
		key, value string
		dst        *int
	}{
		{"Initial graylist duration", cfg.GraySeconds, &p.graySeconds},
		{"Graylist maximum", cfg.GrayCap, &p.grayCap},
		{"Blacklist duration", cfg.BlackSeconds, &p.blackSeconds},
	} {
		seconds, err := strconv.Atoi(item.value)
		if err != nil || seconds < 1 || seconds > 3600 {
			return fmt.Errorf("%s must be between 1 and 3600 seconds", item.key)
		}
		*item.dst = seconds
	}
	if p.graySeconds > p.grayCap {
		return fmt.Errorf("Graylist maximum must be at least the initial duration")
	}
	if p.black > 0 && p.gray >= p.black {
		return fmt.Errorf("Blacklist threshold must exceed the graylist threshold")
	}
	if p.gray+p.black+p.limit > 0 {
		p.clients = make(map[string]*list.Element)
	}
	for _, item := range []struct {
		key, rule string
		target    **WAF
	}{
		{"Rate limit", cfg.RateRule, &p.scope}, {"Standard checks", cfg.StandardRule, &p.standardScope},
	} {
		key, rule, target := item.key, strings.TrimSpace(item.rule), item.target
		if rule == "" {
			continue
		}
		if target == &p.scope && p.limit == 0 {
			return fmt.Errorf("Set requests per minute above zero or clear the rate condition")
		}
		if strings.ContainsAny(rule, "\r\n") {
			return fmt.Errorf("%s requires one expression", key)
		}
		policy := new(WAF)
		if strings.HasPrefix(rule, "{") {
			return fmt.Errorf("%s accepts only an expression", key)
		}
		if err := policy.compile([]byte(rule)); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		*target = policy
	}
	for s := range strings.SplitSeq(cfg.Trusted, ",") {
		if cfg.Trusted == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() {
			return fmt.Errorf("Enter trusted proxy CIDRs separated by commas")
		}
		p.trusted = append(p.trusted, prefix)
	}
	var err error
	if err := cfg.validateCollector(); err != nil {
		return err
	}
	w.page, err = preparePage(cfg.BlockPage, live)
	if err != nil {
		return err
	}
	p.logs, err = newEvents(cfg.Endpoint, cfg.token(), live)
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

func (w *WAF) decide(r *http.Request, p *protection, now time.Time) decision {
	ip := ""
	if p != nil && (p.clients != nil || len(p.trusted) > 0 || len(w.actions) > 0) {
		ip = p.identity(r)
	}
	var watch []int
	d, skipManaged, skipRate, terminal := w.runRules(r, p, ip, now, &watch)
	if p == nil {
		return d
	}
	logged := !terminal && d.status == 0 && d.rule > 0
	if !skipManaged && d.status == 0 && (p.mode != "off" || len(p.modes) > 0) {
		switch hit := matchesScope(p.standardScope, r, ip); {
		case hit < 0:
			d = decision{status: 400, reason: "evaluation_error"}
		case hit > 0:
			if reason := p.standard(r); reason != "" {
				d = decision{reason: reason}
				logged = false
				if p.checkMode(reason) == "block" && reason != "inspection_limit" {
					d.status = 403
				}
			}
		}
	}
	if p.clients != nil && !terminal {
		hit := 0
		if p.limit > 0 && !skipRate {
			hit = matchesScope(p.scope, r, ip)
		}
		if hit < 0 {
			d = decision{status: 400, reason: "evaluation_error"}
		}
		d = p.apply(ip, now, hit > 0, d)
	}
	if d.reason != "" && (!logged || d.status != 0) && !w.actions[d.rule].Quiet {
		if ip == "" {
			ip = p.identity(r)
		}
		d.name = w.actions[d.rule].Name
		p.logs.record(ip, r.Method, d)
	}
	d.watch = watch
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
			c.until = now.Add(time.Duration(p.blackSeconds) * time.Second)
		} else if p.gray > 0 && c.strikes >= p.gray {
			seconds := min(p.grayCap, p.graySeconds<<min(12, c.strikes-p.gray))
			c.until = now.Add(time.Duration(seconds) * time.Second)
		}
		if c.until.After(now) {
			d.retry = max(d.retry, int(c.until.Sub(now)/time.Second))
		}
	}
	return d
}
