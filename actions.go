package main

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"fmt"
	"golang.org/x/net/http/httpguts"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Plain expressions keep their original first-match block semantics.
var validRuleID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,80}$`)

type actionRule struct {
	ID                                           string `json:",omitempty"`
	Expr, Action                                 string
	ResponseCodes, ResponseHeader, ResponseValue string `json:",omitempty"`
	Name, By, Exceed                             string `json:",omitempty"`
	Disabled, Quiet, SkipManaged, SkipRate       bool   `json:",omitempty"`
	Limit, Period, Duration, Max                 int    `json:",omitempty"`
}

func (a actionRule) validate() error {
	expr := strings.TrimSpace(a.Expr)
	if expr == "" || strings.HasPrefix(expr, "#") || strings.ContainsAny(a.Expr, "\r\n") {
		return fmt.Errorf("Enter one condition expression")
	}
	if len(a.Name) > 160 || strings.IndexFunc(a.Name, unicode.IsControl) >= 0 || (a.Name != "" && strings.TrimSpace(a.Name) == "") {
		return fmt.Errorf("Use a nonblank single-line name up to 160 bytes or omit it")
	}
	if a.Action != "skip" && (a.SkipManaged || a.SkipRate) {
		return fmt.Errorf("Choose Skip before selecting protections")
	}
	if a.ResponseCodes != "" {
		if len(a.ResponseCodes) > 2047 {
			return fmt.Errorf("Too many status codes")
		}
		seen := map[string]bool{}
		for code := range strings.SplitSeq(a.ResponseCodes, ",") {
			n, err := strconv.Atoi(code)
			if err != nil || len(code) != 3 || n < 200 || n > 599 || seen[code] {
				return fmt.Errorf("Enter unique response codes from 200 to 599 separated by commas")
			}
			seen[code] = true
		}
	}
	if a.ResponseHeader != "" && (!httpguts.ValidHeaderFieldName(a.ResponseHeader) || !httpguts.ValidHeaderFieldValue(a.ResponseValue)) || a.ResponseHeader == "" && a.ResponseValue != "" {
		return fmt.Errorf("Enter a valid response header name and value")
	}
	if a.Action != "rate" && (a.ResponseCodes != "" || a.ResponseHeader != "" || a.Limit != 0 || a.Period != 0 || a.By != "" || a.Exceed != "") {
		return fmt.Errorf("Rate settings require a rate limit")
	}
	if a.Action != "rate" && a.Action != "graylist" && a.Action != "blacklist" && (a.Duration != 0 || a.Max != 0) {
		return fmt.Errorf("Unexpected penalty duration")
	}
	switch a.Action {
	case "block", "allow":
	case "log":
		if a.Quiet {
			return fmt.Errorf("Log rules must record events")
		}
	case "skip":
		if !a.SkipManaged && !a.SkipRate {
			return fmt.Errorf("Select at least one protection to skip")
		}
	case "rate":
		if a.Limit < 1 || a.Limit > 10000000 || a.Period < 1 || a.Period > 86400 {
			return fmt.Errorf("Enter 1–10000000 requests and a period of 1–86400 seconds")
		}
		if a.By != "ip" && a.By != "host" && a.By != "path" {
			return fmt.Errorf("Select a client key")
		}
		if a.Exceed != "429" && a.Exceed != "403" {
			return fmt.Errorf("Select a response for excess requests")
		}
		fallthrough
	case "graylist", "blacklist":
		if a.Duration < 1 || a.Duration > 86400 || a.Max < a.Duration || a.Max > 86400 {
			return fmt.Errorf("Penalty must be 1–86400 seconds and maximum must be at least the initial duration")
		}
	default:
		return fmt.Errorf("Choose a supported action")
	}
	return nil
}

// Fold whitespace between tokens without changing regexes or quoted values.
// Leave hash-delimited raw strings alone, as they can contain embedded quotes.
func conditionKey(expr string) string {
	expr = strings.TrimSpace(expr)
	if !strings.Contains(expr, "  ") && !strings.Contains(expr, "\t") || strings.Contains(expr, "r#") {
		return expr
	}
	var b strings.Builder
	quoted, raw, space := false, false, false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if !quoted && (c == ' ' || c == '\t') {
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteByte(c)
		if quoted && !raw && c == '\\' && i+1 < len(expr) {
			i++
			b.WriteByte(expr[i])
		} else if c == '"' {
			quoted = !quoted
			raw = quoted && i > 0 && expr[i-1] == 'r'
		}
	}
	return b.String()
}

func (w *WAF) parseActions(data []byte) ([]byte, error) {
	lines := bytes.Split(data, []byte("\n"))
	number := 0
	_, lists, err := readLists(strings.Split(string(data), "\n"))
	if err != nil {
		return nil, err
	}
	budget := 4 << 20
	ids := map[string]bool{}
	names := map[string]int{}
	seen := map[actionRule]int{}
	for i, line := range lines {
		raw := bytes.TrimSpace(line)
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}
		number++
		a := actionRule{Action: "block"}
		if raw[0] == '{' {
			a = actionRule{}
			if err := decodeSettings(bytes.NewReader(raw), &a); err != nil {
				return nil, fmt.Errorf("waf: line %d: Invalid rule options", i+1)
			}
			if err := a.validate(); err != nil {
				return nil, fmt.Errorf("waf: line %d: %w", i+1, err)
			}
			if w.actions == nil {
				w.actions = map[int]actionRule{}
			}
			w.actions[number] = a
			lines[i] = []byte(a.Expr)
		} else {
			a.Expr = string(raw)
		}
		if strings.ContainsAny(a.Expr, "$(") || strings.Contains(a.Expr, "waf.utc.") {
			expanded, err := prepareExpression(a.Expr, lists, &budget)
			if err != nil {
				return nil, fmt.Errorf("waf: line %d: %w", i+1, err)
			}
			lines[i] = []byte(expanded)
			a.Expr = expanded
		}
		if a.ID != "" {
			if !validRuleID.MatchString(a.ID) || ids[a.ID] {
				return nil, fmt.Errorf("waf: line %d: Invalid or duplicate rule ID", i+1)
			}
			ids[a.ID] = true
		}
		if a.Name != "" {
			name := strings.ToLower(strings.Join(strings.Fields(a.Name), " "))
			if first := names[name]; first != 0 {
				return nil, fmt.Errorf("waf: line %d: Name already used by rule %d. Choose a unique name.", i+1, first)
			}
			names[name] = number
		}
		// Metadata and logging preferences don't make a second enforcement rule distinct.
		a.ID, a.Name, a.Disabled, a.Quiet = "", "", false, false
		a.Expr = conditionKey(a.Expr)
		if a.observes() {
			a.ResponseHeader = strings.ToLower(a.ResponseHeader)
			codes := strings.Split(a.ResponseCodes, ",")
			slices.Sort(codes)
			a.ResponseCodes = strings.Join(codes, ",")
		}
		if first := seen[a]; first != 0 {
			return nil, fmt.Errorf("waf: line %d: Duplicate of rule %d. Change the condition or action settings.", i+1, first)
		}
		seen[a] = number
	}
	return bytes.Join(lines, []byte("\n")), nil
}

type actionStore struct {
	entries map[string]*list.Element
	recent  list.List
}
type penalty struct {
	key, ip, reason              string
	rule, status, count, strikes int
	start, until                 time.Time
}

// The parent protection mutex covers the bounded table and manual releases.
func (s *actionStore) get(key, ip string) *penalty {
	if e := s.entries[key]; e != nil {
		s.recent.MoveToFront(e)
		return e.Value.(*penalty)
	}
	if s.entries == nil {
		s.entries = map[string]*list.Element{}
	}
	if len(s.entries) >= 65536 {
		old := s.recent.Back()
		delete(s.entries, old.Value.(*penalty).key)
		s.recent.Remove(old)
	}
	c := &penalty{key: key, ip: ip}
	s.entries[key] = s.recent.PushFront(c)
	return c
}

func (c *penalty) response(now time.Time) decision {
	return decision{status: c.status, rule: c.rule, reason: c.reason, retry: int((c.until.Sub(now) + time.Second - 1) / time.Second)}
}

func (p *protection) enforce(a actionRule, id int, ip string, r *http.Request, now time.Time, response bool) decision {
	key := ip
	if a.Action == "rate" {
		key += "|" + strconv.Itoa(id)
		if a.By != "ip" {
			value := strings.ToLower(r.Host)
			if a.By == "path" {
				value = normalize(r)
			}
			sum := sha256.Sum256([]byte(value))
			key += string(sum[:])
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.observes() && !response {
		if existing := p.custom.entries[key]; existing != nil {
			c := existing.Value.(*penalty)
			if now.Before(c.until) {
				return c.response(now)
			}
		}
		return decision{}
	}
	c := p.custom.get(key, ip)
	if now.Before(c.until) {
		return c.response(now)
	}

	if c.rule != id {
		c.strikes = 0
	}
	c.rule = id
	c.reason = a.Action
	c.status = 429
	if a.Action == "blacklist" || a.Exceed == "403" {
		c.status = 403
	}
	if a.Action == "rate" {
		if now.Sub(c.start) >= time.Duration(a.Period)*time.Second {
			c.start = now
			c.count = 0
		}
		c.count++
		if c.count < a.Limit || !response && c.count == a.Limit {
			return decision{}
		}
		c.start = time.Time{}
	}
	if now.Sub(c.until) >= time.Hour {
		c.strikes = 0
	}
	delay := min(int64(a.Max), int64(a.Duration)<<min(c.strikes, 17))
	c.strikes++

	c.until = now.Add(time.Duration(delay) * time.Second)
	return c.response(now)
}

func (w *WAF) runRules(r *http.Request, p *protection, ip string, now time.Time, watch *[]int) (d decision, skipManaged, skipRate, terminal bool) {
	if p != nil && len(w.actions) > 0 {
		p.mu.Lock()
		if e := p.custom.entries[ip]; e != nil {
			c := e.Value.(*penalty)
			if now.Before(c.until) {
				d = c.response(now)
				terminal = true
			}
		}
		p.mu.Unlock()
		if terminal {
			return
		}
	}
	b := w.encode(r, ip, now)
	if b == nil {
		d = decision{status: 400, reason: "body_error"}
		terminal = true
		return
	}
	defer b.release()
	for after := 0; ; {
		id := w.nextMatch(b, after)
		if id < 0 {
			d = decision{status: 400, reason: "evaluation_error"}
			return
		}
		if id == 0 {
			return
		}
		after = id
		a, ok := w.actions[id]
		if !ok {
			d = decision{status: 403, reason: "rule", rule: id}
			return
		}
		if a.Disabled {
			continue
		}
		hit := decision{rule: id, reason: a.Action, name: a.Name}
		if p != nil && p.trace != nil && len(p.trace) < 32 {
			p.trace = append(p.trace, fmt.Sprintf("%d %s", id, a.Action))
		}
		switch a.Action {
		case "allow":
			return hit, true, true, true
		case "block":
			hit.status = 403
			return hit, skipManaged, skipRate, false
		case "skip":
			skipManaged = skipManaged || a.SkipManaged
			skipRate = skipRate || a.SkipRate
		case "rate", "graylist", "blacklist":
			if a.observes() {
				*watch = append(*watch, id)
			}
			result := p.enforce(a, id, ip, r, now, false)
			if result.status != 0 {
				return result, skipManaged, skipRate, true
			}
		}
		if p != nil && !a.Quiet {
			p.logs.record(ip, r.Method, hit)
		}
		d = hit
	}
}

func (a actionRule) observes() bool { return a.ResponseCodes != "" || a.ResponseHeader != "" }
func (w *WAF) countResponse(ids []int, p *protection, r *http.Request, now time.Time, status int, headers http.Header) {
	ip := p.identity(r)
	for _, id := range ids {
		a := w.actions[id]
		if a.ResponseCodes != "" && !strings.Contains(","+a.ResponseCodes+",", ","+strconv.Itoa(status)+",") {
			continue
		}
		if a.ResponseHeader != "" {
			found := false
			for _, v := range headers.Values(a.ResponseHeader) {
				if a.ResponseValue == "" || v == a.ResponseValue {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		p.enforce(a, id, ip, r, now, true)
	}
}
