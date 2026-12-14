package main

import (
	"encoding/json"
	"fmt"
	"golang.org/x/net/http/httpguts"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const listPrefix = "#@list "

type ruleList struct {
	Name   string
	Type   string
	Values []string
}

var countryCode = regexp.MustCompile("^[A-Za-z]{2}$")
var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var listName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func (l ruleList) literal() (string, error) {
	if !listName.MatchString(l.Name) || len(l.Values) == 0 || len(l.Values) > 10000 {
		return "", fmt.Errorf("Use a lowercase list name and 1–10000 entries")
	}
	seen := map[string]bool{}
	var b strings.Builder
	b.WriteByte('{')
	for i, v := range l.Values {
		if v == "" || strings.TrimSpace(v) != v || strings.ContainsAny(v, "\r\n\x00") {
			return "", fmt.Errorf("Empty or invalid list entry %d", i+1)
		}
		switch l.Type {
		case "ip":
			if a, e := netip.ParseAddr(v); e == nil && a.Zone() == "" {
				v = a.String()
			} else if p, e := netip.ParsePrefix(v); e == nil && p == p.Masked() {
				v = p.String()
			} else {
				return "", fmt.Errorf("Invalid IP or network at entry %d", i+1)
			}
		case "asn":
			n, e := strconv.ParseUint(v, 10, 32)
			if e != nil || n == 0 {
				return "", fmt.Errorf("Invalid ASN at entry %d", i+1)
			}
			v = strconv.FormatUint(n, 10)
		case "hostname", "country", "string":
			if l.Type == "hostname" {
				for label := range strings.SplitSeq(v, ".") {
					if len(v) > 253 || !dnsLabel.MatchString(label) {
						return "", fmt.Errorf("Invalid hostname at entry %d", i+1)
					}
				}
				v = strings.ToLower(v)
			}
			if l.Type == "country" {
				v = strings.ToUpper(v)
				if !countryCode.MatchString(v) {
					return "", fmt.Errorf("Use two-letter country codes")
				}
			}
			v = strconv.Quote(v)
		default:
			return "", fmt.Errorf("Unknown list type")
		}
		if seen[v] {
			return "", fmt.Errorf("Duplicate list entry %d", i+1)
		}
		seen[v] = true
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(v)
	}
	b.WriteByte('}')
	return b.String(), nil
}
func readLists(lines []string) (map[string]ruleList, map[string]string, error) {
	lists := map[string]ruleList{}
	literals := map[string]string{}
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "#@list") {
			continue
		}
		var l ruleList
		if err := decodeSettings(strings.NewReader(strings.TrimPrefix(strings.TrimSpace(line), listPrefix)), &l); err != nil || literals[l.Name] != "" {
			return nil, nil, fmt.Errorf("waf: line %d: Invalid or duplicate list", i+1)
		}
		literal, err := l.literal()
		if err != nil {
			return nil, nil, fmt.Errorf("waf: line %d: %w", i+1, err)
		}
		lists[l.Name] = l
		literals[l.Name] = literal
	}
	return lists, literals, nil
}

// Wirefilter checks operand types. These literal values have narrower domains.
var arguments = regexp.MustCompile(`^(?:cidr(6?)\s*\(\s*ip\.src\s*,\s*(-?\d+)\s*\)|waf\.utc\.(hour|minute|weekday|date|time)\s+(?:eq|ne|ge|le|gt|lt|==|!=|>=|<=|>|<)\s+(-?\d+|"[^"]*")|(url_decode|split|lookup_json_string|lookup_json_integer)\s*\([^,()]*,\s*"([^"]*)"\s*\)|has_key\(\s*http\.request\.(headers|cookies)\s*,\s*"([^"]*)"\s*\))`)

func validateArgument(s string) error {
	m := arguments.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	switch {
	case m[2] != "":
		limit := 32
		if m[1] == "6" {
			limit = 128
		}
		if n, err := strconv.Atoi(m[2]); err != nil || n < 0 || n > limit {
			return fmt.Errorf("Use a prefix between 0 and %d", limit)
		}
	case m[3] == "date" || m[3] == "time":
		layout := "2006-01-02"
		if m[3] == "time" {
			layout = "15:04"
		}
		v := strings.Trim(m[4], "\"")
		if t, err := time.Parse(layout, v); err != nil || t.Format(layout) != v {
			return fmt.Errorf("Use UTC %s in the format %s", m[3], layout)
		}
	case m[3] != "":
		limit := map[string]int{"hour": 23, "minute": 59, "weekday": 6}[m[3]]
		if strings.Contains(m[0], " lt ") || strings.Contains(m[0], "<") && !strings.Contains(m[0], "<=") {
			limit++
		}
		if n, err := strconv.Atoi(m[4]); err != nil || n < 0 || n > limit {
			return fmt.Errorf("Use a UTC %s from 0 to %d", m[3], limit)
		}
	case m[5] == "url_decode":
		if m[6] != "r" && m[6] != "" {
			return fmt.Errorf("Use r for recursive URL decoding")
		}
	case m[5] != "":
		if m[6] == "" {
			return fmt.Errorf("Enter a nonempty argument for %s", m[5])
		}
	case m[7] != "":
		if !httpguts.ValidHeaderFieldName(m[8]) || m[7] == "headers" && strings.ToLower(m[8]) != m[8] {
			return fmt.Errorf("Use a valid key and lowercase header names")
		}
	}
	return nil
}

// Only expand list tokens outside Wirefilter strings. Never interpolate a value into a regex.
func prepareExpression(s string, lists map[string]string, budget *int) (string, error) {
	if !strings.ContainsAny(s, "$(") && !strings.Contains(s, "waf.utc.") {
		return s, nil
	}
	var b strings.Builder
	start := 0
	for i := 0; i < len(s); {
		if s[i] == 'r' && i+1 < len(s) && (s[i+1] == '#' || s[i+1] == '"') {
			j := i + 1
			for j < len(s) && s[j] == '#' {
				j++
			}
			if j < len(s) && s[j] == '"' {
				end := "\"" + s[i+1:j]
				k := strings.Index(s[j+1:], end)
				if k < 0 {
					break
				}
				i = j + 1 + k + len(end)
				continue
			}
		}
		if s[i] == '"' {
			i++
			for i < len(s) {
				c := s[i]
				i++
				if c == '\\' {
					i++
				} else if c == '"' {
					break
				}
			}
			continue
		}
		if i == 0 || strings.ContainsRune(" (\t", rune(s[i-1])) {
			if err := validateArgument(s[i:]); err != nil {
				return "", err
			}
		}
		if s[i] != '$' {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= '0' && s[j] <= '9' || s[j] == '_') {
			j++
		}
		name := s[i+1 : j]
		v, ok := lists[name]
		if !ok {
			return "", fmt.Errorf("Unknown list $%s. Remove references before deleting a list.", name)
		}
		*budget -= len(v)
		if *budget < 0 {
			return "", fmt.Errorf("List expansions exceed 4 MiB")
		}
		b.WriteString(s[start:i])
		b.WriteString(v)
		start = j
		i = j
	}
	if start == 0 {
		return s, nil
	}
	b.WriteString(s[start:])
	return b.String(), nil
}

func editLists(out http.ResponseWriter, r *http.Request, path, base string) (string, any, int) {
	all := path == "/lists"
	if all && !method(out, r, "GET", "POST") || !all && !method(out, r, "GET", "PUT", "DELETE") {
		return "", nil, 0
	}
	lists, _, err := readLists(strings.Split(base, "\n"))
	if err != nil {
		apiError(out, 422, err.Error())
		return "", nil, 0
	}
	name := strings.TrimPrefix(path, "/lists/")
	old, exists := lists[name]
	if !all && !exists {
		apiError(out, 404, "List not found")
		return "", nil, 0
	}
	if r.Method == "GET" {
		if !all {
			apiJSON(out, 200, old)
		} else {
			rows := make([]ruleList, 0, len(lists))
			for _, l := range lists {
				rows = append(rows, l)
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
			apiJSON(out, 200, rows)
		}
		return "", nil, 0
	}
	status := 204
	var item ruleList
	if r.Method == "DELETE" {
		delete(lists, name)
	} else {
		if !apiBody(out, r, &item, 4<<20) {
			return "", nil, 0
		}
		_, dup := lists[item.Name]
		if all && dup || !all && item.Name != name {
			apiError(out, 422, "List names must be unique and cannot be renamed")
			return "", nil, 0
		}
		if _, err := item.literal(); err != nil {
			apiError(out, 422, err.Error())
			return "", nil, 0
		}
		lists[item.Name] = item
		status = 200
		if all {
			status = 201
		}
	}
	names := make([]string, 0, len(lists))
	for n := range lists {
		names = append(names, n)
	}
	sort.Strings(names)
	var lines []string
	for _, n := range names {
		raw, _ := json.Marshal(lists[n])
		lines = append(lines, listPrefix+string(raw))
	}
	for line := range strings.SplitSeq(base, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), listPrefix) {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n"), item, status
}
