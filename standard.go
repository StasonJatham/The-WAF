package main

import (
	"net/http"
	"regexp"
	"strings"
)

// These are signals for review, not a complete managed ruleset. Match a copy
// before path cleaning and never feed a decoded value back to the proxy.
var (
	traversal     = regexp.MustCompile(`(?:^|[/\\=])\.\.[/\\]`)
	scriptMarkup  = regexp.MustCompile(`(?i)<(?:script(?:\s|>)|(?:svg|img)\s+[^>]{0,256}\bon(?:load|error)\s*=)`)
	sqlUnion      = regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\s+`)
	sensitiveFile = regexp.MustCompile(`(?i)(?:^|[/\\])(?:\.git[/\\](?:config|HEAD)|\.env(?:\.(?:local|production))?|etc[/\\](?:passwd|shadow))(?:$|[?&#/\\])`)
)

func (p *protection) checkMode(name string) string {
	if v := p.modes[name]; v != "" {
		return v
	}
	return p.mode
}
func (p *protection) standard(r *http.Request) string {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	best := p.inspect(path)
	if r.URL.RawQuery == "" || (best != "" && p.checkMode(best) == "block" && best != "inspection_limit") {
		return best
	}
	other := p.inspect(strings.ReplaceAll(r.URL.RawQuery, "+", " "))
	if other != "" && (best == "" || (p.checkMode(other) == "block" && other != "inspection_limit")) {
		return other
	}
	return best
}

func (p *protection) inspect(s string) string {
	if len(s) > 32768 {
		return "inspection_limit"
	}
	best := ""
	for pass := 0; pass <= 3; pass++ {
		if !p.disabled["traversal"] && strings.Contains(s, "..") && traversal.MatchString(s) {
			if p.checkMode("traversal") == "block" {
				return "traversal"
			}
			best = "traversal"
		}
		if !p.disabled["script_markup"] && strings.Contains(s, "<") && scriptMarkup.MatchString(s) {
			if p.checkMode("script_markup") == "block" {
				return "script_markup"
			}
			best = "script_markup"
		}
		if !p.disabled["sql_union"] && strings.ContainsAny(s, " \t\n\r\f") && sqlUnion.MatchString(s) {
			if p.checkMode("sql_union") == "block" {
				return "sql_union"
			}
			best = "sql_union"
		}
		// Every sensitiveFile alternative starts with a dot or the word etc.
		if !p.disabled["sensitive_file"] && strings.ContainsAny(s, ".eE") && sensitiveFile.MatchString(s) {
			if p.checkMode("sensitive_file") == "block" {
				return "sensitive_file"
			}
			best = "sensitive_file"
		}
		if !p.disabled["null_byte"] && strings.IndexByte(s, 0) >= 0 {
			if p.checkMode("null_byte") == "block" {
				return "null_byte"
			}
			best = "null_byte"
		}
		if pass == 3 || !strings.Contains(s, "%") {
			break
		}
		var out strings.Builder
		out.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) {
				hi, lo := hexDigit(s[i+1]), hexDigit(s[i+2])
				if hi >= 0 && lo >= 0 {
					out.WriteByte(byte(hi*16 + lo))
					i += 2
					continue
				}
			}
			out.WriteByte(s[i])
		}
		if out.Len() == len(s) {
			break
		}
		s = out.String()
	}
	return best
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
