package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func actionPolicy(t *testing.T, rules ...actionRule) *WAF {
	t.Helper()
	var src strings.Builder
	for _, a := range rules {
		if err := json.NewEncoder(&src).Encode(a); err != nil {
			t.Fatal(err)
		}
	}
	w := new(WAF)
	t.Cleanup(func() { w.Cleanup() })
	if err := w.compile([]byte(src.String())); err != nil {
		t.Fatal(err)
	}
	if err := w.configure(); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestActionOrder(t *testing.T) {
	for _, expr := range []string{`http.request.method eq "GET"`, `http.request.method matches "^GET$"`} {
		w := actionPolicy(t, actionRule{Expr: expr, Action: "log", Name: "record"}, actionRule{Expr: expr, Action: "blacklist", Duration: 30, Max: 30, Disabled: true}, actionRule{Expr: expr, Action: "allow"}, actionRule{Expr: expr, Action: "block"})
		if request(t, w, "/x", "").Code != 200 {
			t.Fatal("allow failed")
		}
		events := w.guard.logs.history.read()
		if len(events) != 2 || events[0].Rule != 3 || events[1].Name != "record" {
			t.Fatalf("events %+v", events)
		}
	}
	t.Setenv("WAF_STANDARD", "block")
	t.Setenv("WAF_RATE_PER_MINUTE", "1")
	w := actionPolicy(t, actionRule{Expr: `http.request.method eq "GET"`, Action: "skip", SkipManaged: true}, actionRule{Expr: `http.request.uri.path eq "/restricted"`, Action: "block"})
	if request(t, w, "/.git/config", "").Code != 200 || request(t, w, "/.git/config", "").Code != 429 || request(t, w, "/restricted", "").Code != 403 {
		t.Fatal("skip applied to wrong phase")
	}
}

func TestActionRate(t *testing.T) {
	a := actionRule{Expr: `http.request.method eq "GET"`, Action: "rate", Limit: 1, Period: 10, Duration: 5, Max: 9, By: "path", Exceed: "429"}
	w := actionPolicy(t, a)
	now := time.Now()
	for _, tc := range []struct {
		path            string
		at, code, retry int
	}{
		{"/one", 0, 0, 0}, {"/one", 1, 429, 5}, {"/other", 1, 0, 0}, {"/one", 3, 429, 3},
		{"/one", 6, 0, 0}, {"/one", 7, 429, 9}, {"/other", 20, 0, 0},
	} {
		got := w.decide(httptest.NewRequest("GET", tc.path, nil), w.guard, now.Add(time.Duration(tc.at)*time.Second))
		if got.status != tc.code || got.retry != tc.retry {
			t.Fatalf("%v got %+v", tc, got)
		}
	}
}
func TestRulePenalty(t *testing.T) {
	for kind, want := range map[string]int{"graylist": 429, "blacklist": 403} {
		w := actionPolicy(t, actionRule{Expr: `http.request.uri.path eq "/trigger"`, Action: kind, Duration: 20, Max: 60})
		if request(t, w, "/trigger", "").Code != want || request(t, w, "/other", "").Code != want {
			t.Fatal(kind)
		}
		clients := w.guard.activeClients("")
		if len(clients) != 1 {
			t.Fatal("client missing")
		}
		w.guard.activeClients(clients[0].IP)
		if request(t, w, "/other", "").Code != 200 {
			t.Fatal("release failed")
		}
	}
}

func TestInvalidActions(t *testing.T) {
	for _, options := range []string{`"Action":"unknown"`, `"Action":"rate","Limit":0`, `"Action":"skip"`, `"Action":"log","Quiet":true`, `"Action":"graylist","Duration":60,"Max":10`, `"Action":"allow","Limit":5`} {
		w := new(WAF)
		if w.compile([]byte(`{"Expr":"ssl",`+options+"}")) == nil {
			w.Cleanup()
			t.Fatal(options)
		}
	}
}
func TestManagedModes(t *testing.T) {
	w := testPolicy(t)
	w.guard.modes = map[string]string{"script_markup": "monitor", "sensitive_file": "block"}
	if request(t, w, "/search?q=%3Cscript%3E", "").Code != 200 || request(t, w, "/.git/config?q=%3Cscript%3E", "").Code != 403 {
		t.Fatal("managed precedence")
	}
}

func TestPolicyUniqueness(t *testing.T) {
	for _, tc := range []struct{ first, second, want string }{
		{`http.host eq "one"`, `http.host eq "one"`, "Duplicate of rule 1"},
		{`http.host eq "one"`, `{"ID":"two","Name":"Different","Expr":"http.host   eq \"one\"","Action":"block","Disabled":true,"Quiet":true}`, "Duplicate of rule 1"},
		{`{"Name":"Shop Login","Expr":"ssl","Action":"log"}`, `{"Name":"  SHOP   login ","Expr":"not ssl","Action":"allow","Disabled":true}`, "Name already used by rule 1"},
		{`ssl`, `{"Name":"   ","Expr":"not ssl","Action":"allow"}`, "Use a nonblank"},
		{`http.user_agent eq "a  b"`, `http.user_agent eq "a b"`, ""},
		{`http.user_agent matches r"a  b"`, `http.user_agent matches r"a b"`, ""},
		{`ssl`, `{"Expr":"ssl","Action":"log"}`, ""},
	} {
		var w WAF
		err := w.compile([]byte("# policy\n" + tc.first + "\n\n" + tc.second))
		w.Cleanup()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), "line 4: "+tc.want)) {
			t.Errorf("%s: got %v, want %q", tc.second, err, tc.want)
		}
	}
}
