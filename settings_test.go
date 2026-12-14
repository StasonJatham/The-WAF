package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectionEditor(t *testing.T) {
	t.Setenv("WAF_LOG_ENDPOINT", "https://logs.example.test/events")
	t.Setenv("WAF_LOG_TOKEN", "environment-token")
	w := &WAF{File: filepath.Join(t.TempDir(), "rules.txt"), editor: &editor{settingsRevision: "first", key: sha256.Sum256([]byte("test"))}}
	if err := w.configure(); err != nil {
		t.Fatal(err)
	}
	defer w.Cleanup()
	type response struct {
		Settings protectionSettings
		Base     string
		HasToken bool
	}
	call := func(method, path, key string, body settingsRequest, want int) response {
		t.Helper()
		data, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/protection"+path, bytes.NewReader(data))
		r.Header.Set("X-WAF-Key", key)
		out := httptest.NewRecorder()
		w.edit(out, r)
		if out.Code != want {
			t.Fatalf("%s: %d %s", path, out.Code, out.Body.String())
		}
		for _, token := range []string{"environment-token", "editor-token"} {
			if strings.Contains(out.Body.String(), token) {
				t.Fatal("token exposed")
			}
		}
		var res response
		if want == 200 && path != "/validate" {
			if err := json.Unmarshal(out.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
		}
		return res
	}
	call("GET", "", "", settingsRequest{}, 401)
	initial := call("GET", "", "test", settingsRequest{}, 200)
	if !initial.HasToken {
		t.Fatal("missing environment token")
	}
	draft := settingsRequest{Settings: initial.Settings, Base: initial.Base}
	draft.Settings.Limit = "2"
	draft.Settings.RateRule = `any(http.request.cookies[""][*] eq "blue")`
	call("POST", "/save", "test", draft, 422)
	draft.Settings.RateRule = `any(http.request.headers["bad name"][*] eq "1")`
	call("POST", "/validate", "test", draft, 422)
	draft.Settings.RateRule = `http.request.method eq "GET"`
	call("POST", "/validate", "test", draft, 200)
	if w.guard.limit != 0 {
		t.Fatal("validation mutated active settings")
	}
	draft.Settings.Endpoint = "https://other.example.test/events"
	saved := call("POST", "/save", "test", draft, 200)
	if saved.HasToken || w.settings.token() != "" {
		t.Fatal("old token followed an endpoint change")
	}
	call("POST", "/save", "test", draft, 409)
	draft.Base = saved.Base
	draft.Settings.Token = "editor-token"
	saved = call("POST", "/save", "test", draft, 200)
	info, err := os.Stat(w.protectionPath())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private file mode required")
	}
	restarted := &WAF{File: w.File}
	if err := restarted.configure(); err != nil {
		t.Fatal(err)
	}
	defer restarted.Cleanup()
	if restarted.guard.limit != 2 || restarted.settings.token() != "editor-token" {
		t.Fatal("settings lost on restart")
	}
	draft = settingsRequest{Base: saved.Base, Settings: saved.Settings, ClearToken: true}
	if call("POST", "/save", "test", draft, 200).HasToken {
		t.Fatal("clear token failed")
	}
	if err := os.WriteFile(w.protectionPath(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	draft.Base = w.editor.settingsRevision
	call("POST", "/save", "test", draft, 409)
}
