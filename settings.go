package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type protectionSettings struct {
	Modes                                                               map[string]string
	BlockPage                                                           map[string]string
	Mode, StandardRule, RateRule, Limit, Gray, Black, Trusted, Endpoint string
	GraySeconds, GrayCap, BlackSeconds                                  string
	Disabled                                                            []string
	Token                                                               string `json:",omitempty"`
	EnvironmentToken                                                    bool   `json:",omitempty"`
}

func (cfg protectionSettings) token() string {
	if cfg.EnvironmentToken && cfg.Endpoint != "" && cfg.Endpoint == setting("WAF_LOG_ENDPOINT", "") {
		return os.Getenv("WAF_LOG_TOKEN")
	}
	return cfg.Token
}

func (w *WAF) protectionPath() string { return filepath.Join(filepath.Dir(w.File), "protection.json") }

func environmentSettings() protectionSettings {
	return protectionSettings{
		GraySeconds: "30", GrayCap: "3600", BlackSeconds: "3600",
		Mode: setting("WAF_STANDARD", "monitor"), StandardRule: setting("WAF_STANDARD_RULE", ""),
		RateRule: setting("WAF_RATE_RULE", ""), Limit: setting("WAF_RATE_PER_MINUTE", "0"),
		Gray: setting("WAF_GRAY_AFTER", "0"), Black: setting("WAF_BLACK_AFTER", "0"),
		Trusted: setting("WAF_TRUSTED_PROXIES", ""), Endpoint: setting("WAF_LOG_ENDPOINT", ""), EnvironmentToken: true,
	}
}
func (w *WAF) configure() error {
	cfg := environmentSettings()
	if w.File != "" {
		data, err := os.ReadFile(w.protectionPath())
		if err == nil {
			cfg = protectionSettings{}
			if err := decodeSettings(strings.NewReader(string(data)), &cfg); err != nil {
				return fmt.Errorf("protection.json: %w", err)
			}
			w.settingsFile = string(data)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	w.settings = cfg
	return w.configureSettings(cfg, true)
}

func decodeSettings(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("Invalid protection settings")
	}
	return nil
}

func (cfg protectionSettings) validateCollector() error {
	if cfg.Endpoint != "" {
		u, err := url.Parse(cfg.Endpoint)
		if err != nil {
			return errors.New("Enter a valid HTTPS collector URL")
		}
		if u.Port() != "" {
			port, err := strconv.ParseUint(u.Port(), 10, 16)
			if err != nil || port == 0 {
				return errors.New("Collector port must be between 1 and 65535")
			}
		}
	}
	if token := cfg.token(); token != "" && (cfg.Endpoint == "" || len(token) > 4096 || strings.IndexFunc(token, func(c rune) bool { return c < 33 || c > 126 }) >= 0) {
		return errors.New("A bearer token needs an HTTPS endpoint and must contain only printable non-space ASCII")
	}
	return nil
}

type settingsRequest struct {
	Settings   protectionSettings
	Base       string
	ClearToken bool
}

func (w *WAF) editProtection(out http.ResponseWriter, r *http.Request) {
	e := w.editor
	if r.Method == "GET" && r.URL.Path == "/protection" {
		e.mu.RLock()
		cfg, base := w.settings, e.settingsRevision
		e.mu.RUnlock()
		sendSettings(out, cfg, base)
		return
	}
	save := r.URL.Path == "/protection/save"
	if r.Method != "POST" || (!save && r.URL.Path != "/protection/validate") {
		http.NotFound(out, r)
		return
	}
	var input settingsRequest
	if err := decodeSettings(http.MaxBytesReader(out, r.Body, 128<<10), &input); err != nil {
		http.Error(out, err.Error(), 400)
		return
	}
	cfg, base, status, err := w.applySettings(input, save, false)
	if err != nil {
		http.Error(out, err.Error(), status)
		return
	}
	if !save {
		json.NewEncoder(out).Encode(true)
		return
	}
	sendSettings(out, cfg, base)
}

// Both editors validate against the same candidate and commit under the same lock.
func (w *WAF) applySettings(input settingsRequest, save, reset bool) (protectionSettings, string, int, error) {
	e := w.editor
	e.writer.Lock()
	defer e.writer.Unlock()
	fail := func(code int, msg string) (protectionSettings, string, int, error) {
		return protectionSettings{}, "", code, errors.New(msg)
	}
	if input.Base != e.settingsRevision {
		return fail(409, "Protection changed. Reload before editing.")
	}
	cfg := input.Settings
	cfg.EnvironmentToken = false
	if reset {
		cfg = environmentSettings()
	} else if input.ClearToken && cfg.Token != "" {
		return fail(422, "Choose either replace or remove token")
	} else if !input.ClearToken && cfg.Token == "" && cfg.Endpoint == w.settings.Endpoint {
		cfg.Token = w.settings.Token
		cfg.EnvironmentToken = w.settings.EnvironmentToken
	}
	var candidate WAF
	defer candidate.Cleanup()
	if err := candidate.configureSettings(cfg, save); err != nil {
		return fail(422, err.Error())
	}
	if !save {
		return cfg, e.settingsRevision, 200, nil
	}
	path := w.protectionPath()
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) || string(old) != w.settingsFile {
		return fail(409, "Protection file changed. Restart before editing.")
	}
	var data []byte
	var tmp string
	if !reset {
		data, err = json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return fail(500, "Cannot encode settings")
		}
		tmp, err = stageFile(path, string(data))
		if err != nil {
			return fail(500, "Cannot write settings. Check the policy directory permissions.")
		}
		defer os.Remove(tmp)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fail(409, "Editor is stopping")
	}
	if reset {
		err = os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	} else {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return fail(500, "Cannot replace protection settings")
	}
	candidate.guard.logs.history = w.guard.logs.history
	w.page = candidate.page
	w.guard, candidate.guard = candidate.guard, w.guard
	w.settings, w.settingsFile = cfg, string(data)
	e.settingsRevision = rand.Text()
	return cfg, e.settingsRevision, 200, nil
}

func sendSettings(out http.ResponseWriter, cfg protectionSettings, base string) {
	hasToken := cfg.token() != ""
	cfg.Token = ""
	cfg.EnvironmentToken = false
	json.NewEncoder(out).Encode(struct {
		Settings protectionSettings
		Base     string
		HasToken bool
	}{cfg, base, hasToken})
}
