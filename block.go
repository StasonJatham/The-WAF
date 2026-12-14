package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"html"
	"html/template"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
)

//go:embed assets/block.html
var blockPage []byte

//go:embed assets/fobidden.html
var testPage []byte

const demoTarget = "https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.webm"

type frame struct{ Src, Label, VideoSrc string }

type blockConfig struct {
	Title, TabTitle, Text, Brand, Label                  string
	LinkURL, LinkText                                    string
	Background, Foreground, Accent                       string
	ShowLogo, ShowLinks, Autoplay, Muted, Loop, Controls bool
	TileWidth, Gap                                       int
	Frames                                               []frame
}

func setting(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, " \t\r\n\\") {
		return nil, fmt.Errorf("expected an absolute HTTPS URL without credentials")
	}
	return u, nil
}

var pageColor = regexp.MustCompile("^#[0-9a-fA-F]{6}$")

func renderBlockPage() ([]byte, error) { return preparePage(nil, true) }

// Drafts validate options without rendering HTML. Targets are never fetched.
func preparePage(overrides map[string]string, render bool) ([]byte, error) {
	for k := range overrides {
		switch k {
		case "BLOCK_PAGE", "BLOCK_TITLE", "BLOCK_TAB_TITLE", "BLOCK_BRAND", "BLOCK_LABEL", "BLOCK_TEXT", "BLOCK_LINK_TEXT", "BLOCK_LINK_URL", "BLOCK_TARGETS", "BLOCK_TARGET_LABELS", "BLOCK_FRAME_MODE", "BLOCK_BACKGROUND", "BLOCK_FOREGROUND", "BLOCK_ACCENT", "BLOCK_AUTOPLAY", "BLOCK_MUTED", "BLOCK_LOOP", "BLOCK_CONTROLS", "BLOCK_SHOW_LINKS", "BLOCK_SHOW_LOGO", "BLOCK_TILE_WIDTH", "BLOCK_GAP":
		default:
			return nil, fmt.Errorf("Unknown block page option %s", k)
		}
	}
	setting := func(k, fallback string) string {
		if v, ok := overrides[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return setting(k, fallback)
	}

	mode := setting("BLOCK_PAGE", "default")
	src := blockPage
	c := blockConfig{Title: "Request blocked", Brand: "The WAF", Label: "403 / FORBIDDEN",
		Text:       "This request matched a firewall rule. If you think this was a mistake, contact the site owner.",
		Background: "#f5f8f6", Foreground: "#102923", Accent: "#196249", ShowLogo: true,
		LinkText: "Contact support", ShowLinks: true, Autoplay: true, Muted: true, Loop: true, Controls: true, TileWidth: 210, Gap: 14}
	switch mode {
	case "default":
	case "fobidden":
		src = testPage
		c.Title, c.Text, c.Label = "Access denied.", "", "403 / REQUEST BLOCKED"
		c.Background, c.Foreground, c.Accent = "#120e1c", "#fcf1e0", "#ff9ac4"
		c.ShowLogo = false
		if err := c.loadFrames(setting); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("BLOCK_PAGE must be default or fobidden")
	}
	c.Title = setting("BLOCK_TITLE", c.Title)
	c.Brand = setting("BLOCK_BRAND", c.Brand)
	c.Label = setting("BLOCK_LABEL", c.Label)
	c.Text = setting("BLOCK_TEXT", c.Text)
	tab := c.Title + " · " + c.Brand
	if mode == "fobidden" {
		tab = "403 · " + strings.TrimSuffix(c.Title, ".") + " · " + c.Brand
	}
	c.TabTitle = setting("BLOCK_TAB_TITLE", tab)
	c.LinkText = setting("BLOCK_LINK_TEXT", c.LinkText)
	if raw := setting("BLOCK_LINK_URL", ""); raw != "" {
		u, err := httpsURL(raw)
		if err != nil {
			return nil, fmt.Errorf("BLOCK_LINK_URL: %w", err)
		}
		c.LinkURL = u.String()
	}
	for key, dst := range map[string]*bool{
		"BLOCK_SHOW_LOGO":  &c.ShowLogo,
		"BLOCK_SHOW_LINKS": &c.ShowLinks,
		"BLOCK_AUTOPLAY":   &c.Autoplay,
		"BLOCK_MUTED":      &c.Muted,
		"BLOCK_LOOP":       &c.Loop,
		"BLOCK_CONTROLS":   &c.Controls,
	} {
		if raw := setting(key, ""); raw != "" {
			v, err := strconv.ParseBool(raw)
			if err != nil {
				return nil, fmt.Errorf("%s must be true or false", key)
			}
			*dst = v
		}
	}

	for key, dst := range map[string]*string{"BLOCK_BACKGROUND": &c.Background, "BLOCK_FOREGROUND": &c.Foreground, "BLOCK_ACCENT": &c.Accent} {
		value := setting(key, *dst)
		if !pageColor.MatchString(value) {
			return nil, fmt.Errorf("%s must be a #RRGGBB color", key)
		}
		*dst = value[1:]
	}
	if !render {
		return nil, nil
	}
	t, err := template.New(mode).Parse(string(bytes.Replace(src, []byte("<!-- logo -->"), logo, 1)))
	if err != nil {
		return nil, err
	}
	var page bytes.Buffer
	if err = t.Execute(&page, c); err != nil {
		return nil, err
	}
	return page.Bytes(), nil
}

func (c *blockConfig) loadFrames(setting func(string, string) string) error {
	for _, size := range []struct {
		key      string
		dst      *int
		min, max int
	}{
		{"BLOCK_TILE_WIDTH", &c.TileWidth, 120, 1280}, {"BLOCK_GAP", &c.Gap, 0, 96},
	} {
		if raw := setting(size.key, ""); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < size.min || n > size.max {
				return fmt.Errorf("%s must be %d–%d pixels", size.key, size.min, size.max)
			}
			*size.dst = n
		}
	}
	mode := setting("BLOCK_FRAME_MODE", "auto")
	if mode != "auto" && mode != "iframe" {
		return fmt.Errorf("BLOCK_FRAME_MODE must be auto or iframe")
	}
	targets := setting("BLOCK_TARGETS", "")
	if targets == "" {
		targets = strings.TrimSuffix(strings.Repeat(demoTarget+",", 20), ",")
	}
	items := strings.Split(targets, ",")
	var labels []string
	if raw := setting("BLOCK_TARGET_LABELS", ""); raw != "" {
		labels = strings.Split(raw, ",")
		if len(labels) != len(items) {
			return fmt.Errorf("BLOCK_TARGET_LABELS needs one caption per BLOCK_TARGETS entry (%d)", len(items))
		}
	}
	for i, item := range items {
		u, err := httpsURL(strings.TrimSpace(item))
		if err != nil {
			return fmt.Errorf("BLOCK_TARGETS entry %d: %w", i+1, err)
		}
		f := frame{Src: u.String(), Label: u.Host}
		if labels != nil && strings.TrimSpace(labels[i]) != "" {
			f.Label = strings.TrimSpace(labels[i])
		}
		if mode == "auto" {
			switch strings.ToLower(path.Ext(u.Path)) {
			case ".webm", ".mp4", ".m4v", ".ogv":
				// The srcdoc document and the surrounding attribute are parsed separately.
				f.VideoSrc = html.EscapeString(f.Src)
			}
		}
		c.Frames = append(c.Frames, f)
	}
	return nil
}
