package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The 2026-12-13 modules join the roll-up loud-only:
// quiet inventory (strong CSP, isolated page, signed
// SAML, clean CSV, …) stays in each module's own command.
func TestCollect20261213Modules(t *testing.T) {
	shape := models.ParseCSPShape("script-src 'unsafe-inline'")
	exchanges := []models.Exchange{
		// smuggleguard CL+TE served (loud)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/transfer", RequestBody: `{}`,
			RequestHeaders: []models.HeaderRecord{
				{Name: "content-length", Present: true},
				{Name: "transfer-encoding", Present: true}}},
		// cspguard unsafe-inline (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/legacy", ResponseBody: "<html></html>",
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/html"},
				{Name: "content-security-policy", Present: true, CSP: &shape}}},
		// isolationguard COOP unsafe-none (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/embed", ResponseBody: "<html></html>",
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/html"},
				{Name: "cross-origin-opener-policy", Present: true, Value: "unsafe-none"}}},
		// captchaguard signup without captcha (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/signup",
			ResponseBody: `<html><form action="/signup"><input type="password" minlength="14" autocomplete="new-password"></form></html>`},
		// jsonpguard callback JavaScript (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/api/feed?callback=renderFeed",
			ResponseBody: `renderFeed({"items":[]})`,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "application/javascript"}}},
		// domsink source+sink (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/search",
			ResponseBody: `<script>el.innerHTML = location.hash;</script>`},
		// postmessageguard listener, no origin check (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/widget",
			ResponseBody: `<script>window.addEventListener('message', e => handle(e.data));</script>`},
		// jslib outdated jquery (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/old",
			ResponseBody: `<script src="/js/jquery-3.4.1.min.js"></script>`},
		// dirlisting served (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/files/",
			ResponseBody: `<html><head><title>Index of /files</title></head></html>`},
		// samlguard unsigned assertion (loud)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/saml/acs",
			RequestBody: "SAMLResponse=PHNhbWxwOlJlc3BvbnNlPjxzYW1sOkFzc2VydGlvbj48L3NhbWw6QXNzZXJ0aW9uPjwvc2FtbHA6UmVzcG9uc2U+"},
		// otpguard code in URL (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/auth/otp/verify?otp=123456"},
		// csvguard formula cell (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/reports/users.csv",
			ResponseBody: "name,note\nalice,=2+5\n",
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/csv"}}},
		// passwordpolicy no minlength (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/change-password",
			ResponseBody: `<html><form action="/change-password"><input type="password" name="new_pw"></form></html>`},
	}
	got := Collect(exchanges, nil)
	byModule := map[string][]Signal{}
	for _, s := range got {
		byModule[s.Module] = append(byModule[s.Module], s)
		if !s.Loud {
			// Other modules may add non-loud triage
			// entries; the 2026-12-13 set must not.
			switch s.Module {
			case "smuggleguard", "cspguard", "isolationguard", "captchaguard",
				"jsonpguard", "domsink", "postmessageguard", "jslib",
				"dirlisting", "samlguard", "otpguard", "csvguard",
				"passwordpolicy":
				t.Errorf("quiet %s verdict in roll-up: %+v", s.Module, s)
			}
		}
	}
	for _, m := range []string{
		"smuggleguard", "cspguard", "isolationguard", "captchaguard",
		"jsonpguard", "domsink", "postmessageguard", "jslib",
		"dirlisting", "samlguard", "otpguard", "csvguard",
		"passwordpolicy",
	} {
		if len(byModule[m]) == 0 {
			t.Errorf("module %s missing from roll-up: %+v", m, got)
		}
		for _, s := range byModule[m] {
			if Remediation(s.Module, s.Verdict) == "" {
				t.Errorf("no remediation for %s/%s", s.Module, s.Verdict)
			}
		}
	}
}
