package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The 2026-12-14 modules join the roll-up loud-only.
func TestCollect20261214Modules(t *testing.T) {
	htmlCT := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"}}
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/a",
			ResponseBody: `<html><script src="http://cdn.example.test/x.js"></script></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/b",
			ResponseBody: `<html><form method="post" action="http://app.example.test/login"><input type="password" name="p"></form></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/c",
			ResponseBody: `<html><a href="https://other.example.test/" target="_blank">x</a></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/d",
			ResponseBody: `<html><iframe src="https://other.example.test/frame"></iframe></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/e",
			ResponseBody: `<html><meta http-equiv="refresh" content="0; url=https://other.example.test/"></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/f",
			ResponseBody: `<html><head><base href="https://other.example.test/"></head></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/g",
			ResponseBody: `<script>navigator.serviceWorker.register('http://app.example.test/sw.js')</script>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/app.webmanifest",
			ResponseBody:    `{"start_url":"https://other.example.test/","scope":"/"}`,
			ResponseHeaders: []models.HeaderRecord{{Name: "content-type", Present: true, Value: "application/manifest+json"}}},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/h",
			ResponseBody: `<html><form method="get" action="/pay"><input name="cc" autocomplete="cc-number"></form></html>`, ResponseHeaders: htmlCT},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/file.zip",
			ResponseBody:    "PK\x03\x04binary",
			ResponseHeaders: []models.HeaderRecord{{Name: "content-type", Present: true, Value: "application/zip"}}},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/i",
			ResponseBody:    `<html><body>hi</body></html>`,
			ResponseHeaders: []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/plain"}}},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/j",
			ResponseBody:    `<html><head><meta charset="utf-7"></head></html>`,
			ResponseHeaders: []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}},
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "https://app.example.test/k",
			ResponseBody: `<html><a href="/x" ping="http://tracker.example.test/p">x</a></html>`, ResponseHeaders: htmlCT},
	}
	got := Collect(exchanges, nil)
	byModule := map[string][]Signal{}
	mods := []string{"mixedcontent", "formtransport", "targetblank", "iframesandbox",
		"metarefresh", "basetag", "serviceworker", "webmanifest", "autocompleteguard",
		"downloadguard", "contenttypeguard", "charsetguard", "pingguard"}
	for _, s := range got {
		byModule[s.Module] = append(byModule[s.Module], s)
		if !s.Loud {
			for _, m := range mods {
				if s.Module == m {
					t.Errorf("quiet %s verdict in roll-up: %+v", s.Module, s)
				}
			}
		}
	}
	for _, m := range mods {
		if len(byModule[m]) == 0 {
			t.Errorf("module %s missing from roll-up", m)
		}
		for _, s := range byModule[m] {
			if Remediation(s.Module, s.Verdict) == "" {
				t.Errorf("no remediation for %s/%s", s.Module, s.Verdict)
			}
		}
	}
}
