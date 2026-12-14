package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-2 2026-12-14 modules join the roll-up loud-only.
func TestCollect20261214Wave2Modules(t *testing.T) {
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"}}
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body, ResponseHeaders: ct}
	}
	exchanges := []models.Exchange{
		mk("https://app.example.test/a", `<script>new Worker('http://app.example.test/w.js')</script>`),
		mk("https://app.example.test/b", `<svg><script>alert(1)</script></svg>`),
		mk("https://app.example.test/c", `<button onclick="eval(x)">go</button>`),
		mk("https://app.example.test/d", `<style>@import url("http://app.example.test/a.css");</style>`),
		mk("https://app.example.test/e", `<script type="importmap">{"imports":{"a":"http://app.example.test/a.js"}}</script>`),
		mk("https://app.example.test/f", `<script type="speculationrules">{"prerender":[{"urls":["https://other.example.test/"]}]}</script>`),
		mk("https://app.example.test/g", `<link rel="modulepreload" href="http://app.example.test/a.js">`),
		mk("https://app.example.test/h", `<style>@font-face{font-family:x;src:url(http://app.example.test/f.woff2);font-display:swap}</style>`),
		mk("https://app.example.test/i", `<video src="http://app.example.test/v.mp4"></video>`),
		mk("https://app.example.test/j", `<script>localStorage.setItem('auth_token', t)</script>`),
		mk("http://app.example.test/k", `<script>navigator.geolocation.getCurrentPosition(f)</script>`),
		mk("https://app.example.test/l", `<script>navigator.clipboard.writeText(document.cookie)</script>`),
		mk("https://app.example.test/m", `<script>new RTCPeerConnection({iceServers:[{urls:'turn:turn.example.test',credential:'example'}]})</script>`),
	}
	mods := []string{"workerguard", "svgguard", "eventhandler", "styleguard", "importmapguard",
		"speculationguard", "relguard", "fontguard", "mediaguard", "storageguard",
		"deviceguard", "clipboardguard", "webrtcguard"}
	byModule := map[string][]Signal{}
	for _, s := range Collect(exchanges, nil) {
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
