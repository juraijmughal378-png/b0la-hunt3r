package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestCollect20261214Wave5Modules(t *testing.T) {
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"}}
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body, ResponseHeaders: ct}
	}
	exchanges := []models.Exchange{
		mk("http://app.example.test/a", `<script>navigator.requestMIDIAccess()</script>`),
		mk("http://app.example.test/b", `<script>navigator.hid.requestDevice({filters:[]})</script>`),
		mk("http://app.example.test/c", `<script>new NDEFReader()</script>`),
		mk("http://app.example.test/d", `<script>new Accelerometer()</script>`),
		mk("http://app.example.test/e", `<script>new webkitSpeechRecognition()</script>`),
		mk("http://app.example.test/f", `<script>navigator.getGamepads()</script>`),
		mk("http://app.example.test/g", `<script>new AudioContext()</script>`),
		mk("http://app.example.test/h", `<script>navigator.vibrate(200)</script>`),
		mk("http://app.example.test/i", `<script>navigator.keyboard.lock()</script>`),
		mk("http://app.example.test/j", `<script>navigator.locks.request('x',f)</script>`),
		mk("http://app.example.test/k", `<script>new BroadcastChannel('x')</script>`),
		mk("http://app.example.test/l", `<script>reg.pushManager.subscribe({})</script>`),
		mk("http://app.example.test/m", `<script>reg.sync.register('x')</script>`),
	}
	mods := []string{"midiguard", "hidguard", "nfcguard", "sensorguard", "speechguard", "gamepadguard", "audioguard", "vibrateguard", "keyboardguard", "locksguard", "broadcastguard", "pushguard", "syncguard"}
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
