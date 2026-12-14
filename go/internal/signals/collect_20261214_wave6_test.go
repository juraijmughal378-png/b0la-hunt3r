package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestCollect20261214Wave6Modules(t *testing.T) {
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"}}
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body, ResponseHeaders: ct}
	}
	exchanges := []models.Exchange{
		mk("http://app.example.test/a", `<script>new WebTransport('https://pier.example.test/wt')</script>`),
		mk("http://app.example.test/b", `<script>new VideoEncoder({})</script>`),
		mk("http://app.example.test/c", `<script>navigator.gpu.requestAdapter()</script>`),
		mk("http://app.example.test/d", `<script>navigator.ml.createContext()</script>`),
		mk("http://app.example.test/e", `<script>navigator.bluetooth.requestDevice({})</script>`),
		mk("http://app.example.test/f", `<script>navigator.geolocation.getCurrentPosition(f)</script>`),
		mk("http://app.example.test/g", `<script>addEventListener('x',DeviceMotionEvent)</script>`),
		mk("http://app.example.test/h", `<script>indexedDB.open('db')</script>`),
		mk("http://app.example.test/i", `<script>caches.open('v1')</script>`),
		mk("http://app.example.test/j", `<script>navigator.storage.getDirectory()</script>`),
		mk("http://app.example.test/k", `<script>new MediaRecorder(stream)</script>`),
		mk("http://app.example.test/l", `<script>navigator.mediaDevices.getDisplayMedia({video:true})</script>`),
		mk("http://app.example.test/m", `<script>navigator.credentials.create({publicKey:{}})</script>`),
	}
	mods := []string{"webtransportguard", "webcodecsguard", "webgpuguard", "webnnguard", "bluetoothguard", "geolocationguard", "motionguard", "indexeddbguard", "cachestorageguard", "opfsguard", "mediarecorderguard", "displaymediaguard", "webauthnguard"}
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
