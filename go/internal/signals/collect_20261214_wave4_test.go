package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestCollect20261214Wave4Modules(t *testing.T) {
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"}}
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body, ResponseHeaders: ct}
	}
	exchanges := []models.Exchange{
		mk("http://app.example.test/a", `<script>navigator.usb.requestDevice({filters:[]})</script>`),
		mk("http://app.example.test/b", `<script>navigator.serial.requestPort()</script>`),
		mk("http://app.example.test/c", `<script>showSaveFilePicker()</script>`),
		mk("http://app.example.test/d", `<script>navigator.wakeLock.request('screen')</script>`),
		mk("http://app.example.test/e", `<script>navigator.share({url:location.href})</script>`),
		mk("http://app.example.test/f", `<script>navigator.getBattery()</script>`),
		mk("http://app.example.test/g", `<script>new IdleDetector()</script>`),
		mk("http://app.example.test/h", `<script>navigator.contacts.select(['email'])</script>`),
		mk("http://app.example.test/i", `<script>new PresentationRequest(['https://pier.example.test/r'])</script>`),
		mk("http://app.example.test/j", `<script>v.requestPictureInPicture()</script>`),
		mk("http://app.example.test/k", `<script>el.requestFullscreen()</script>`),
		mk("http://app.example.test/l", `<script>el.requestPointerLock()</script>`),
		mk("http://app.example.test/m", `<script>navigator.registerProtocolHandler('web+demo','https://pier.example.test/h?u=%s')</script>`),
	}
	mods := []string{"usbguard", "serialguard", "filepickerguard", "wakelockguard", "shareguard", "batteryguard", "idleguard", "contactsguard", "presentationguard", "pipguard", "screenguard", "pointerlockguard", "protocolhandlerguard"}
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
