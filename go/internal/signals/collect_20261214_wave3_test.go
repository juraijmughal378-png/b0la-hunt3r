package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestCollect20261214Wave3Modules(t *testing.T) {
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"}}
	mk := func(url, body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body, ResponseHeaders: ct}
	}
	exchanges := []models.Exchange{
		mk("https://app.example.test/a", `<meta http-equiv="Content-Security-Policy" content="report-uri http://app.example.test/r">`),
		mk("https://app.example.test/b", `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`),
		mk("https://app.example.test/c", `<script>document.domain='example.test'</script>`),
		mk("https://app.example.test/d", `<script>window.open('https://other.example.test/')</script>`),
		mk("https://app.example.test/e", `<script>location.assign('javascript:alert(1)')</script>`),
		mk("https://app.example.test/f", `<script>fetch('https://other.example.test/api',{credentials:'include'})</script>`),
		mk("https://app.example.test/g", `<script>const x=new XMLHttpRequest();x.withCredentials=true;x.open('GET','https://other.example.test/api')</script>`),
		mk("https://app.example.test/h", `<script>navigator.sendBeacon('http://app.example.test/c')</script>`),
		mk("https://app.example.test/i", `<script>new EventSource('https://other.example.test/s',{withCredentials:true})</script>`),
		mk("https://app.example.test/j", `<script>history.pushState({},'', 'https://other.example.test/x')</script>`),
		mk("http://app.example.test/k", `<script>Notification.requestPermission()</script>`),
		mk("http://app.example.test/l", `<script>new PaymentRequest([{supportedMethods:'basic-card'}],details)</script>`),
		mk("http://app.example.test/m", `<script>navigator.credentials.get({password:true})</script>`),
	}
	mods := []string{"cspreportguard", "trusttypesguard", "documentdomain", "windowopenguard",
		"locationguard", "fetchguard", "xhrguard", "beaconguard", "eventsourceguard",
		"historyguard", "notificationguard", "paymentguard", "credentialguard"}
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
