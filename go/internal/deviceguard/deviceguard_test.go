package deviceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestInsecureContextAPILoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/devices",
			`navigator.bluetooth.requestDevice({acceptAllDevices:true});`+
				`navigator.usb.requestDevice({filters:[]});`+
				`navigator.hid.requestDevice({filters:[]});`+
				`navigator.serial.requestPort();`+
				`navigator.geolocation.getCurrentPosition(ok);`+
				`navigator.mediaDevices.getUserMedia({video:true});`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictInsecureContextAPI || !e.Loud || e.Hits != 6 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"bluetooth:requestDevice", "geolocation:getCurrentPosition",
		"hid:requestDevice", "mediaDevices:getUserMedia",
		"serial:requestPort", "usb:requestDevice"}
	for i, shape := range want {
		if e.Shapes[i] != shape {
			t.Fatalf("shapes = %v, want %v", e.Shapes, want)
		}
	}
}

func TestPowerfulAPIQuietOnHTTPS(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/call",
			`navigator.mediaDevices.getUserMedia({audio:true});`+
				`navigator.geolocation.getCurrentPosition(ok, err);`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictPowerfulAPI || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLoopbackHTTPIsSecureContext(t *testing.T) {
	for _, rawURL := range []string{
		"http://localhost:8080/devices",
		"http://127.0.0.1/devices",
		"http://app.localhost/devices",
	} {
		entries := Analyze([]models.Exchange{
			page(rawURL, `navigator.usb.requestDevice({filters:[]});`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictPowerfulAPI ||
			entries[0].Loud {
			t.Fatalf("%s entries = %+v", rawURL, entries)
		}
	}
}

func TestRepeatedCallsAggregate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/map",
			`navigator.geolocation.getCurrentPosition(a);`+
				`navigator.geolocation.getCurrentPosition(b);`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/map",
			ResponseBody: `navigator.geolocation.getCurrentPosition(c);`},
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/map"); got != "/users/{id}/map" {
		t.Fatalf("templateOf = %q", got)
	}
}

func TestOrdinaryNavigatorUseIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/page",
			`navigator.userAgent; navigator.language;`+
				`navigator.clipboard.writeText(text);`+
				`navigator.serviceWorker.register("/sw.js");`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
