package notificationguard

import (
	"strings"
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

func page(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

func TestRequestPermissionQuietOnHTTPS(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/alerts",
			`<script>Notification.requestPermission()</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRequestPermission ||
		entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNewNotificationQuietNoTitleLeak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/alerts",
			`<script>new Notification("Balance update", {body: "sample-body-text"})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictShow ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "Balance") ||
		strings.Contains(entries[0].Detail(), "sample-body-text") {
		t.Fatalf("detail leaks notification text: %s", entries[0].Detail())
	}
}

func TestHTTPPageLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/alerts",
			`<script>Notification.requestPermission(); new Notification("Hi")</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInsecureContext ||
		!entries[0].Loud || entries[0].Hits != 2 ||
		len(entries[0].Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLoopbackHTTPQuietAndShowNotification(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://localhost:8080/alerts",
			`<script>navigator.serviceWorker.ready.then(r => r.showNotification("Hi"))</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictShow ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "service-worker:showNotification" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPermissionReadIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/alerts",
			`<script>if (Notification.permission === "granted") {}</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/alerts",
			`<script>Notification.requestPermission()</script>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "http://app.example.test/alerts",
			ResponseBody: `<script>Notification.requestPermission()</script>`},
	})
	if e := verdicts(entries)[VerdictInsecureContext]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictInsecureContext, VerdictRequestPermission, VerdictShow,
	} {
		e := Entry{Template: "/alerts", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"Notification:requestPermission"}}
		if d := e.Detail(); !strings.Contains(d, "/alerts") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/alerts"); got != "/users/{id}/alerts" {
		t.Fatalf("templateOf = %q", got)
	}
}
