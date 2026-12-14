package eventsourceguard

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

func TestCredentialedCrossOriginAndDowngradeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/feed",
			`<script>const es = new EventSource("https://api.other.example.test/stream?token=secret1", {withCredentials: true});</script>`),
		page("https://app.example.test/old",
			`<script>const es = new EventSource("http://app.example.test/stream");</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCredentialedCrossOrigin]; !e.Loud ||
		e.Shapes[0] != "EventSource:cross-origin:withCredentials" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictHTTPDowngrade]; !e.Loud ||
		e.Shapes[0] != "EventSource:http-downgrade" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "api.other") ||
			strings.Contains(e.Detail(), "secret1") {
			t.Fatalf("detail leaks target: %s", e.Detail())
		}
	}
}

func TestCrossAndSameQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>new EventSource("https://api.other.example.test/stream", {withCredentials: false})</script>`),
		page("https://app.example.test/b",
			`<script>new window.EventSource("/stream", {withCredentials: true})</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCrossOrigin]; e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Credentialed same-origin is the ordinary shape.
	if e := by[VerdictSameOrigin]; e.Loud ||
		e.Shapes[0] != "EventSource:same-origin:withCredentials" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLiteralOnlyIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>
			new EventSource(url, {withCredentials: true});
			new EventSource(`+"`https://api.other.example.test/${id}`"+`);
			const es = EventSource("/stream");
			new EventSource("data:text/event-stream,hi");
		</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailVariants(t *testing.T) {
	for verdict, sub := range map[string]string{
		VerdictCredentialedCrossOrigin: "withCredentials:true",
		VerdictHTTPDowngrade:           "downgrades to cleartext",
		VerdictCrossOrigin:             "cross-origin target",
		VerdictSameOrigin:              "same-origin target",
	} {
		en := Entry{Template: "/feed", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"EventSource:same-origin"}}
		if d := en.Detail(); !strings.Contains(d, sub) ||
			!strings.Contains(d, "GET /feed") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
}
