package beaconguard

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

func TestDowngradeLoudCrossAndSameQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>navigator.sendBeacon("http://app.example.test/collect", payload)</script>`),
		page("https://app.example.test/b",
			`<script>navigator.sendBeacon("https://tracker.other.example.test/p?token=secret1", secretPayload)</script>`),
		page("https://app.example.test/c",
			`<script>window.navigator.sendBeacon("/collect", JSON.stringify({event: "view"}))</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictHTTPDowngrade]; !e.Loud ||
		e.Shapes[0] != "sendBeacon:http-downgrade" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOrigin]; e.Loud ||
		e.Shapes[0] != "sendBeacon:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSameOrigin]; e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "tracker.other") ||
			strings.Contains(e.Detail(), "secret1") ||
			strings.Contains(e.Detail(), "secretPayload") {
			t.Fatalf("detail leaks target/data: %s", e.Detail())
		}
	}
	if !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLiteralOnlyIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>
			navigator.sendBeacon(url, payload);
			navigator.sendBeacon(`+"`https://tracker.other.example.test/${id}`"+`, payload);
			foo.sendBeacon("https://tracker.other.example.test/p", payload);
			navigator.sendBeacon("data:text/plain,hi", payload);
		</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailVariants(t *testing.T) {
	for verdict, sub := range map[string]string{
		VerdictHTTPDowngrade: "downgrades to cleartext",
		VerdictCrossOrigin:   "tracker shape",
		VerdictSameOrigin:    "same-origin target",
	} {
		en := Entry{Template: "/a", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"sendBeacon:same-origin"}}
		if d := en.Detail(); !strings.Contains(d, sub) ||
			!strings.Contains(d, "GET /a") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
}
