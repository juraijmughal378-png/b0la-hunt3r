package xhrguard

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

func TestCredentialedCrossOriginLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/me", `<script>
			const xhr = new XMLHttpRequest();
			xhr.open("GET", "https://api.other.example.test/me?token=secret1");
			xhr.withCredentials = true;
			xhr.send();
		</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCredentialedCrossOrigin ||
		!entries[0].Loud ||
		entries[0].Shapes[0] != "open:GET:cross-origin:withCredentials" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "api.other") ||
		strings.Contains(entries[0].Detail(), "secret1") {
		t.Fatalf("detail leaks target: %s", entries[0].Detail())
	}
}

func TestDowngradeCrossAndSame(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>x.open("post", "http://app.example.test/submit")</script>`),
		page("https://app.example.test/b",
			`<script>x.open("GET", "https://api.other.example.test/x"); x.withCredentials = false;</script>`),
		page("https://app.example.test/c",
			`<script>x.open("GET", "/api/me"); x.withCredentials = true;</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictHTTPDowngrade]; !e.Loud ||
		e.Shapes[0] != "open:POST:http-downgrade" {
		t.Fatalf("entries = %+v", entries)
	}
	// withCredentials=false is not the credentialed shape.
	if e := by[VerdictCrossOrigin]; e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Credentialed same-origin is the ordinary shape.
	if e := by[VerdictSameOrigin]; e.Loud ||
		e.Shapes[0] != "open:GET:same-origin:withCredentials" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestReceiverScopingAndLiteralOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>
			a.open("GET", "https://api.other.example.test/x");
			b.withCredentials = true;
			c.open("GET", url);
			d.open(method, "/api/me");
			window.open("GET", "https://other.example.test/");
			db.open("name", "1");
			e.open("FETCH", "/api/me");
			const bare = new XMLHttpRequest();
		</script>`),
	})
	// Only a.open counts, and b's flag does not taint it.
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOrigin ||
		entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailVariants(t *testing.T) {
	for verdict, sub := range map[string]string{
		VerdictCredentialedCrossOrigin: "withCredentials=true",
		VerdictHTTPDowngrade:           "downgrades to cleartext",
		VerdictCrossOrigin:             "cross-origin target",
		VerdictSameOrigin:              "same-origin target",
	} {
		en := Entry{Template: "/me", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"open:GET:same-origin"}}
		if d := en.Detail(); !strings.Contains(d, sub) ||
			!strings.Contains(d, "GET /me") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
}
