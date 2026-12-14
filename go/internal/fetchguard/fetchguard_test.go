package fetchguard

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
		page("https://app.example.test/me",
			`<script>fetch("https://api.other.example.test/me?token=secret1", {credentials: "include"})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCredentialedCrossOrigin ||
		!entries[0].Loud ||
		entries[0].Shapes[0] != "fetch:cross-origin:credentials=include" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "api.other") ||
		strings.Contains(entries[0].Detail(), "secret1") {
		t.Fatalf("detail leaks target: %s", entries[0].Detail())
	}
}

func TestHTTPDowngradeLoudAndCredentialedDual(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>fetch("http://app.example.test/data")</script>`),
		page("https://app.example.test/a",
			`<script>fetch("http://app.example.test/data", {credentials: 'include'})</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictHTTPDowngrade]; !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// The credentialed downgrade is also a credentialed
	// cross-origin call: both loud facts are recorded.
	if e := by[VerdictCredentialedCrossOrigin]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNoCORSCrossAndSameQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>fetch("https://cdn.other.example.test/x", {mode: "no-cors"})</script>`),
		page("https://app.example.test/b",
			`<script>fetch("https://api.other.example.test/x", {credentials: "omit"})</script>`),
		page("https://app.example.test/c",
			`<script>window.fetch("/api/me", {credentials: "include", mode: "same-origin"})</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictNoCORS]; e.Loud ||
		e.Shapes[0] != "fetch:cross-origin:mode=no-cors" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOrigin]; e.Loud ||
		e.Shapes[0] != "fetch:cross-origin:credentials=omit" {
		t.Fatalf("entries = %+v", entries)
	}
	// credentials:"include" same-origin is the ordinary shape.
	if e := by[VerdictSameOrigin]; e.Loud ||
		e.Shapes[0] != "fetch:same-origin:credentials=include:mode=same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLiteralOnlyAndNonGlobalIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>
			fetch(url, {credentials: "include"});
			fetch(`+"`https://api.other.example.test/${id}`"+`, {credentials: "include"});
			api.fetch("https://api.other.example.test/x", {credentials: "include"});
			myfetch("https://api.other.example.test/x");
			fetch("data:text/plain,hi");
			fetch("blob:https://app.example.test/id");
			fetch(new Request("/api/me"));
		</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestOptionsScopedToCall(t *testing.T) {
	// Options in the NEXT statement are not blamed on
	// this call; nested braces/strings do not end it early.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>fetch("/api/me"); const o = {credentials: "include"};</script>`),
		page("https://app.example.test/a",
			`<script>fetch("/api/me", {headers: {"x-note": "}"}, credentials: "include"})</script>`),
	})
	e := verdicts(entries)[VerdictSameOrigin]
	if e.Hits != 2 || len(e.Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailVariants(t *testing.T) {
	for verdict, sub := range map[string]string{
		VerdictCredentialedCrossOrigin: `credentials:"include"`,
		VerdictHTTPDowngrade:           "downgrades to cleartext",
		VerdictNoCORS:                  `mode:"no-cors"`,
		VerdictCrossOrigin:             "cross-origin target",
		VerdictSameOrigin:              "same-origin target",
	} {
		en := Entry{Template: "/me", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"fetch:same-origin"}}
		if d := en.Detail(); !strings.Contains(d, sub) ||
			!strings.Contains(d, "GET /me") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
}
