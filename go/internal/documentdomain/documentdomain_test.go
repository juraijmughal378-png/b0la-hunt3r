package documentdomain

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

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestAssignmentLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>document.domain = "example.test";</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictAssignment ||
		!entries[0].Loud || entries[0].Shapes[0] != "assignment:literal" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), `"example.test"`) {
		t.Fatalf("detail leaks value: %s", entries[0].Detail())
	}
}

func TestAssignmentVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>window.document.domain=parentDomain;</script>`),
		page("https://app.example.test/b",
			`<script>document['domain'] = 'example.test';</script>`),
		page("https://app.example.test/c",
			`<script>self.document . domain += suffix;</script>`),
	})
	hits := 0
	for _, e := range entries {
		if e.Verdict != VerdictAssignment || !e.Loud {
			t.Fatalf("entries = %+v", entries)
		}
		hits += e.Hits
	}
	if hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestReadingQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>if (document.domain === "app.example.test") { go(); }`+
				`var d = document.domain;</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRead ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := map[string]bool{"read:comparison": true, "read:plain": true}
	for _, s := range entries[0].Shapes {
		if !want[s] {
			t.Fatalf("shapes = %v", entries[0].Shapes)
		}
	}
}

func TestNoOccurrenceNoEntry(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>document.title = "x"; location.hostname;</script>`),
		page("https://app.example.test/api", `{"ok":true}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>document.domain = "example.test";</script>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<script>document.domain = "example.test";</script>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{VerdictAssignment, VerdictRead} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"assignment:literal"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/dash"); got != "/users/{id}/dash" {
		t.Fatalf("templateOf = %q", got)
	}
}
