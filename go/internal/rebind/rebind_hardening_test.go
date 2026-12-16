package rebind

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 14 (2026-12-16): adversarial FP/TP/boundary.

func TestHardeningNonIDWordsAndCredentialCompoundsQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			`{"valid":"valid-12345","paid":"paid-123456","grid":"grid-123456","android":"android-123","x_session_id":"sess-123456","refresh_token_id":"tok-1234567","csrf_token_id":"csrf-123456","project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Field != "project_id" {
		t.Fatalf("entries = %+v, want only project_id", entries)
	}
}

func TestHardeningValueSpellingEquivalence(t *testing.T) {
	upper := strings.ToUpper(projectID)
	own := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/projects", 200, "", `[{"id":"`+upper+`"}]`),
		ex("bob", "PATCH", "http://lab/api/docs/123456", 200, `{"project_id":"`+projectID+`"}`, `{}`),
		ex("bob", "GET", "http://lab/api/projects", 200, "", `[{"id":123456}]`),
		ex("bob", "PATCH", "http://lab/api/docs/123456", 200, `{"project_id":"000123456"}`, `{}`),
	})
	if len(own) != 0 {
		t.Fatalf("own respelled values flagged: %+v", own)
	}
	cross := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"id":"ABCDEF0123456789ABCDEF01"}]`),
		ex("bob", "PATCH", "http://lab/api/docs/123456", 200, `{"project_id":"abcdef0123456789abcdef01"}`, `{}`),
	})
	if len(cross) != 1 || cross[0].Verdict != VerdictCrossServed {
		t.Fatalf("cross respelled ObjectId = %+v", cross)
	}
}

func TestHardeningNumericAndUnicodeBoundaries(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			`{"project_id":123456.0,"parent_id":-9876,"owner_id":"éééé"}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want project_id+parent_id only", entries)
	}
}

func TestHardeningBracketAndNestedReferenceShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs?project_id[]=proj-123456", 200,
			`{"workspace":{"id":"ws-12345678"},"data":{"id":"own-1234567"}}`, `{}`),
		ex("bob", "POST", "http://lab/api/docs", 200,
			`project%5Bid%5D=proj-654321`, `{}`),
	})
	fields := map[string]bool{}
	for _, e := range entries {
		fields[e.Field] = true
	}
	if len(entries) != 3 || !(fields["project_id[]"] || fields["project_id"]) {
		t.Fatalf("entries = %+v", entries)
	}
	if !fields["workspace_id"] && !fields["workspace.id"] {
		t.Fatalf("nested workspace.id missed: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Field, "data") {
			t.Fatalf("envelope data.id treated as reference: %+v", entries)
		}
	}
}

func TestHardeningMethodPaddingFieldGroupingAndDetailControls(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob\nforged", " post ", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
		ex("bob\nforged", "POST", "http://lab/api/docs", 200, `{"projectId":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].DistinctValues != 1 {
		t.Fatalf("entries = %+v, want one grouped entry, 2 hits", entries)
	}
	if strings.Contains(entries[0].Detail(), "\nforged") {
		t.Fatalf("detail forged a line: %q", entries[0].Detail())
	}
	huge := `{"note":"` + strings.Repeat("x", 1<<20) + `"}`
	if got := Analyze([]models.Exchange{ex("bob", "POST", "http://lab/api/docs", 200, huge, `{}`)}); len(got) != 0 {
		t.Fatalf("huge quiet body = %+v", got)
	}
}
