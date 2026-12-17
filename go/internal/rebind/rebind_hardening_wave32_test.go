package rebind

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32: identity/method padding, credential-field lookalikes,
// duplicate-reference counting, field-name hygiene, body bounds
// and deterministic ordering. Values are never printed.

func TestWave32IdentityMethodPaddingProvenance(t *testing.T) {
	// Padded spellings of the disclosing identity are the same
	// identity: her own later binding is omitted, not cross.
	own := Analyze([]models.Exchange{
		ex(" alice\n", "GET", "http://lab/api/projects", 200, "", `[{"id":"`+projectID+`"}]`),
		ex("alice", " patch\n", "http://lab/api/docs/123456", 200, `{"project_id":"`+projectID+`"}`, `{}`),
	})
	if len(own) != 0 {
		t.Fatalf("own padded identity flagged cross: %+v", own)
	}
	// And a padded caller aggregates with the clean spelling.
	entries := Analyze([]models.Exchange{
		ex(" bob\n", " post ", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
		ex("bob", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].UsingIdentity != "bob" ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("padded caller split: %+v", entries)
	}
}

func TestWave32CredentialAndBareGuidQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			`{"bearer_id":"bear-123456","jwt_id":"jwt-1234567","cookie_id":"cook-123456","otp_id":"otp-1234567","passwd_id":"pass-123456","guid":"guid-123456","author_id":"auth-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Field != "author_id" {
		t.Fatalf("entries = %+v, want only author_id", entries)
	}
}

func TestWave32DuplicateReferenceCountedOncePerExchange(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs?project_id=proj-123456&project_id=proj-123456", 200,
			`{"project_ids":["proj-123456","proj-123456"]}`, `{}`),
	})
	// One query reference + one body reference, not four hits.
	total := 0
	for _, e := range entries {
		total += e.Hits
		if e.DistinctValues != 1 {
			t.Fatalf("distinct = %+v", e)
		}
	}
	if len(entries) != 2 || total != 2 {
		t.Fatalf("entries = %+v, want 2 entries / 2 hits", entries)
	}
}

func TestWave32FieldNameHygieneAndSecretValues(t *testing.T) {
	jwt := "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789"
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://user:secretpw@lab/api/docs?token=secretpw", 200,
			`{"`+jwt+`_id":"proj-123456","x\nproject_id":"proj-654321"}`, `{}`),
	})
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range entries {
		rendered := e.Field + " " + e.Template + " " + e.Detail()
		if strings.Contains(rendered, jwt) || strings.Contains(rendered, "secretpw") ||
			strings.Contains(rendered, "proj-123456") || strings.Contains(e.Field, "\n") {
			t.Fatalf("field/template leaked: %+v detail %q", e, e.Detail())
		}
	}
}

func TestWave32BodyBoundDeterminismMalformed(t *testing.T) {
	huge := `{"note":"` + strings.Repeat("x", 300*1024) + `","project_id":"proj-123456"}`
	if got := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200, huge, `{}`)}); len(got) != 0 {
		t.Fatalf("reference beyond scan bound flagged %+v", got)
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %#v", got)
	}
	_ = Analyze([]models.Exchange{
		ex("bob", "POST", "://bad", 200, "\xff{{", "\xff"),
		ex("", "", "", 0, "", ""),
	})
	// Same severity/template/field, differing method/location/
	// source: order must not depend on map iteration.
	input := []models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"id":"proj-111111"}]`),
		ex("bob", "POST", "http://lab/api/docs?project_id=proj-111111", 200, "", `{}`),
		ex("bob", "PUT", "http://lab/api/docs", 200, `{"project_id":"proj-222222"}`, `{}`),
		ex("carol", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-333333"}`, `{}`),
	}
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
}
