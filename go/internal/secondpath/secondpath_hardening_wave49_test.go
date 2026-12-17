package secondpath

// Hardening wave 49 (2026-12-17): identity/method padding,
// matrix-parameter segments, camelCase bulk arrays, ID
// spelling equivalence, query ids/semicolons, collection
// token leakage, kind classification casing.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave49Only(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

func TestWave49IdentityAndMethodPadding(t *testing.T) {
	f := wave49Only(t, Analyze([]models.Exchange{
		ex(" alice ", " get ", "http://lab/documents/42", 200, "", ""),
		ex("alice\nFAKE", "GET", "http://lab/documents/42/export", 200, "", ""),
	}))
	if f.Primary != "GET /documents/{id}" {
		t.Fatalf("primary = %q, want GET detail route", f.Primary)
	}
	if len(f.Paths) != 1 || len(f.Paths[0].Identities) != 1 ||
		f.Paths[0].Identities[0] != "alice" {
		t.Fatalf("paths = %+v, want one alice identity", f.Paths)
	}
}

func TestWave49MatrixParamSegments(t *testing.T) {
	f := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42;jsessionid=SHORTSECRET", 200, "", ""),
		ex("alice", "GET", "http://lab/documents;jsessionid=SHORTSECRET/42/export", 200, "", ""),
	}))
	if f.Collection != "documents" || f.Primary != "GET /documents/{id}" {
		t.Fatalf("family = %+v, want documents detail primary", f)
	}
	blob := f.Collection + f.Primary + f.Detail()
	for _, p := range f.Paths {
		blob += p.Template + p.Detail(f.ObjectID)
	}
	if strings.Contains(blob, "SHORTSECRET") {
		t.Fatalf("matrix value leaked: %q", blob)
	}
}

func TestWave49CamelBulkAndIDSpellings(t *testing.T) {
	if got := batchSize(`{"documentIds":[42,43]}`); got != 2 {
		t.Fatalf("batchSize camelCase = %d, want 2", got)
	}
	f := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "POST", "http://lab/documents/batch", 200, `{"documentIds":[42,43]}`, ""),
	}))
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindBulk || f.Paths[0].MaxBatch != 2 {
		t.Fatalf("paths = %+v, want bulk batch of 2", f.Paths)
	}
	// One object, many spellings: ObjectId case, numeric
	// leading zeros, float JSON id.
	f = wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/ABCDEF0123456789ABCDEF01", 200, "", ""),
		ex("alice", "GET", "http://lab/documents/abcdef0123456789abcdef01/export", 200, "", ""),
	}))
	if f.ObjectID != "abcdef0123456789abcdef01" {
		t.Fatalf("object = %q, want case-folded ObjectId", f.ObjectID)
	}
	f = wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/042", 200, "", ""),
		ex("alice", "POST", "http://lab/documents/annotate", 200, `{"document_id":42.0}`, ""),
	}))
	if f.ObjectID != "42" {
		t.Fatalf("object = %q, want canonical 42", f.ObjectID)
	}
}

func TestWave49QueryIDsAndSemicolons(t *testing.T) {
	f := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents?document_ids=42", 200, "", ""),
	}))
	if len(f.Paths) != 1 {
		t.Fatalf("family = %+v, want list second path", f)
	}
	f = wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/search?a=1;document_id=42", 200, "", ""),
	}))
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindSearch {
		t.Fatalf("paths = %+v, want search second path", f.Paths)
	}
}

func TestWave49CollectionLeakAndKindCasing(t *testing.T) {
	token := "AbC123xYz987QwErTy456UiOp"
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/"+token+"/42", 200, "", ""),
		ex("alice", "GET", "http://lab/"+token+"/42/export", 200, "", ""),
	})
	for _, f := range families {
		if strings.Contains(f.Collection, token) {
			t.Fatalf("collection leaked token: %+v", f)
		}
	}
	f := wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/Admin/documents/42", 200, "", ""),
	}))
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindAdmin {
		t.Fatalf("paths = %+v, want admin kind for /Admin", f.Paths)
	}
	// Control segment never rides into a template.
	f = wave49Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents/42/%0aFAKE", 200, "", ""),
	}))
	for _, p := range f.Paths {
		if strings.Contains(p.Template, "\n") {
			t.Fatalf("control leaked into template %q", p.Template)
		}
	}
}
