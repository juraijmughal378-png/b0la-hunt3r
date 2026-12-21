package secondpath

// Hardening extra wave 5 (2026-12-20): Go-style ID/IDs
// key initialisms, comma-string and id-array bulk
// spellings, nested array scalars are data not object
// references, compound/plural kind segments, q[] search.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave5Only(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

func TestWave5InitialismIDKeys(t *testing.T) {
	if !isIDKey("documentID") || !isIDKey("userID") ||
		!isIDsKey("documentIDs") || isIDKey("VOID") ||
		isIDKey("valid") || hintOf("documentID") != "document" ||
		hintOf("documentIDs") != "document" {
		t.Fatal("ID/IDs initialism key rule wrong")
	}
	f := wave5Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "POST", "http://lab/documents/annotate", 200, `{"documentID":42}`, ""),
	}))
	if len(f.Paths) != 1 {
		t.Fatalf("family = %+v, want annotate second path", f)
	}
	if got := batchSize(`{"documentIDs":[42,43]}`); got != 2 {
		t.Fatalf("batchSize documentIDs = %d, want 2", got)
	}
}

func TestWave5BulkSpellings(t *testing.T) {
	for _, body := range []string{
		`{"ids":"42,43"}`,
		`{"document_id":[42,43]}`,
		`{"document_id":"42, 43"}`,
	} {
		if got := batchSize(body); got != 2 {
			t.Fatalf("batchSize(%s) = %d, want 2", body, got)
		}
		f := wave5Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "POST", "http://lab/documents/batch", 200, body, ""),
		}))
		if len(f.Paths) != 1 || f.Paths[0].Kind != KindBulk ||
			f.Paths[0].MaxBatch != 2 {
			t.Fatalf("body %s paths = %+v, want bulk of 2", body, f.Paths)
		}
	}
	// Query comma list under a singular id key joins too.
	f := wave5Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents?document_id=42,43", 200, "", ""),
	}))
	if len(f.Paths) != 1 {
		t.Fatalf("family = %+v, want list second path", f)
	}
}

func TestWave5NestedArrayScalarsAreData(t *testing.T) {
	// Tags/scores in a nested array must not invent an
	// object family; a bare top-level ID list still does,
	// and a bare ObjectId anywhere still names its object.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents", 200, "", `{"tags":["red"],"scores":[42]}`),
		ex("alice", "GET", "http://lab/documents/export", 200, "", `{"tags":["red"],"scores":[42]}`),
	})
	if len(families) != 0 {
		t.Fatalf("nested array scalars invented families: %+v", families)
	}
	f := wave5Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/abcdef0123456789abcdef01", 200, "", ""),
		ex("alice", "GET", "http://lab/documents/export", 200, "",
			`{"refs":["abcdef0123456789abcdef01"]}`),
	}))
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindExport {
		t.Fatalf("paths = %+v, want export via bare ObjectId", f.Paths)
	}
}

func TestWave5CompoundKindSegments(t *testing.T) {
	cases := []struct {
		url  string
		kind string
	}{
		{"http://lab/documents/42/export-pdf", KindExport},
		{"http://lab/documents/42/exports", KindExport},
		{"http://lab/admin-panel/documents/42", KindAdmin},
		{"http://lab/adminPanel/documents/42", KindAdmin},
		{"http://lab/search-results?document_id=42", KindSearch},
		{"http://lab/documents/42/research", KindNested},
	}
	for _, tc := range cases {
		f := wave5Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "GET", tc.url, 200, "", ""),
		}))
		if len(f.Paths) != 1 || f.Paths[0].Kind != tc.kind {
			t.Fatalf("%s paths = %+v, want kind %s", tc.url, f.Paths, tc.kind)
		}
	}
	// q[] is a search query; the route is a search path.
	f := wave5Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/lookup?document_id=42&q[]=x", 200, "", ""),
	}))
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindSearch {
		t.Fatalf("paths = %+v, want search via q[]", f.Paths)
	}
	// Compound verb segment is not the collection.
	if got := templateCollection("/documents/export-all"); got != "documents" {
		t.Fatalf("templateCollection = %q, want documents", got)
	}
}
