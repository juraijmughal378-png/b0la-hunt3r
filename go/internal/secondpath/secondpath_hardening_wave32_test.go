package secondpath

// Hardening extra wave32 CB (2026-12-20): reviewer
// second pass over the wave5 hardening.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave32ReviewerSecondPass(t *testing.T) {
	cases := []struct {
		name string
		exs  []models.Exchange
	}{
		{"query ids[]", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "GET", "http://lab/documents?ids[]=42&ids[]=43", 200, "", ""),
		}},
		{"query document_id[0]", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "GET", "http://lab/documents?document_id[0]=42", 200, "", ""),
		}},
		{"form body", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "POST", "http://lab/documents/annotate", 200, "document_id=42&note=x", ""),
		}},
		{"form ids[] bulk", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "POST", "http://lab/documents/batch", 200, "ids[]=42&ids[]=43", ""),
		}},
		{"braced uuid path", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/{550e8400-e29b-41d4-a716-446655440000}", 200, "", ""),
			ex("alice", "GET", "http://lab/documents/export", 200, "", `{"id":"550e8400-e29b-41d4-a716-446655440000"}`),
		}},
		{"32hex case", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/ABCDEF0123456789ABCDEF0123456789", 200, "", ""),
			ex("alice", "GET", "http://lab/documents/export", 200, "", `{"ref":"abcdef0123456789abcdef0123456789"}`),
		}},
		{"big int body", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/9999999999999999999", 200, "", ""),
			ex("alice", "GET", "http://lab/documents/export", 200, "", `{"id":9999999999999999999}`),
		}},
		{"zw padded id body", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "POST", "http://lab/documents/annotate", 200, "{\"document_id\":\"\\u200b42\"}", ""),
		}},
		{"objects document_id bulk", []models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "POST", "http://lab/documents/batch", 200, `{"items":[{"document_id":42},{"document_id":43}]}`, ""),
		}},
	}
	for _, tc := range cases {
		f := Analyze(tc.exs)
		if len(f) != 1 || len(f[0].Paths) != 1 {
			t.Errorf("MISS %s -> %+v", tc.name, f)
			continue
		}
		if tc.name == "form ids[] bulk" || tc.name == "objects document_id bulk" {
			if f[0].Paths[0].Kind != KindBulk || f[0].Paths[0].MaxBatch != 2 {
				t.Errorf("MISS bulk kind %s -> %+v", tc.name, f[0].Paths)
			}
		}
	}
	// acronym kind tokens
	for tmpl, want := range map[string]string{
		"/APIAdmin/documents/{id}":   KindAdmin,
		"/documents/{id}/XMLExport":  KindExport,
		"/documents/{id}/JSONSearch": KindSearch,
	} {
		if got := classifyKind(tmpl, "GET", false, false); got != want {
			t.Errorf("classifyKind(%s)=%s want %s", tmpl, got, want)
		}
	}
	// query bulk batch size via Analyze kind
	f := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents?ids=42,43", 200, "", ""),
	})
	if len(f) != 1 || len(f[0].Paths) != 1 || f[0].Paths[0].Kind != KindBulk {
		t.Errorf("MISS query bulk kind -> %+v", f)
	}
}

// Negative controls: prose bodies and lone ID pairs are
// neither object references nor bulk calls.
func TestWave32NegativeControls(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "POST", "http://lab/documents/annotate", 200, "note=a=b&x=1", ""),
	})
	if len(families) != 0 {
		t.Fatalf("prose body invented a family: %+v", families)
	}
	if got := batchSize("document_id=42&note=x"); got != 0 {
		t.Fatalf("lone form id counted bulk: %d", got)
	}
	if got := batchSize("ids[]=42&ids[]=43"); got != 2 {
		t.Fatalf("form ids[] batch = %d, want 2", got)
	}
	if got := batchSize(`{"items":[{"valid":1},{"valid":2}]}`); got != 0 {
		t.Fatalf("valid-key objects counted bulk: %d", got)
	}
	f := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents?document_id=42", 200, "", ""),
	})
	if len(f) != 1 || len(f[0].Paths) != 1 || f[0].Paths[0].Kind == KindBulk {
		t.Fatalf("lone query id misclassified: %+v", f)
	}
}
