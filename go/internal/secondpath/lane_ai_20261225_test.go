package secondpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AI adversarial review, 2026-12-25. Each case was
// confirmed against the pre-fix code first.

func TestLaneAIHintVetoesLongIDAttribution(t *testing.T) {
	u := "123e4567-e89b-12d3-a456-426614174000"
	// user_id positively names a different resource; the
	// long-ID rule must not turn it into a document path.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
		ex("alice", "POST", "http://lab/admin/impersonate", 200, `{"user_id":"`+u+`"}`, ""),
	}); len(got) != 0 {
		t.Fatalf("user_id attribution = %+v, want none", got)
	}
	// A bare UUID under a metadata key is metadata.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
		ex("alice", "GET", "http://lab/me", 200, "", `{"etag":"`+u+`"}`),
	}); len(got) != 0 {
		t.Fatalf("etag attribution = %+v, want none", got)
	}
	// A matching hint still attributes.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
		ex("alice", "POST", "http://lab/documents/annotate", 200, `{"document_id":"`+u+`"}`, ""),
	}); len(got) != 1 {
		t.Fatalf("document_id attribution = %+v, want one family", got)
	}
}

func TestLaneAISecretShapedIDNeverPrints(t *testing.T) {
	secret := "sk-live-" + "abc123def456ghi789"
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/"+secret, 200, "", ""),
		ex("alice", "GET", "http://lab/documents/"+secret+"/export", 200, "", ""),
	})
	if len(got) != 1 {
		t.Fatalf("families = %+v, want one", got)
	}
	blob := got[0].ObjectID + got[0].Collection + got[0].Primary + got[0].Detail()
	for _, p := range got[0].Paths {
		blob += p.Template + p.Detail(got[0].ObjectID)
	}
	if strings.Contains(blob, secret) {
		t.Fatalf("secret-shaped ID leaked: %q", blob)
	}
}

func TestLaneAISameOperationIsNotSecondPath(t *testing.T) {
	for _, pair := range [][2]models.Exchange{
		{ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "HEAD", "http://lab/documents/42", 200, "", "")},
		{ex("alice", "DELETE", "http://lab/documents/42", 200, "", ""),
			ex("alice", "POST", "http://lab/documents/42?_method=DELETE", 200, "", "")},
	} {
		if got := Analyze(pair[:]); len(got) != 0 {
			t.Fatalf("same-operation pair = %+v, want no family", got)
		}
	}
	// Collection case spelling is one family.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/Documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents/42/export", 200, "", ""),
	}); len(got) != 1 || got[0].Collection != "documents" {
		t.Fatalf("case-split collection = %+v, want one documents family", got)
	}
}

func TestLaneAIPrimaryAndProofHonesty(t *testing.T) {
	// The admin detail route is the second path, not the
	// primary, however short its template.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/admin/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/api/v1/documents/42", 200, "", ""),
	})
	if len(got) != 1 || got[0].Primary != "GET /api/v1/documents/{id}" ||
		len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindAdmin {
		t.Fatalf("admin primary inversion = %+v", got)
	}
	// A path that only ever refused named the object; it
	// is not proven to have served it.
	got = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("bob", "GET", "http://lab/documents/42/export", 403, "", ""),
	})
	if len(got) != 1 || len(got[0].Paths) != 1 {
		t.Fatalf("refusal-only family = %+v", got)
	}
	p := got[0].Paths[0]
	if p.SuccessEvidence || !p.CheckEvidence {
		t.Fatalf("path evidence = %+v, want check only", p)
	}
	if d := p.Detail("42"); !strings.Contains(d, "names object") ||
		!strings.Contains(d, "do not prove it ever served") {
		t.Fatalf("refusal-only detail overclaims: %q", d)
	}
}
