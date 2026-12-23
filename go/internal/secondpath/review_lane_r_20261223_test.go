package secondpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane R adversarial review, 2026-12-23. Each case was
// confirmed against the pre-fix code first.

func TestReviewRCrossHostFamiliesDoNotMerge(t *testing.T) {
	// documents/42 on two applications fabricated one
	// family with an unchecked export second path.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://a.test/documents/42", 200, "", ""),
		ex("alice", "GET", "http://b.test/documents/42/export", 200, "", ""),
	}); len(got) != 0 {
		t.Fatalf("cross-host families = %+v, want none", got)
	}
	// Same host spellings still merge: case, trailing
	// dot, default port, loopback forms.
	for _, pair := range [][2]string{
		{"http://LAB.test/documents/42", "http://lab.test./documents/42/export"},
		{"http://lab.test:80/documents/42", "http://lab.test/documents/42/export"},
		{"http://127.0.0.1:3000/documents/42", "http://localhost:3000/documents/42/export"},
		{"https://lab.test/documents/42", "http://lab.test/documents/42/export"},
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200, "", ""),
			ex("alice", "GET", pair[1], 200, "", ""),
		}); len(got) != 1 {
			t.Fatalf("pair %v families = %+v, want 1", pair, got)
		}
	}
	// A different port is a different application.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab.test:3000/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab.test:4000/documents/42/export", 200, "", ""),
	}); len(got) != 0 {
		t.Fatalf("cross-port families = %+v, want none", got)
	}
}

func TestReviewRSensitiveIDsNeverFamilies(t *testing.T) {
	u := "aaaaaaaa-1111-4111-8111-111111111111"
	// A session UUID in a login response, a session_id
	// query value and a /sessions/<uuid> route each
	// fabricated a family printing the credential.
	for _, exchanges := range [][]models.Exchange{
		{
			ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
			ex("alice", "POST", "http://lab/login", 200, "", `{"session_token":"`+u+`"}`),
		},
		{
			ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
			ex("alice", "GET", "http://lab/me?session_id="+u, 200, "", ""),
		},
		{
			ex("alice", "GET", "http://lab/sessions/"+u, 200, "", ""),
			ex("alice", "GET", "http://lab/sessions/"+u+"/export", 200, "", ""),
		},
		{
			ex("alice", "GET", "http://lab/documents/"+u, 200, "", ""),
			ex("alice", "POST", "http://lab/login", 200, "", `{"session":{"id":"`+u+`"}}`),
		},
	} {
		if got := Analyze(exchanges); len(got) != 0 {
			t.Fatalf("sensitive exchanges %+v produced %+v", exchanges, got)
		}
	}
	// A named object ID under an auth wrapper still
	// counts, and lookalike names stay collectable.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "POST", "http://lab/documents/annotate", 200,
			`{"auth":{"document_id":42}}`, ""),
	})
	if len(got) != 1 {
		t.Fatalf("auth-wrapped document_id families = %+v, want 1", got)
	}
	if isSensitiveName("author_id") || isSensitiveName("tokenizer_id") ||
		isSensitiveName("secretary_id") || !isSensitiveName("PHPSESSID") ||
		!isSensitiveName("connect.sid") {
		t.Fatal("sensitive-name lookalikes misjudged")
	}
}

func TestReviewRPublicSharedKindAndLabelRedaction(t *testing.T) {
	// Explicitly public/shared routes classified as a
	// generic unchecked second path.
	for _, url := range []string{
		"http://lab/public/documents/42",
		"http://lab/shared/documents/42",
		"http://lab/documents/42/share",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
			ex("alice", "GET", url, 200, "", ""),
		})
		if len(got) != 1 || len(got[0].Paths) != 1 ||
			got[0].Paths[0].Kind != KindPublic {
			t.Fatalf("%s families = %+v, want public kind", url, got)
		}
		if !strings.Contains(got[0].Paths[0].Detail("42"), "public or shared") {
			t.Fatalf("detail = %q", got[0].Paths[0].Detail("42"))
		}
	}
	// Secret/email identity labels printed raw in
	// Identities; distinct labels stay distinct.
	got := Analyze([]models.Exchange{
		ex("alice@example.com", "GET", "http://lab/documents/42", 200, "", ""),
		ex("bob@example.com", "GET", "http://lab/documents/42/export", 200, "", ""),
	})
	if len(got) != 1 || len(got[0].Paths) != 1 {
		t.Fatalf("families = %+v", got)
	}
	blob := strings.Join(got[0].Paths[0].Identities, " ")
	if strings.Contains(blob, "@") || !strings.Contains(blob, "{redacted}~") {
		t.Fatalf("identities leaked: %q", blob)
	}
	if normalizeLabel("alice@example.com") == normalizeLabel("bob@example.com") {
		t.Fatal("distinct redacted labels merged")
	}
}

func TestReviewREncodedSlashAndDetailScrub(t *testing.T) {
	// %2F forged the nested export template.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/documents/42", 200, "", ""),
		ex("alice", "GET", "http://lab/documents/42%2Fexport", 200, "", ""),
	}); len(got) != 0 {
		t.Fatalf("encoded-slash families = %+v, want none", got)
	}
	// Hand-built Detail templates printed verbatim,
	// newline and short secret included.
	d := SecondPath{Template: "GET /x/SHORTSECRET\nFAKE", Kind: KindOther}.Detail("42")
	if strings.Contains(d, "\n") || strings.Contains(d, "FAKE") {
		t.Fatalf("detail leaked: %q", d)
	}
	f := Family{ObjectID: "42", Primary: "GET /documents/42?token=SHORTSECRET",
		Paths: []SecondPath{{}}, Verdict: VerdictUnchecked}.Detail()
	if strings.Contains(f, "SHORTSECRET") || !strings.Contains(f, "/documents/{id}") {
		t.Fatalf("family detail = %q", f)
	}
}
