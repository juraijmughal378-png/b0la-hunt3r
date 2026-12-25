package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AI adversarial review, 2026-12-25. Each case was
// confirmed against the pre-fix code first.

func TestLaneAISensitiveCollectionIsNotAnObject(t *testing.T) {
	u := "123e4567-e89b-12d3-a456-426614174000"
	for _, collection := range []string{"sessions", "password-reset", "tokens", "csrf"} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/"+collection+"/"+u, 200),
			ex("bob", "DELETE", "http://lab/"+collection+"/"+u, 200),
		})
		if len(got) != 0 {
			t.Fatalf("%s family = %+v, want none (credential, not object)", collection, got)
		}
	}
	// A document under an auth prefix is still a document.
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/auth/documents/9", 200),
		ex("bob", "PUT", "http://lab/auth/documents/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("auth/documents verdict = %q, want cross succeeded", f.Verdict)
	}
}

func TestLaneAIReadLikeTailHonesty(t *testing.T) {
	// Compound read-like actions are reads, not writes.
	for _, action := range []string{"export-all", "exportAll", "download-report", "search/results", "preview-image"} {
		f := wave3Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/9", 200),
			ex("bob", "POST", "http://lab/documents/9/"+action, 200),
		}))
		if f.Writes != 0 || f.Verdict != VerdictUnexercised {
			t.Fatalf("POST %s = %+v, want read-only family", action, f)
		}
	}
	// A write glued behind a read-like word is a write.
	for _, action := range []string{"export/delete", "exportAndDelete", "validate-and-save", "search/remove"} {
		f := wave3Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/documents/9", 200),
			ex("bob", "POST", "http://lab/documents/9/"+action, 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded {
			t.Fatalf("POST %s verdict = %q, want cross succeeded", action, f.Verdict)
		}
	}
}

func TestLaneAIDisguisedLabelAndSecretLabel(t *testing.T) {
	// An invisible tag character must not split one
	// identity into two and fabricate a cross write.
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice\U000e0061", "GET", "http://lab/documents/9", 200),
		ex("alice", "PUT", "http://lab/documents/9", 200),
	}))
	if f.CrossWrites != 0 || len(f.Identities) != 1 {
		t.Fatalf("tag-split identity = %+v, want one identity, no cross", f)
	}
	// Provider-key-shaped labels redact like sibling modules.
	secret := "sk-" + "abc123def456"
	f = wave3Only(t, Analyze([]models.Exchange{
		ex(secret, "GET", "http://lab/documents/9", 200),
	}))
	blob := strings.Join(f.Identities, " ") + f.Detail()
	if strings.Contains(blob, secret) {
		t.Fatalf("secret label leaked: %q", blob)
	}
}
