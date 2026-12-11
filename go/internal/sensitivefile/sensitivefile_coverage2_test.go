package sensitivefile

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were onlyRefused's empty list,
// fileKind's empty segments, hasBackupSuffix's
// no-suffix return, and endpointTemplate's
// token-segment fold.
func TestOnlyRefusedEmpty(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty statuses must not be refused-only")
	}
	if !onlyRefused([]int{401, 403}) {
		t.Fatalf("401/403 must be refused-only")
	}
	if onlyRefused([]int{401, 200}) {
		t.Fatalf("refusal mixed with success must not be refused-only")
	}
}

func TestFileKindEdges(t *testing.T) {
	if kind, ok := fileKind(nil); ok || kind != "" {
		t.Fatalf("empty segments = (%q, %v)", kind, ok)
	}
	if hasBackupSuffix(".env") {
		t.Fatalf("plain name must have no backup suffix")
	}
	if !hasBackupSuffix(".env.bak") || !hasBackupSuffix(".env.old") || !hasBackupSuffix(".env.swp") {
		t.Fatalf("backup suffixes must match")
	}
	if kind, ok := fileKind([]string{".git", "config"}); !ok || kind != KindGit {
		t.Fatalf(".git/config = (%q, %v)", kind, ok)
	}
}

func TestEndpointTemplateTokenSegment(t *testing.T) {
	// A JWT-shaped path segment folds to {redacted}
	// so no credential value lands in an entry.
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsY"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/files/"+jwt+"/.env", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if !strings.Contains(entries[0].Endpoint, "{redacted}") {
		t.Fatalf("endpoint = %q, want {redacted}", entries[0].Endpoint)
	}
	if strings.Contains(entries[0].Endpoint, jwt) {
		t.Fatalf("endpoint must not carry the token: %q", entries[0].Endpoint)
	}
}
