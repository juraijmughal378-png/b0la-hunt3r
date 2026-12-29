package grpcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: an encoded slash (%2F) inside one
// path segment is not route structure. It must not
// fabricate a service/method pair (sensitive or
// reflection verdicts), and a token split into short
// chunks by %2F must not print chunk by chunk. Plain
// and percent-encoded-letter spellings still judge.
func TestReview20261229EncodedSlashIsNotRouteStructure(t *testing.T) {
	ct := "application/grpc"
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/x%2Fpkg.UserService%2FDeleteUser",
			200), ct),
		withReqCT(ex("alice", "POST",
			"https://api.example.test/x%2Fgrpc.reflection.v1.ServerReflection%2FServerReflectionInfo",
			200), ct),
	})
	seen := verdicts(entries)
	if seen[VerdictSensitive] || seen[VerdictReflection] {
		t.Fatalf("encoded slash fabricated verdicts: %+v", entries)
	}
	if !seen[VerdictMethod] {
		t.Fatalf("content-type inventory lost: %+v", entries)
	}

	chunks := []string{"Ab3dEf", "Gh7jKl", "Mn9pQr", "St2vWx", "Yz4aBc"}
	joined := strings.Join(chunks, "")
	entries = Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/pkg.Svc/Get"+
				strings.Join(chunks, "%2F"), 200), ct),
	})
	for _, e := range entries {
		rendered := e.Template + " " + e.Service + " " +
			e.RPCMethod + " " + e.Detail()
		for _, chunk := range chunks {
			if strings.Contains(rendered, chunk) {
				t.Fatalf("token chunk %q of %q printed: %+v",
					chunk, joined, e)
			}
		}
	}

	// Positive controls: the plain sensitive method and
	// its percent-encoded-letter spelling still flag.
	for _, rawURL := range []string{
		"https://api.example.test/pkg.UserService/DeleteUser",
		"https://api.example.test/pkg.UserService/%44eleteUser",
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", rawURL, 200),
		})
		if !verdicts(entries)[VerdictSensitive] {
			t.Fatalf("%s: sensitive method missed: %+v", rawURL, entries)
		}
	}
}
