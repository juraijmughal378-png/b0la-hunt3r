package depgraph

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-30 wave3: secret redaction judged only
// the raw spelling, so a percent-encoded credential in a
// path segment (%73%6b-proj-…, sk%2Dproj-…,
// password%3D…) printed verbatim in the returned graph —
// one trivial decode from the secret the plain spelling
// redacts. Ordinary percent-encoded route segments are
// the positive control and keep their spelling.
func TestReview20261230PercentEncodedSecretRedacted(t *testing.T) {
	const secret = "SECRETVALUE123"
	for _, path := range []string{
		"/api/%73%6b-proj-" + secret + "/{postId}",
		"/api/sk%2Dproj%2D" + secret + "/{postId}",
		"/api/password%3D" + secret + "/{postId}",
		"/api/password%3A" + secret + "/{postId}",
		"/api/%70assword=" + secret + "/{postId}",
		"/api/token%253D" + secret + "/{postId}",
	} {
		op := displayOperation(models.Operation{
			Method: "GET", Path: path, OperationID: "getPost"})
		if strings.Contains(op.Path, secret) {
			t.Errorf("encoded secret leaked in path %q (from %q)", op.Path, path)
		}
		if !strings.Contains(op.Path, "{postId}") {
			t.Errorf("parameter lost in path %q (from %q)", op.Path, path)
		}
	}
	// The same encoded spelling as an operationId or a
	// producer field name must not print either.
	if got := displayName("%73%6b-proj-" + secret); strings.Contains(got, secret) {
		t.Errorf("encoded secret leaked in name %q", got)
	}
	// Positive controls: ordinary encoded segments and a
	// non-credential name=value segment keep their exact
	// spelling.
	for _, path := range []string{
		"/api/%70osts/{postId}",
		"/api/file%2Dname/{postId}",
		"/api/discount=10/{postId}",
		"/api/a%3Db/{postId}",
	} {
		op := displayOperation(models.Operation{
			Method: "GET", Path: path, OperationID: "getPost"})
		if op.Path != path {
			t.Errorf("control path = %q, want unchanged %q", op.Path, path)
		}
	}
}
