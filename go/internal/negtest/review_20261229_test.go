package negtest

import (
	"strings"
	"testing"
)

// The three artefacts must describe the same body: a
// non-UTF-8 request body survives Go %q and shell
// quoting byte-for-byte but JSON manifest rendering
// silently replaces the invalid bytes, so the manifest
// audits a different request than the suites send.
func TestReview20261229NonUTF8BodyRefused(t *testing.T) {
	finding := Finding{
		Method: "POST", URLTemplate: "/api/orders/{id}",
		ObjectID: "42", Owner: "alice", Attacker: "bob",
		RequestBody: "abc\xffdef",
	}
	if _, err := Generate([]Finding{finding}, Options{}); err == nil {
		t.Fatal("non-UTF-8 body generated a suite whose manifest diverges")
	}
	// Positive control: valid UTF-8 body generates and
	// the manifest carries it exactly.
	finding.RequestBody = `{"note":"café"}`
	suite, err := Generate([]Finding{finding}, Options{})
	if err != nil {
		t.Fatalf("valid UTF-8 body refused: %v", err)
	}
	if !strings.Contains(suite.Manifest, "café") {
		t.Fatalf("manifest does not carry the body exactly: %s", suite.Manifest)
	}
}
