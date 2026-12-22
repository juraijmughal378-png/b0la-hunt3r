package negtest

import (
	"strings"
	"testing"
)

// Regression tests for the 2026-12-22 security/correctness
// review.

func TestReviewShellBodyCannotReadLocalFile(t *testing.T) {
	// curl --data-binary "@/path" uploads the local file;
	// the generated script must send the body literally.
	suite, err := Generate([]Finding{{
		Method: "POST", URLTemplate: "/api/v1/orders/{id}", ObjectID: "42",
		Owner: "alice", Attacker: "bob",
		RequestBody: "@/etc/passwd",
	}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(suite.ShellScript, `--data-binary "$_rq_body"`) {
		t.Fatal("shell artefact must not use --data-binary (@file upload)")
	}
	if !strings.Contains(suite.ShellScript, "--data-raw") {
		t.Fatal("shell artefact must send the body with --data-raw")
	}
	if !strings.Contains(suite.ShellScript, `'@/etc/passwd'`) {
		t.Fatal("request body must still be embedded as a quoted literal")
	}
}

func TestReviewTemplateEncodedTraversalRejected(t *testing.T) {
	for _, tmpl := range []string{
		"/api/%2e%2e/admin",
		"/api/%2E%2E/admin",
		"/api/.%2e/admin",
		"/api/orders%2f..%2fadmin",
		"/api/orders%2Fadmin",
		"/api/%5c..%5cadmin",
	} {
		_, err := Generate([]Finding{{
			Method: "GET", URLTemplate: tmpl,
			Owner: "alice", Attacker: "bob",
		}}, Options{})
		if err == nil {
			t.Errorf("template %q must be rejected (encoded traversal)", tmpl)
		}
	}
	// Ordinary escapes stay legal.
	if _, err := Generate([]Finding{{
		Method: "GET", URLTemplate: "/api/my%20orders/{id}", ObjectID: "42",
		Owner: "alice", Attacker: "bob",
	}}, Options{}); err != nil {
		t.Errorf("ordinary percent-escape must stay legal: %v", err)
	}
}
