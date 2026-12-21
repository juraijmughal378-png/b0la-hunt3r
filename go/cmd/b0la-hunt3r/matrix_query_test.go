package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// QUERY read check confirms on the vulnerable lab and
// is refused with a mutation-shaped body before traffic.
func TestAuthzMatrixQueryRead(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	_, id := plant(t, srv.URL, "/vuln", ids, markerFile)
	noteURL := srv.URL + "/vuln/notes/" + id
	runPlan := func(body string) (int, string) {
		plan := map[string]any{"checks": []map[string]any{
			{"name": "query-other", "kind": "read", "read_method": "QUERY",
				"read_url": noteURL, "read_body": body},
		}}
		raw, _ := json.Marshal(plan)
		planPath := filepath.Join(dir, "plan.json")
		if err := os.WriteFile(planPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice",
			"--as", "bob", "--allow-writes", "--marker-file", markerFile,
			"--plan", planPath}, &stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}
	code, out := runPlan(`{"filter":{"id":1}}`)
	if code != 1 || !strings.Contains(out, "query-other | QUERY | CONFIRMED | object_read | true") {
		t.Fatalf("QUERY read exit=%d out=%s", code, out)
	}
	code, out = runPlan(`{"action":"delete","id":1}`)
	// Plan-lint refuses before any traffic.
	if code != 2 || !strings.Contains(out, "plan failed lint") {
		t.Fatalf("mutation QUERY body should fail lint, exit=%d out=%s", code, out)
	}
}

// A server that mutates on QUERY: owner re-read hash
// moves, verdict downgrades to INCONCLUSIVE.
func TestAuthzMatrixQueryMutatingServer(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	mutated := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "QUERY" {
			// Idempotent mutation on first QUERY: the
			// pre-QUERY GET baseline is the only thing
			// that can catch this.
			mutated = true
			_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
			return
		}
		if mutated {
			_, _ = w.Write([]byte(`{"id":"1","body":"changed"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := map[string]any{"checks": []map[string]any{
		{"name": "query-other", "kind": "read", "read_method": "QUERY",
			"read_url": srv.URL + "/notes/1", "read_body": `{"filter":{"id":1}}`},
	}}
	raw, _ := json.Marshal(plan)
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice",
		"--as", "bob", "--allow-writes", "--marker-file", markerFile,
		"--plan", planPath}, &stdout, &stderr)
	out := stdout.String()
	if code == 1 || !strings.Contains(out, "INCONCLUSIVE") ||
		!strings.Contains(out, "QUERY read leg changed owner state") {
		t.Fatalf("mutating QUERY exit=%d out=%s stderr=%s", code, out, stderr.String())
	}
}
