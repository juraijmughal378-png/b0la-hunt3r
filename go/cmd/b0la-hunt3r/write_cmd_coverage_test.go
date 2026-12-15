package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Planting must never save a marker file unless the
// owner read-back proves the marker is stored.
func TestPlantCanaryFailurePaths(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"7","body":"stored without marker"}`)
	})
	mux.HandleFunc("/notes/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"7","body":"no marker here"}`)
	})
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("/noid", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"body":"created but no id"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)

	cases := []struct {
		name       string
		createURL  string
		readURL    string
		wantCode   int
		wantStderr string
	}{
		{"read-back mismatch", srv.URL + "/notes", srv.URL + "/notes/{{id}}", 3, "NOT verified"},
		{"create 500", srv.URL + "/broken", srv.URL + "/notes/7", 1, "nothing planted"},
		{"no id for placeholder", srv.URL + "/noid", srv.URL + "/notes/{{id}}", 3, "no JSON id"},
	}
	for _, tc := range cases {
		markerFile := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".txt")
		var stdout, stderr bytes.Buffer
		code := run([]string{"plant-canary", "--identities", ids, "--owner", "alice",
			"--allow-writes", "--create-url", tc.createURL,
			"--create-body", `{"body":"{{marker}}"}`,
			"--read-url", tc.readURL, "--marker-file", markerFile}, &stdout, &stderr)
		if code != tc.wantCode {
			t.Errorf("%s: exit=%d, want %d (stderr=%s)", tc.name, code, tc.wantCode, stderr.String())
		}
		if !strings.Contains(stderr.String(), tc.wantStderr) {
			t.Errorf("%s: stderr %q lacks %q", tc.name, stderr.String(), tc.wantStderr)
		}
		if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
			t.Errorf("%s: marker file must not exist after failed planting", tc.name)
		}
	}

	// Existing marker file is never silently overwritten.
	existing := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(existing, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"plant-canary", "--identities", ids, "--owner", "alice",
		"--allow-writes", "--create-url", srv.URL + "/notes",
		"--create-body", `{"body":"{{marker}}"}`,
		"--read-url", srv.URL + "/notes/{{id}}", "--marker-file", existing}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("overwrite refusal exit=%d, want 2", code)
	}
	raw, _ := os.ReadFile(existing)
	if string(raw) != "keep me\n" {
		t.Fatal("existing marker file was overwritten")
	}
}

// A delete with a restore that recreates the object
// can run twice and become reportable.
func TestVerifyWriteDeleteWithRestoreReportable(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	_, id := plant(t, srv.URL, "/vuln", ids, markerFile)
	noteURL := srv.URL + "/vuln/notes/" + id

	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--read-url", noteURL,
		"--write-method", "DELETE", "--write-url", noteURL,
		"--restore-method", "PUT", "--restore-url", noteURL,
		"--restore-body", `{"body":"{{marker}}"}`}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 || !strings.Contains(out, "REPORTABLE FINDING") ||
		!strings.Contains(out, "object_delete") {
		t.Fatalf("exit=%d, want 1 reportable delete\nstdout:\n%s\nstderr:\n%s",
			code, out, stderr.String())
	}
}

// GraphQL mutations are state-transition POSTs: the
// same state verification must judge them.
func TestVerifyWriteGraphQLMutation(t *testing.T) {
	mux := http.NewServeMux()
	body := ""
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		raw := make([]byte, 8192)
		n, _ := r.Body.Read(raw)
		payload := string(raw[:n])
		switch {
		case strings.Contains(payload, "createNote"):
			// Extract marker from variables crudely.
			start := strings.Index(payload, "b0la-canary-")
			if start >= 0 {
				body = payload[start : start+len("b0la-canary-")+32]
			}
			fmt.Fprintf(w, `{"data":{"createNote":{"id":"g1","body":%q}}}`, body)
		case strings.Contains(payload, "deleteNote"):
			body = ""
			fmt.Fprint(w, `{"data":{"deleteNote":true}}`)
		default:
			fmt.Fprint(w, `{"data":{}}`)
		}
	})
	mux.HandleFunc("/notes/g1", func(w http.ResponseWriter, r *http.Request) {
		if body == "" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"g1","body":%q}`, body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	var stdout, stderr bytes.Buffer
	code := run([]string{"plant-canary", "--identities", ids, "--owner", "alice",
		"--allow-writes", "--create-url", srv.URL + "/graphql",
		"--create-body", `{"query":"mutation { createNote }","variables":{"body":"{{marker}}"}}`,
		"--read-url", srv.URL + "/notes/g1",
		"--marker-file", markerFile}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("plant exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--read-url", srv.URL + "/notes/g1",
		"--write-method", "POST", "--write-url", srv.URL + "/graphql",
		"--write-body", `{"query":"mutation { deleteNote(id: \"g1\") }"}`}, &stdout, &stderr)
	out := stdout.String()
	if code != 3 || !strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "CANDIDATE") {
		t.Fatalf("graphql delete exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
}

// A verify-write evidence pack must validate against
// the offline proof contract and carry every artefact.
func TestVerifyWritePackValidatesProofContract(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	_, id := plant(t, srv.URL, "/vuln", ids, markerFile)
	noteURL := srv.URL + "/vuln/notes/" + id
	outDir := filepath.Join(dir, "evidence")
	jsonOut := filepath.Join(dir, "result.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--read-url", noteURL,
		"--write-method", "PUT", "--write-url", noteURL, "--write-body", `{"body":"pwned"}`,
		"--restore-method", "PUT", "--restore-url", noteURL,
		"--restore-body", `{"body":"{{marker}}"}`,
		"--out-dir", outDir, "--json-out", jsonOut}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	for _, name := range []string{"evidence-pack.json", "report.md", "report.html", "report.sarif", "replay.sh"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("evidence artefact %s missing: %v", name, err)
		}
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"proof-contract", filepath.Join(outDir, "evidence-pack.json")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("proof-contract exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	raw, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"reportable": true`) ||
		!strings.Contains(string(raw), `"class": "object_write"`) {
		t.Fatalf("json-out wrong:\n%s", raw)
	}
}
