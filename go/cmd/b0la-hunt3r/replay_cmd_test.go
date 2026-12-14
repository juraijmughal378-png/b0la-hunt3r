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

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

func TestReplayCommandEndToEnd(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":"%s"}`, marker)
	})
	mux.HandleFunc("/safe/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alice-token" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":"%s"}`, marker)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	identitiesPath := filepath.Join(dir, "identities.yaml")
	err = os.WriteFile(identitiesPath, []byte(
		"identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer alice-token\"\n"+
			"  - label: bob\n    auth_headers:\n      Authorization: \"Bearer bob-token\"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(dir, "alice.json")
	err = recorder.DumpExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/vuln/notes/1", Status: 200,
			ResponseBody: `{"id":"note-1","body":"` + marker + `"}`},
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/safe/notes/1", Status: 200,
			ResponseBody: `{"id":"note-1","body":"` + marker + `"}`},
	}, exportPath)
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "evidence")
	var stdout, stderr bytes.Buffer
	code := run([]string{"replay", "--identities", identitiesPath,
		"--owner", "alice", "--as", "bob", "--out-dir", outDir, exportPath}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (finding present)\nstdout:\n%s\nstderr:\n%s", code, out, stderr.String())
	}
	if !strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "NOT_CONFIRMED") ||
		!strings.Contains(out, "reportable findings: 1") {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if strings.Contains(out, marker) {
		t.Fatal("raw canary marker printed by CLI")
	}
	for _, name := range []string{"evidence-pack.json", "report.md", "replay.sh"} {
		data, err := os.ReadFile(filepath.Join(outDir, name))
		if err != nil {
			t.Fatalf("evidence file %s: %v", name, err)
		}
		if strings.Contains(string(data), marker) || strings.Contains(string(data), "bob-token") {
			t.Fatalf("secret leaked into %s", name)
		}
	}
	// Usage errors.
	var so, se bytes.Buffer
	if code := run([]string{"replay"}, &so, &se); code != 2 {
		t.Fatalf("bare replay exit = %d, want 2", code)
	}
}
