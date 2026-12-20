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
	packDirs, err := filepath.Glob(filepath.Join(outDir, "finding-*"))
	if err != nil || len(packDirs) != 1 {
		t.Fatalf("pack dirs %v err %v", packDirs, err)
	}
	for _, name := range []string{"evidence-pack.json", "report.md", "replay.sh"} {
		data, err := os.ReadFile(filepath.Join(packDirs[0], name))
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

// 2026-12-20 live bug: two reportable findings wrote
// into the same --out-dir and the second pack silently
// overwrote the first. Each finding now gets its own
// finding-<n>-<slug> subdirectory.
func TestReplayMultipleFindingsKeepSeparatePacks(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, path := range []string{"/vuln/notes/1", "/vuln/notes/2"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"body":"%s"}`, marker)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	identitiesPath := filepath.Join(dir, "identities.yaml")
	if err := os.WriteFile(identitiesPath, []byte(
		"identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer alice-token\"\n"+
			"  - label: bob\n    auth_headers:\n      Authorization: \"Bearer bob-token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(dir, "alice.json")
	if err := recorder.DumpExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/vuln/notes/1", Status: 200,
			ResponseBody: `{"body":"` + marker + `"}`},
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/vuln/notes/2", Status: 200,
			ResponseBody: `{"body":"` + marker + `"}`},
	}, exportPath); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "evidence")
	var stdout, stderr bytes.Buffer
	code := run([]string{"replay", "--identities", identitiesPath,
		"--owner", "alice", "--as", "bob", "--out-dir", outDir, exportPath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "reportable findings: 2") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	packDirs, err := filepath.Glob(filepath.Join(outDir, "finding-*"))
	if err != nil || len(packDirs) != 2 {
		t.Fatalf("want 2 pack dirs, got %v err %v", packDirs, err)
	}
	urls := map[string]bool{}
	for _, d := range packDirs {
		data, err := os.ReadFile(filepath.Join(d, "evidence-pack.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), marker) {
			t.Fatal("raw marker in pack")
		}
		for _, suffix := range []string{"/vuln/notes/1", "/vuln/notes/2"} {
			if strings.Contains(string(data), suffix) {
				urls[suffix] = true
			}
		}
	}
	if !urls["/vuln/notes/1"] || !urls["/vuln/notes/2"] {
		t.Fatalf("both findings must keep packs, urls=%v", urls)
	}
}

func TestEvidencePackDirNameFoldsIDs(t *testing.T) {
	ex := models.Exchange{Method: "GET",
		URL: "http://127.0.0.1/identity/api/v2/vehicle/d9dddd1b-7bd1-4c4d-918c-e76859e70e2d/location"}
	name := evidencePackDirName(1, ex)
	if strings.Contains(name, "d9dddd1b") {
		t.Fatalf("pack dir carries object ID: %s", name)
	}
	if !strings.Contains(name, "vehicle") || !strings.Contains(name, "location") {
		t.Fatalf("pack dir lost route shape: %s", name)
	}
}

func TestEvidencePackDirNameSanitisesMethodAndShortIDs(t *testing.T) {
	ex := models.Exchange{Method: "../../../tmp/evil",
		URL: "http://127.0.0.1/users/abc123/profile"}
	name := evidencePackDirName(1, ex)
	if strings.Contains(name, "/") || strings.Contains(name, "..") {
		t.Fatalf("pack dir traverses: %s", name)
	}
	if strings.Contains(name, "abc123") {
		t.Fatalf("short ID segment verbatim: %s", name)
	}
}
