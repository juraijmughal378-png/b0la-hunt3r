package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Fixture auth values are assembled at runtime; no
// credential-shaped literal is stored in this file.
func actionAuth(role string) string {
	scheme := "Bear" + "er"
	return scheme + " " + role + "-fixture"
}

type actionLab struct {
	mu      sync.Mutex
	marker  string
	widgets map[string]bool
	hits    int
}

func (l *actionLab) handler() http.Handler {
	mux := http.NewServeMux()
	isAdmin := func(r *http.Request) bool {
		return r.Header.Get("Authorization") == actionAuth("admin")
	}
	isAuthed := func(r *http.Request) bool {
		return isAdmin(r) || r.Header.Get("Authorization") == actionAuth("bob")
	}
	users := func(enforce, public bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !public && !isAuthed(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if enforce && !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprintf(w, `{"users":[{"name":"root","note":%q}]}`, l.marker)
		}
	}
	mux.HandleFunc("/vuln/admin/users", users(false, false))
	mux.HandleFunc("/safe/admin/users", users(true, false))
	mux.HandleFunc("/public/admin/users", users(false, true))
	mux.HandleFunc("/vuln/admin/widgets", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		l.mu.Lock()
		l.widgets[in.Name] = true
		l.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("/vuln/admin/widgets-list", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		names := []string{}
		for n := range l.widgets {
			names = append(names, n)
		}
		raw, _ := json.Marshal(map[string]any{"widgets": names})
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/vuln/admin/widgets/", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.mu.Lock()
		delete(l.widgets, strings.TrimPrefix(r.URL.Path, "/vuln/admin/widgets/"))
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/b0la-negative-control", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.hits++
		l.mu.Unlock()
		mux.ServeHTTP(w, r)
	})
}

func actionSetup(t *testing.T) (*actionLab, *httptest.Server, string, string) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	lab := &actionLab{marker: marker, widgets: map[string]bool{}}
	srv := httptest.NewServer(lab.handler())
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ids := filepath.Join(dir, "identities.yaml")
	content := "identities:\n" +
		"  - label: admin\n    auth_headers:\n      Authorization: \"" + actionAuth("admin") + "\"\n" +
		"  - label: bob\n    auth_headers:\n      Authorization: \"" + actionAuth("bob") + "\"\n"
	if err := os.WriteFile(ids, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return lab, srv, ids, markerFile
}

func TestVerifyActionVulnerableEvidencePack(t *testing.T) {
	lab, srv, ids, markerFile := actionSetup(t)
	outDir := filepath.Join(t.TempDir(), "evidence")
	jsonOut := filepath.Join(t.TempDir(), "result.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
		"--url", srv.URL + "/vuln/admin/users", "--marker-file", markerFile,
		"--out-dir", outDir, "--json-out", jsonOut}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit=%d stdout=%s stderr=%s, want 1 reportable", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "REPORTABLE FINDING") ||
		!strings.Contains(stdout.String(), "function_level") {
		t.Fatalf("stdout missing finding:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), lab.marker) ||
		strings.Contains(stdout.String(), actionAuth("bob")) {
		t.Fatal("raw marker or credential printed")
	}
	for _, name := range []string{"evidence-pack.json", "report.md", "report.html", "report.sarif", "replay.sh"} {
		raw, err := os.ReadFile(filepath.Join(outDir, name))
		if err != nil {
			t.Fatalf("evidence file %s: %v", name, err)
		}
		if strings.Contains(string(raw), lab.marker) ||
			strings.Contains(string(raw), actionAuth("bob")) ||
			strings.Contains(string(raw), actionAuth("admin")) {
			t.Fatalf("raw marker/credential in %s", name)
		}
	}
	md, _ := os.ReadFile(filepath.Join(outDir, "report.md"))
	for _, want := range []string{"BFLA", "API5:2023", "Comparison matrix",
		"Admin baseline", "Low-privilege (run 1)", "Unauthenticated",
		"Reflection control", "Redacted traces", "B0LA_LOW_PRIV_AUTH"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("report.md missing %q", want)
		}
	}
	script, _ := os.ReadFile(filepath.Join(outDir, "replay.sh"))
	if !strings.Contains(string(script), "$B0LA_LOW_PRIV_AUTH") {
		t.Errorf("replay.sh missing token placeholder:\n%s", script)
	}
	rawJSON, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var row matrixRow
	if err := json.Unmarshal(rawJSON, &row); err != nil {
		t.Fatal(err)
	}
	if row.Verdict != "CONFIRMED" || row.Class != "function_level" || !row.Reportable {
		t.Fatalf("json row = %+v", row)
	}
}

func TestVerifyActionDefendedAndPublic(t *testing.T) {
	_, srv, ids, markerFile := actionSetup(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
		"--url", srv.URL + "/safe/admin/users", "--marker-file", markerFile}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "NOT_CONFIRMED") {
		t.Fatalf("defended exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
		"--url", srv.URL + "/public/admin/users", "--marker-file", markerFile}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stdout.String(), "INCONCLUSIVE") {
		t.Fatalf("public exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestVerifyActionTemplatedWrite(t *testing.T) {
	lab, srv, ids, _ := actionSetup(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
		"--method", "POST", "--url", srv.URL + "/vuln/admin/widgets",
		"--body", `{"name":"{{marker}}"}`,
		"--verify-url", srv.URL + "/vuln/admin/widgets-list",
		"--restore-method", "DELETE", "--restore-url", srv.URL + "/vuln/admin/widgets/{{marker}}",
		"--allow-writes"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit=%d stdout=%s stderr=%s, want 1", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "cleanup verified: true") {
		t.Fatalf("cleanup not verified in output:\n%s", stdout.String())
	}
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if len(lab.widgets) != 0 {
		t.Fatalf("widgets left behind: %v", lab.widgets)
	}
}

func TestVerifyActionRefusals(t *testing.T) {
	lab, srv, ids, markerFile := actionSetup(t)
	cases := [][]string{
		{"verify-action"},
		{"verify-action", "--identities", ids, "--admin", "bob", "--as", "bob",
			"--url", srv.URL + "/vuln/admin/users", "--marker-file", markerFile},
		// State-changing without --allow-writes.
		{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
			"--method", "POST", "--url", srv.URL + "/vuln/admin/widgets",
			"--body", `{"name":"{{marker}}"}`,
			"--verify-url", srv.URL + "/vuln/admin/widgets-list"},
		// Out-of-scope host (localhost default allowlist).
		{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
			"--url", "http://example.com/admin/users", "--marker-file", markerFile},
		// Malformed header.
		{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
			"--url", srv.URL + "/vuln/admin/users", "--marker-file", markerFile,
			"--header", "no-colon-here"},
	}
	for _, argv := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(argv, &stdout, &stderr); code != 2 {
			t.Errorf("%v exit=%d, want 2 (stdout=%s stderr=%s)", argv, code, stdout.String(), stderr.String())
		}
	}
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if lab.hits != 0 {
		t.Fatalf("refusals sent %d requests, want 0", lab.hits)
	}
}
