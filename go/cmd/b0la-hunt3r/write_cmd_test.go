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
)

// writeLab is an in-memory notes API. /vuln has no
// ownership check on write/delete; /safe enforces it.
type writeLab struct {
	mu    sync.Mutex
	notes map[string]string // id -> body
	next  int
}

func newWriteLab() *writeLab { return &writeLab{notes: map[string]string{}} }

func (l *writeLab) handler() http.Handler {
	mux := http.NewServeMux()
	handle := func(prefix string, enforce bool) {
		mux.HandleFunc(prefix+"/notes", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var in struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			l.mu.Lock()
			l.next++
			id := fmt.Sprintf("%d", l.next)
			l.notes[prefix+"/"+id] = in.Body
			l.mu.Unlock()
			w.Header().Set("ETag", `"v1"`)
			fmt.Fprintf(w, `{"id":%q,"body":%q}`, id, in.Body)
		})
		mux.HandleFunc(prefix+"/notes/", func(w http.ResponseWriter, r *http.Request) {
			id := strings.TrimPrefix(r.URL.Path, prefix+"/notes/")
			key := prefix + "/" + id
			isOwner := r.Header.Get("Authorization") == "Bearer alice-token"
			l.mu.Lock()
			defer l.mu.Unlock()
			switch r.Method {
			case http.MethodGet, "QUERY":
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"unauthenticated"}`)
					return
				}
				if enforce && !isOwner {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"error":"forbidden"}`)
					return
				}
				body, ok := l.notes[key]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, `{"error":"not found"}`)
					return
				}
				w.Header().Set("ETag", `"v1"`)
				fmt.Fprintf(w, `{"id":%q,"body":%q}`, id, body)
			case http.MethodPut:
				if enforce && !isOwner {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"error":"forbidden"}`)
					return
				}
				var in struct {
					Body string `json:"body"`
				}
				_ = json.NewDecoder(r.Body).Decode(&in)
				l.notes[key] = in.Body
				fmt.Fprintf(w, `{"id":%q,"body":%q}`, id, in.Body)
			case http.MethodDelete:
				if enforce && !isOwner {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"error":"forbidden"}`)
					return
				}
				delete(l.notes, key)
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		})
	}
	handle("/vuln", false)
	handle("/safe", true)
	return mux
}

func writeIdentities(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "identities.yaml")
	err := os.WriteFile(path, []byte(
		"identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer alice-token\"\n"+
			"  - label: bob\n    auth_headers:\n      Authorization: \"Bearer bob-token\"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func plant(t *testing.T, srvURL, prefix, identitiesPath, markerFile string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run([]string{"plant-canary", "--identities", identitiesPath, "--owner", "alice",
		"--allow-writes", "--create-url", srvURL + prefix + "/notes",
		"--create-body", `{"body":"{{marker}}"}`,
		"--read-url", srvURL + prefix + "/notes/{{id}}",
		"--marker-file", markerFile}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("plant-canary exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	raw, err := os.ReadFile(markerFile)
	if err != nil {
		t.Fatal(err)
	}
	marker := strings.TrimSpace(string(raw))
	if strings.Contains(stdout.String(), marker) {
		t.Fatal("raw marker printed by plant-canary")
	}
	if info, err := os.Stat(markerFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("marker file mode = %v, err=%v; want 0600", info.Mode().Perm(), err)
	}
	// Object id is printed for the operator.
	var id string
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(line, "object id:") {
			id = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	if id == "" {
		t.Fatalf("no object id in plant output:\n%s", stdout.String())
	}
	return marker, id
}

func TestPlantAndVerifyWriteVulnerable(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	marker, id := plant(t, srv.URL, "/vuln", ids, markerFile)
	noteURL := srv.URL + "/vuln/notes/" + id
	outDir := filepath.Join(dir, "evidence")

	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--read-url", noteURL,
		"--write-method", "PUT", "--write-url", noteURL, "--write-body", `{"body":"pwned by bob"}`,
		"--restore-method", "PUT", "--restore-url", noteURL, "--restore-body", `{"body":"{{marker}}"}`,
		"--out-dir", outDir}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 {
		t.Fatalf("verify-write exit=%d, want 1 (reportable)\nstdout:\n%s\nstderr:\n%s", code, out, stderr.String())
	}
	if !strings.Contains(out, "REPORTABLE FINDING") || !strings.Contains(out, "object_write") ||
		!strings.Contains(out, "cleanup verified: true") {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if strings.Contains(out, marker) {
		t.Fatal("raw marker printed by verify-write")
	}
	report, err := os.ReadFile(filepath.Join(outDir, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "bob modified alice's private object") ||
		!strings.Contains(string(report), "State verification (write/delete)") ||
		strings.Contains(string(report), marker) || strings.Contains(string(report), "bob-token") {
		t.Fatalf("evidence report wrong or leaking:\n%s", report)
	}
	script, err := os.ReadFile(filepath.Join(outDir, "replay.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "WARNING: this replays a state-changing write") {
		t.Fatalf("replay script lacks destructive warning:\n%s", script)
	}
}

func TestVerifyWriteDefendedAndDeleteCandidate(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)

	// Defended: bob's PUT is refused, state unchanged.
	markerFile := filepath.Join(dir, "marker-safe.txt")
	_, id := plant(t, srv.URL, "/safe", ids, markerFile)
	noteURL := srv.URL + "/safe/notes/" + id
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--read-url", noteURL,
		"--write-method", "PUT", "--write-url", noteURL, "--write-body", `{"body":"pwned"}`},
		&stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "NOT_CONFIRMED (-)") ||
		strings.Contains(stdout.String(), "NOT_CONFIRMED (object_") {
		t.Fatalf("defended exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Vulnerable DELETE without restore: candidate only.
	markerFile2 := filepath.Join(dir, "marker-del.txt")
	_, id2 := plant(t, srv.URL, "/vuln", ids, markerFile2)
	delURL := srv.URL + "/vuln/notes/" + id2
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile2, "--read-url", delURL,
		"--write-method", "DELETE", "--write-url", delURL}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stdout.String(), "CANDIDATE only") ||
		!strings.Contains(stdout.String(), "object_delete") {
		t.Fatalf("delete candidate exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestWriteCommandRefusals(t *testing.T) {
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	cases := [][]string{
		{"plant-canary"},
		{"verify-write"},
		// No --allow-writes opt-in.
		{"plant-canary", "--identities", ids, "--owner", "alice",
			"--create-url", "http://127.0.0.1:1/notes", "--create-body", `{"body":"{{marker}}"}`,
			"--read-url", "http://127.0.0.1:1/notes/1", "--marker-file", filepath.Join(dir, "m.txt")},
		{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
			"--marker-file", filepath.Join(dir, "m.txt"), "--read-url", "http://127.0.0.1:1/notes/1",
			"--write-method", "DELETE", "--write-url", "http://127.0.0.1:1/notes/1"},
		// Same identity both sides.
		{"verify-write", "--identities", ids, "--owner", "alice", "--as", "alice", "--allow-writes",
			"--marker-file", filepath.Join(dir, "m.txt"), "--read-url", "http://127.0.0.1:1/notes/1",
			"--write-method", "DELETE", "--write-url", "http://127.0.0.1:1/notes/1"},
		// Create body without the marker placeholder.
		{"plant-canary", "--identities", ids, "--owner", "alice", "--allow-writes",
			"--create-url", "http://127.0.0.1:1/notes", "--create-body", `{"body":"hello"}`,
			"--read-url", "http://127.0.0.1:1/notes/1", "--marker-file", filepath.Join(dir, "m.txt")},
	}
	for _, argv := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(argv, &stdout, &stderr); code != 2 {
			t.Errorf("%v exit=%d, want 2 (stdout=%s stderr=%s)", argv[0], code, stdout.String(), stderr.String())
		}
	}
}

func TestExtractObjectIDShapes(t *testing.T) {
	cases := map[string]string{
		`{"id":7}`:         "7",
		`{"id":"abc-123"}`: "abc-123",
		`{"_id":"64f1"}`:   "64f1",
		`{"uuid":"u-1"}`:   "u-1",
		// Juice Shop create shape, found live 2026-12-16.
		`{"status":"success","data":{"id":42,"UserId":3}}`: "42",
		`{"result":{"object":{"id":"nested"}}}`:            "nested",
		`[{"id":9}]`:                                       "9",
		`{"id":1000000}`:                                   "1000000",
		`{"data":{"UserId":3,"basketId":5}}`:               "",
		`{"id":""}`:                                        "",
		`{"id":null}`:                                      "",
		`not json`:                                         "",
		`{"a":{"b":{"c":{"d":{"id":1}}}}}`:                 "",
		`{"id":"  spaced  "}`:                              "spaced",
		// Top level wins over a nested wrapper id.
		`{"id":1,"data":{"id":2}}`: "1",
	}
	for body, want := range cases {
		if got := extractObjectID(body); got != want {
			t.Errorf("extractObjectID(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestVerifyWriteMarkerlessRefusesIgnoredFlags(t *testing.T) {
	code, _, errOut := runCLI("verify-write",
		"--identities", "x.yaml", "--owner", "alice", "--as", "bob",
		"--allow-writes", "--read-url", "http://127.0.0.1:3000/rest/basket/1",
		"--write-url", "http://127.0.0.1:3000/api/BasketItems/2",
		"--object-token", `"id":2,"BasketId":1`,
		"--control-token", `"id":3,"BasketId":1`,
		"--json-out", "/tmp/should-not-exist.json")
	if code != 2 || !strings.Contains(errOut, "not supported in markerless mode") {
		t.Fatalf("exit=%d err=%s", code, errOut)
	}
}
