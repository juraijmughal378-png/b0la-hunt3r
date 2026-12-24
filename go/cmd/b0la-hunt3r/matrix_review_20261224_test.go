package main

// Adversarial authz-matrix review (2026-12-24, lane AE):
// per-mode matrix verdicts through the real command —
// partial fix (read defended, write forgotten), fully
// defended, public read, shared read, fixed between the
// two clean runs, restore/cleanup failure on run 1 and
// run 2, and plan-kind refusals before traffic. Bound
// combines are lane X's rest_bound_review file; function
// rows are matrix_function_test.go. This file pins the
// matrix-level verdict/exit/cleanup contract per mode.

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

const matrixReviewMarker = "b0la-canary-0123456789abcdef0123456789abcdef"

// matrixReviewLab serves one note (id 1, body = marker)
// per mode prefix. Modes:
//
//	partial      GET owner-only, PUT any authenticated
//	defended     GET/PUT owner-only
//	public       GET anyone (incl. unauthenticated)
//	shared       GET alice+bob, unauthenticated refused
//	fixed2       bob PUT works once, then 403 (fix lands
//	             between the two clean runs)
//	restorefail1 owner PUT (restore) always 500
//	restorefail2 owner PUT works once, then 500
type matrixReviewLab struct {
	mu       sync.Mutex
	bodies   map[string]string
	bobPuts  map[string]int
	ownPuts  map[string]int
	requests int
}

func newMatrixReviewLab() *matrixReviewLab {
	return &matrixReviewLab{
		bodies:  map[string]string{},
		bobPuts: map[string]int{},
		ownPuts: map[string]int{},
	}
}

func (l *matrixReviewLab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 3 || parts[1] != "notes" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mode := parts[0]
		auth := r.Header.Get("Authorization")
		isOwner := auth == "Bearer alice-token"
		isBob := auth == "Bearer bob-token"
		l.mu.Lock()
		defer l.mu.Unlock()
		l.requests++
		body, ok := l.bodies[mode]
		if !ok {
			body = matrixReviewMarker
			l.bodies[mode] = body
		}
		switch r.Method {
		case http.MethodGet:
			allowed := isOwner
			switch mode {
			case "public":
				allowed = true
			case "shared":
				allowed = isOwner || isBob
			default: // partial/defended/write modes: owner-only read
				allowed = isOwner
			}
			if auth == "" && mode != "public" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"unauthenticated"}`)
				return
			}
			if !allowed {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprintf(w, `{"id":"1","body":%q}`, body)
		case http.MethodPut:
			var in struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if isOwner {
				l.ownPuts[mode]++
				if mode == "restorefail1" ||
					(mode == "restorefail2" && l.ownPuts[mode] > 1) {
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, `{"error":"restore failed"}`)
					return
				}
			} else if isBob {
				l.bobPuts[mode]++
				if mode == "defended" || mode == "public" || mode == "shared" ||
					(mode == "fixed2" && l.bobPuts[mode] > 1) {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"error":"forbidden"}`)
					return
				}
			} else {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			l.bodies[mode] = in.Body
			fmt.Fprintf(w, `{"id":"1","body":%q}`, in.Body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func matrixReviewRun(t *testing.T, srvURL string, checks []map[string]any) (int, []matrixRow, string) {
	t.Helper()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(matrixReviewMarker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	planPath := writePlan(t, dir, checks)
	jsonOut := filepath.Join(dir, "matrix.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath,
		"--json-out", jsonOut}, &stdout, &stderr)
	out := stdout.String()
	if strings.Contains(out, matrixReviewMarker) || strings.Contains(out, "bob-token") {
		t.Fatalf("secret leaked in matrix output:\n%s", out)
	}
	var rows []matrixRow
	if data, err := os.ReadFile(jsonOut); err == nil {
		if err := json.Unmarshal(data, &rows); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), matrixReviewMarker) {
			t.Fatal("raw marker leaked into matrix JSON")
		}
	}
	return code, rows, out + "\nSTDERR:\n" + stderr.String()
}

func matrixReviewWriteCheck(name, noteURL string) map[string]any {
	return map[string]any{
		"name": name, "read_url": noteURL, "write_method": "PUT",
		"write_url": noteURL, "write_body": `{"body":"pwned"}`,
		"restore_method": "PUT", "restore_url": noteURL,
		"restore_body": `{"body":"{{marker}}"}`,
	}
}

// The classic partial fix: read handler patched, write
// handler forgotten. One matrix must show both rows.
func TestMatrixReviewPartialFixTable(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	noteURL := srv.URL + "/partial/notes/1"
	code, rows, out := matrixReviewRun(t, srv.URL, []map[string]any{
		{"name": "read-other", "kind": "read", "read_url": noteURL},
		matrixReviewWriteCheck("put-other", noteURL),
	})
	if code != 1 || len(rows) != 2 {
		t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
	}
	if rows[0].Verdict != "NOT_CONFIRMED" || rows[0].Reportable || rows[0].Class != "" {
		t.Fatalf("defended read row wrong: %+v", rows[0])
	}
	if rows[1].Verdict != "CONFIRMED" || !rows[1].Reportable ||
		rows[1].Class != "object_write" || !rows[1].CleanupVerified {
		t.Fatalf("forgotten write row wrong: %+v", rows[1])
	}
}

func TestMatrixReviewDefendedAndPublic(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	code, rows, out := matrixReviewRun(t, srv.URL, []map[string]any{
		{"name": "read-defended", "kind": "read", "read_url": srv.URL + "/defended/notes/1"},
		matrixReviewWriteCheck("put-defended", srv.URL+"/defended/notes/1"),
		{"name": "read-public", "kind": "read", "read_url": srv.URL + "/public/notes/1"},
	})
	// Defended rows are NOT_CONFIRMED; the public row is
	// INCONCLUSIVE/public_access (broken auth is its own
	// problem, not BOLA proof), so the run exits 3.
	if code != 3 || len(rows) != 3 {
		t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
	}
	for _, row := range rows[:2] {
		if row.Verdict != "NOT_CONFIRMED" || row.Reportable || row.Candidate || row.Class != "" {
			t.Fatalf("defended row must be plain NOT_CONFIRMED: %+v", row)
		}
	}
	if rows[2].Verdict != "INCONCLUSIVE" || rows[2].Rule != "public_access" ||
		rows[2].Reportable || rows[2].Candidate || rows[2].Class != "" {
		t.Fatalf("public row wrong: %+v", rows[2])
	}
}

// Without a shared_with declaration (lane AK,
// matrix_shared_20261224_test.go), a canary object the
// owner legitimately shared with the accessed-as
// identity still confirms as object_read: the canary
// contract is "private object" unless the plan
// declares sharing.
func TestMatrixReviewSharedReadLimit(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	code, rows, out := matrixReviewRun(t, srv.URL, []map[string]any{
		{"name": "read-shared", "kind": "read", "read_url": srv.URL + "/shared/notes/1"},
	})
	if code != 1 || len(rows) != 1 || rows[0].Verdict != "CONFIRMED" || !rows[0].Reportable {
		t.Fatalf("shared-read limit changed: exit=%d rows=%+v\n%s", code, rows, out)
	}
}

// Fix lands between run 1 and run 2: combined verdict
// downgrades to INCONCLUSIVE, no candidate/reportable,
// class cleared, exit 3.
func TestMatrixReviewFixedBetweenRuns(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	code, rows, out := matrixReviewRun(t, srv.URL, []map[string]any{
		matrixReviewWriteCheck("put-fixed2", srv.URL+"/fixed2/notes/1"),
	})
	if code != 3 || len(rows) != 1 {
		t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
	}
	row := rows[0]
	if row.Verdict != "INCONCLUSIVE" || row.Reportable || row.Candidate || row.Class != "" {
		t.Fatalf("fixed-between-runs row wrong: %+v", row)
	}
}

// Restore failure on run 1: candidate only, no second
// clean run is attempted against dirty state.
func TestMatrixReviewRestoreFailsFirstRun(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	code, rows, out := matrixReviewRun(t, srv.URL, []map[string]any{
		matrixReviewWriteCheck("put-restorefail1", srv.URL+"/restorefail1/notes/1"),
	})
	if code != 3 || len(rows) != 1 {
		t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
	}
	row := rows[0]
	if row.Verdict != "CONFIRMED" || row.Reportable || !row.Candidate || row.CleanupVerified {
		t.Fatalf("restore-fail run1 row wrong: %+v", row)
	}
	lab.mu.Lock()
	bobPuts := lab.bobPuts["restorefail1"]
	lab.mu.Unlock()
	if bobPuts != 1 {
		t.Fatalf("second run attempted despite failed cleanup: bob PUTs=%d", bobPuts)
	}
}

// Restore failure only on run 2: the finding already
// reproduced twice, so it stays reportable (same
// contract as verify-write's run-2 cleanup warning),
// but cleanup_verified=false on the row, loudly.
func TestMatrixReviewRestoreFailsSecondRun(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	code, rows, out := matrixReviewRun(t, srv.URL, []map[string]any{
		matrixReviewWriteCheck("put-restorefail2", srv.URL+"/restorefail2/notes/1"),
	})
	if code != 1 || len(rows) != 1 {
		t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
	}
	row := rows[0]
	if row.Verdict != "CONFIRMED" || !row.Reportable || row.CleanupVerified {
		t.Fatalf("restore-fail run2 row wrong: %+v", row)
	}
	if !strings.Contains(row.Detail, "cleanup") {
		t.Fatalf("cleanup failure not in detail: %+v", row)
	}
}

// Plan-kind discipline: unknown kind and whitespace-
// padded "read" (which the runner would dispatch as a
// write) refuse at lint, before any traffic.
func TestMatrixReviewKindRefusalsPreTraffic(t *testing.T) {
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	defer srv.Close()
	for _, kind := range []string{"reed", " read ", "READS"} {
		code, _, out := matrixReviewRun(t, srv.URL, []map[string]any{
			{"name": "bad-kind", "kind": kind, "read_url": srv.URL + "/partial/notes/1",
				"write_method": "PUT", "write_url": srv.URL + "/partial/notes/1",
				"write_body": `{"body":"pwned"}`},
		})
		if code != 2 {
			t.Fatalf("kind %q exit=%d, want 2\n%s", kind, code, out)
		}
	}
	lab.mu.Lock()
	requests := lab.requests
	lab.mu.Unlock()
	if requests != 0 {
		t.Fatalf("refused plans sent %d requests", requests)
	}
}
