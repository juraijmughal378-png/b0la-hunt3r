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

// Wave 8A (2026-12-22) cmd class print honesty: only a
// CONFIRMED verdict earns a finding class in print, JSON
// rows and the matrix summary. The oracle keeps the
// would-be class internally on INCONCLUSIVE decisions
// (function_level / object_write / object_delete), and
// matrix/action/write cleared it only beside
// NOT_CONFIRMED — so an inconclusive run printed and
// exported a finding class, and a matrix write whose
// second clean run did not reproduce kept the first
// run's CONFIRMED verdict, class and candidate flag.

func wave8aRow(t *testing.T, path string) matrixRow {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var row matrixRow
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	return row
}

func TestWave8AActionInconclusiveNoClass(t *testing.T) {
	_, srv, ids, markerFile := actionSetup(t)
	jsonOut := filepath.Join(t.TempDir(), "result.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-action", "--identities", ids, "--admin", "admin", "--as", "bob",
		"--url", srv.URL + "/public/admin/users", "--marker-file", markerFile,
		"--json-out", jsonOut}, &stdout, &stderr)
	out := stdout.String()
	if code != 3 || !strings.Contains(out, "INCONCLUSIVE (-,") ||
		strings.Contains(out, "function_level") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
	row := wave8aRow(t, jsonOut)
	if row.Verdict != "INCONCLUSIVE" || row.Class != "" ||
		row.Reportable || row.Candidate {
		t.Fatalf("json row = %+v, want INCONCLUSIVE with no class/candidate", row)
	}
}

// wave8aWriteLab: owner read serves the marker; the
// cross-identity write is throttled (429) and the object
// is unchanged, which the write oracle judges
// INCONCLUSIVE (authorization never judged), not a
// finding and not a defence.
func TestWave8AWriteInconclusiveNoClass(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			fmt.Fprintf(w, `{"id":"1","body":%q}`, marker)
		case r.Header.Get("Authorization") == "Bearer bob-token":
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":"slow down"}`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonOut := filepath.Join(dir, "result.json")
	noteURL := srv.URL + "/notes/1"
	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--read-url", noteURL,
		"--write-method", "PUT", "--write-url", noteURL, "--write-body", `{"body":"pwned"}`,
		"--json-out", jsonOut}, &stdout, &stderr)
	out := stdout.String()
	if code != 3 || !strings.Contains(out, "INCONCLUSIVE (-)") ||
		strings.Contains(out, "object_write") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
	row := wave8aRow(t, jsonOut)
	if row.Verdict != "INCONCLUSIVE" || row.Class != "" ||
		row.Reportable || row.Candidate {
		t.Fatalf("json row = %+v, want INCONCLUSIVE with no class/candidate", row)
	}
}

func TestWave8AMatrixFunctionInconclusiveNoClass(t *testing.T) {
	_, srv, ids, markerFile := actionSetup(t)
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	planJSON := fmt.Sprintf(`{"checks":[{"name":"admin-users-public","kind":"function",`+
		`"method":"GET","url":%q}]}`, srv.URL+"/public/admin/users")
	if err := os.WriteFile(plan, []byte(planJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonOut := filepath.Join(dir, "matrix.json")
	mdOut := filepath.Join(dir, "matrix.md")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "admin", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", plan,
		"--json-out", jsonOut, "--md-out", mdOut}, &stdout, &stderr)
	out := stdout.String()
	if code != 3 ||
		!strings.Contains(out, "admin-users-public | GET | INCONCLUSIVE | - | false |") ||
		strings.Contains(out, "function_level") ||
		!strings.Contains(out, "candidates (confirmed once): 0  inconclusive: 1") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
	raw, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var rows []matrixRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Verdict != "INCONCLUSIVE" ||
		rows[0].Class != "" || rows[0].Reportable || rows[0].Candidate {
		t.Fatalf("rows = %+v, want one INCONCLUSIVE row with no class/candidate", rows)
	}
	md, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(md), "function_level") {
		t.Fatalf("matrix report prints a finding class beside INCONCLUSIVE:\n%s", md)
	}
}

// A matrix write confirmed on run 1 but refused on the
// second clean run is INCONCLUSIVE (not reproduced): the
// row, print line and summary must not keep run 1's
// CONFIRMED verdict, class or candidate flag.
func TestWave8AMatrixFlakyWriteSecondRunHonesty(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	body := marker
	bobPuts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		isBob := r.Header.Get("Authorization") == "Bearer bob-token"
		switch r.Method {
		case http.MethodGet:
			fmt.Fprintf(w, `{"id":"1","body":%q}`, body)
		case http.MethodPut:
			var in struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if isBob {
				bobPuts++
				if bobPuts > 1 {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"error":"forbidden"}`)
					return
				}
			}
			body = in.Body
			fmt.Fprintf(w, `{"id":"1","body":%q}`, body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noteURL := srv.URL + "/notes/1"
	plan := filepath.Join(dir, "plan.json")
	planJSON := fmt.Sprintf(`{"checks":[{"name":"put-other","kind":"write",`+
		`"read_url":%q,"write_method":"PUT","write_url":%q,`+
		`"write_body":"{\"body\":\"pwned\"}",`+
		`"restore_method":"PUT","restore_url":%q,`+
		`"restore_body":"{\"body\":\"{{marker}}\"}"}]}`,
		noteURL, noteURL, noteURL)
	if err := os.WriteFile(plan, []byte(planJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonOut := filepath.Join(dir, "matrix.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", plan,
		"--json-out", jsonOut}, &stdout, &stderr)
	out := stdout.String()
	if code != 3 ||
		!strings.Contains(out, "put-other | PUT | INCONCLUSIVE | - | false |") ||
		strings.Contains(out, "object_write") ||
		!strings.Contains(out, "candidates (confirmed once): 0  inconclusive: 1") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
	raw, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var rows []matrixRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Verdict != "INCONCLUSIVE" ||
		rows[0].Class != "" || rows[0].Reportable || rows[0].Candidate ||
		!strings.Contains(rows[0].Detail, "not reproduced") {
		t.Fatalf("rows = %+v, want INCONCLUSIVE, no class/candidate, not-reproduced detail", rows)
	}
}
