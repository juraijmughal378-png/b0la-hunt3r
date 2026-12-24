package main

// Shared-object declaration (2026-12-24, lane AK):
// shared_with naming the accessed-as identity
// downgrades read/write/function rows to
// INCONCLUSIVE/shared_baseline with no traffic;
// naming only other identities changes nothing;
// unknown labels refuse before traffic; unknown plan
// fields stay refused.

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func matrixSharedRun(t *testing.T, checks []map[string]any) (int, []matrixRow, string, *matrixReviewLab) {
	t.Helper()
	lab := newMatrixReviewLab()
	srv := httptest.NewServer(lab.handler())
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ids := filepath.Join(dir, "identities.yaml")
	content := "identities:\n" +
		"  - label: alice\n    auth_headers:\n      Authorization: \"Bearer " + "alice-" + "token\"\n" +
		"  - label: bob\n    auth_headers:\n      Authorization: \"Bearer " + "bob-" + "token\"\n" +
		"  - label: carol\n    auth_headers:\n      Authorization: \"Bearer " + "carol-" + "token\"\n"
	if err := os.WriteFile(ids, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(matrixReviewMarker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Rewrite placeholder URLs to this lab.
	raw, err := json.Marshal(map[string]any{"checks": checks})
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("LAB"), []byte(srv.URL))
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	jsonOut := filepath.Join(dir, "matrix.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath,
		"--json-out", jsonOut}, &stdout, &stderr)
	var rows []matrixRow
	if data, err := os.ReadFile(jsonOut); err == nil {
		if err := json.Unmarshal(data, &rows); err != nil {
			t.Fatal(err)
		}
	}
	return code, rows, stdout.String() + "\nSTDERR:\n" + stderr.String(), lab
}

func TestMatrixSharedReadWriteDowngradeNoTraffic(t *testing.T) {
	write := matrixReviewWriteCheck("put-shared", "LAB/partial/notes/1")
	write["shared_with"] = []string{"bob"}
	code, rows, out, lab := matrixSharedRun(t, []map[string]any{
		{"name": "read-shared", "kind": "read", "read_url": "LAB/shared/notes/1",
			"shared_with": []string{"carol", "bob"}},
		write,
	})
	if code != 3 || len(rows) != 2 {
		t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
	}
	for _, row := range rows {
		if row.Verdict != "INCONCLUSIVE" || row.Rule != "shared_baseline" ||
			row.Reportable || row.Candidate || row.Class != "" || !row.CleanupVerified {
			t.Fatalf("shared row wrong: %+v", row)
		}
		if !strings.Contains(row.Detail, "shared_with") ||
			!strings.Contains(row.Detail, "no traffic") {
			t.Fatalf("shared detail missing declaration/no-traffic: %+v", row)
		}
	}
	lab.mu.Lock()
	requests := lab.requests
	lab.mu.Unlock()
	if requests != 0 {
		t.Fatalf("shared checks sent %d requests, want 0", requests)
	}
}

func TestMatrixSharedWithOtherIdentityStillConfirms(t *testing.T) {
	// Shared with carol only: bob is not a sharee, so
	// the shared lab read still confirms for bob.
	code, rows, out, _ := matrixSharedRun(t, []map[string]any{
		{"name": "read-shared-carol", "kind": "read", "read_url": "LAB/shared/notes/1",
			"shared_with": []string{"carol"}},
	})
	if code != 1 || len(rows) != 1 || rows[0].Verdict != "CONFIRMED" || !rows[0].Reportable {
		t.Fatalf("non-sharee must still confirm: exit=%d rows=%+v\n%s", code, rows, out)
	}
}

func TestMatrixSharedFunctionDowngradeNoTraffic(t *testing.T) {
	lab, srv, ids, markerFile := actionSetup(t)
	dir := filepath.Dir(ids)
	planPath := writePlan(t, dir, []map[string]any{
		{"name": "admin-users-shared", "kind": "function",
			"url": srv.URL + "/vuln/admin/users", "method": "GET",
			"shared_with": []string{"bob"}},
	})
	jsonOut := filepath.Join(dir, "matrix.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "admin", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath,
		"--json-out", jsonOut}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	data, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var rows []matrixRow
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Verdict != "INCONCLUSIVE" ||
		rows[0].Rule != "shared_baseline" || rows[0].Reportable ||
		rows[0].Kind != "function" || rows[0].Method != "GET" {
		t.Fatalf("shared function row wrong: %+v", rows)
	}
	if hits := labHits(lab); hits != 0 {
		t.Fatalf("shared function check sent %d requests, want 0", hits)
	}
}

func TestMatrixSharedUnknownLabelRefusedPreTraffic(t *testing.T) {
	code, rows, out, lab := matrixSharedRun(t, []map[string]any{
		{"name": "read-shared-typo", "kind": "read", "read_url": "LAB/shared/notes/1",
			"shared_with": []string{"bobb"}},
	})
	if code != 2 || len(rows) != 0 || !strings.Contains(out, "shared_with") {
		t.Fatalf("unknown shared label must refuse: exit=%d rows=%+v\n%s", code, rows, out)
	}
	lab.mu.Lock()
	requests := lab.requests
	lab.mu.Unlock()
	if requests != 0 {
		t.Fatalf("refused plan sent %d requests", requests)
	}
}

func TestMatrixSharedStrictPlanFields(t *testing.T) {
	// Misspelled declaration and duplicate entries are
	// refused by plan lint before traffic; the field
	// itself is known (not an unknown-field error).
	for name, check := range map[string]map[string]any{
		"misspelled": {"name": "read-x", "kind": "read", "read_url": "LAB/shared/notes/1",
			"shared_wtih": []string{"bob"}},
		"duplicate": {"name": "read-x", "kind": "read", "read_url": "LAB/shared/notes/1",
			"shared_with": []string{"bob", "Bob"}},
		"blank": {"name": "read-x", "kind": "read", "read_url": "LAB/shared/notes/1",
			"shared_with": []string{" "}},
	} {
		t.Run(name, func(t *testing.T) {
			code, rows, out, lab := matrixSharedRun(t, []map[string]any{check})
			if code != 2 || len(rows) != 0 {
				t.Fatalf("exit=%d rows=%+v\n%s", code, rows, out)
			}
			lab.mu.Lock()
			requests := lab.requests
			lab.mu.Unlock()
			if requests != 0 {
				t.Fatalf("invalid plan sent %d requests", requests)
			}
		})
	}
}
