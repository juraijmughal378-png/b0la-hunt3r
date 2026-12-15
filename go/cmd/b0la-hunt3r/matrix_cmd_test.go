package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthzMatrixEndToEnd(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	marker, id := plant(t, srv.URL, "/vuln", ids, markerFile)
	noteURL := srv.URL + "/vuln/notes/" + id

	plan := map[string]any{"checks": []map[string]any{
		{"name": "put-other", "read_url": noteURL, "write_method": "PUT",
			"write_url": noteURL, "write_body": `{"body":"pwned"}`,
			"restore_method": "PUT", "restore_url": noteURL,
			"restore_body": `{"body":"{{marker}}"}`},
		{"name": "delete-other", "read_url": noteURL, "write_method": "DELETE",
			"write_url": noteURL},
	}}
	raw, _ := json.Marshal(plan)
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	jsonOut := filepath.Join(dir, "matrix.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath,
		"--json-out", jsonOut}, &stdout, &stderr)
	out := stdout.String()
	// PUT confirms twice (reportable); DELETE then
	// confirms once as candidate. Exit 1: a reportable
	// finding exists.
	if code != 1 {
		t.Fatalf("exit=%d, want 1\nstdout:\n%s\nstderr:\n%s", code, out, stderr.String())
	}
	if !strings.Contains(out, "put-other | PUT | CONFIRMED | object_write | true") ||
		!strings.Contains(out, "delete-other | DELETE | CONFIRMED | object_delete | false") ||
		!strings.Contains(out, "reportable findings: 1  candidates (confirmed once): 1") {
		t.Fatalf("unexpected matrix output:\n%s", out)
	}
	if strings.Contains(out, marker) {
		t.Fatal("raw marker printed by authz-matrix")
	}
	data, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatal(err)
	}
	var rows []matrixRow
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !rows[0].Reportable || !rows[1].Candidate {
		t.Fatalf("matrix JSON rows wrong: %+v", rows)
	}
	if strings.Contains(string(data), marker) || strings.Contains(string(data), "bob-token") {
		t.Fatal("secret leaked into matrix JSON")
	}
	// Refusals.
	for _, argv := range [][]string{
		{"authz-matrix"},
		{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
			"--marker-file", markerFile, "--plan", planPath}, // no --allow-writes
	} {
		var so, se bytes.Buffer
		if code := run(argv, &so, &se); code != 2 {
			t.Errorf("%v exit=%d, want 2", argv, code)
		}
	}
}

func TestAuthzMatrixReadCheckAndPlantExport(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	exportPath := filepath.Join(dir, "alice-export.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"plant-canary", "--identities", ids, "--owner", "alice",
		"--allow-writes", "--create-url", srv.URL + "/vuln/notes",
		"--create-body", `{"body":"{{marker}}"}`,
		"--read-url", srv.URL + "/vuln/notes/{{id}}",
		"--marker-file", markerFile, "--out-export", exportPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("plant exit=%d stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(exportPath); err != nil {
		t.Fatalf("owner export not written: %v", err)
	}
	// The export feeds the read-side replay command:
	// bob reading alice's note leaks the marker.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"replay", "--identities", ids, "--owner", "alice", "--as", "bob",
		exportPath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "CONFIRMED") {
		t.Fatalf("replay on planted export exit=%d stdout=%s stderr=%s",
			code, stdout.String(), stderr.String())
	}
	// Matrix read check on the same object.
	raw, _ := os.ReadFile(exportPath)
	_ = raw
	var id string
	for _, line := range strings.Split(stdout.String(), "\n") {
		_ = line
	}
	// Recover the note URL from the export file name
	// convention used by plant output is not available
	// here; re-plant is unnecessary — read the marker
	// file's sibling state via a fresh plan using the
	// first note id created in this lab (id "1").
	id = "1"
	noteURL := srv.URL + "/vuln/notes/" + id
	plan := map[string]any{"checks": []map[string]any{
		{"name": "read-other", "kind": "read", "read_url": noteURL},
	}}
	planRaw, _ := json.Marshal(plan)
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, planRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile, "--plan", planPath}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 || !strings.Contains(out, "read-other | GET | CONFIRMED | object_read | true") {
		t.Fatalf("matrix read exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
}

// Concurrent workers over separate canary objects keep
// plan order in the matrix.
func TestAuthzMatrixWorkers(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	var checks []map[string]any
	for i := 0; i < 3; i++ {
		markerFile := filepath.Join(dir, "marker"+string(rune('a'+i))+".txt")
		_, id := plant(t, srv.URL, "/vuln", ids, markerFile)
		noteURL := srv.URL + "/vuln/notes/" + id
		checks = append(checks, map[string]any{
			"name": "put-" + id, "read_url": noteURL, "write_method": "PUT",
			"write_url": noteURL, "write_body": `{"body":"pwned"}`,
			"restore_method": "PUT", "restore_url": noteURL,
			"restore_body": `{"body":"{{marker}}"}`, "marker_file": markerFile,
		})
	}
	raw, _ := json.Marshal(map[string]any{"checks": checks})
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", filepath.Join(dir, "markera.txt"),
		"--plan", planPath, "--workers", "3"}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 || !strings.Contains(out, "reportable findings: 3") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out, stderr.String())
	}
	i1 := strings.Index(out, "put-1")
	i2 := strings.Index(out, "put-2")
	i3 := strings.Index(out, "put-3")
	if !(i1 >= 0 && i1 < i2 && i2 < i3) {
		t.Fatalf("rows out of plan order:\n%s", out)
	}
	var so, se bytes.Buffer
	if code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", filepath.Join(dir, "markera.txt"),
		"--plan", planPath, "--workers", "99"}, &so, &se); code != 2 {
		t.Fatalf("workers=99 exit=%d, want 2", code)
	}
}

// The finding store dedupes reportable findings
// across runs: first run NEW, second run known.
func TestAuthzMatrixFindingStore(t *testing.T) {
	srv := httptest.NewServer(newWriteLab().handler())
	defer srv.Close()
	dir := t.TempDir()
	ids := writeIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	_, id := plant(t, srv.URL, "/vuln", ids, markerFile)
	noteURL := srv.URL + "/vuln/notes/" + id
	plan := map[string]any{"checks": []map[string]any{
		{"name": "put-other", "read_url": noteURL, "write_method": "PUT",
			"write_url": noteURL, "write_body": `{"body":"pwned"}`,
			"restore_method": "PUT", "restore_url": noteURL,
			"restore_body": `{"body":"{{marker}}"}`},
	}}
	raw, _ := json.Marshal(plan)
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(dir, "findings.json")
	for runNo, want := range []string{"NEW finding: put-other", "known finding"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice", "--as", "bob",
			"--allow-writes", "--marker-file", markerFile, "--plan", planPath,
			"--store", storePath}, &stdout, &stderr)
		if code != 1 || !strings.Contains(stdout.String(), want) {
			t.Fatalf("run %d exit=%d stdout=%s stderr=%s", runNo+1, code, stdout.String(), stderr.String())
		}
	}
}
