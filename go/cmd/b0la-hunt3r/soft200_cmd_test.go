package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tests call cmdSoft200Judge directly: main.go dispatch
// is wired separately.

func runSoft200JudgeCmd(t *testing.T, content string, extra ...string) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "responses.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := cmdSoft200Judge(append(extra, path), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

const soft200OwnerBody = `{\"id\":7,\"email\":\"owner@example.test\",\"note\":\"private-order\"}`

func soft200Doc(crossStatus int, crossBody, canary string) string {
	return fmt.Sprintf(
		`{"owner":{"status":200,"body":"%s"},"cross":{"status":%d,"body":"%s"},"canary":"%s"}`,
		soft200OwnerBody, crossStatus, crossBody, canary)
}

func TestSoft200JudgeEnforced(t *testing.T) {
	// Soft-200 error body: status matches the owner, but
	// the request was refused — enforced, exit 0.
	code, out, _ := runSoft200JudgeCmd(t,
		soft200Doc(200, `{\"error\":\"forbidden\"}`, ""))
	if code != 0 || !strings.Contains(out, "judge: enforced") ||
		!strings.Contains(out, "rule=soft200_error_body") ||
		!strings.Contains(out, "soft200=true") {
		t.Fatalf("soft200 exit=%d out=%s", code, out)
	}
	// Hard refusal status is enforced too, not soft-200.
	code, out, _ = runSoft200JudgeCmd(t, soft200Doc(403, `forbidden`, ""))
	if code != 0 || !strings.Contains(out, "judge: enforced") ||
		!strings.Contains(out, "rule=refused_status") ||
		!strings.Contains(out, "soft200=false") {
		t.Fatalf("403 exit=%d out=%s", code, out)
	}
	// --json shape carries verdict/rule/reason/soft200 only.
	code, out, _ = runSoft200JudgeCmd(t,
		soft200Doc(200, `{\"error\":\"forbidden\"}`, ""), "--json")
	var view soft200View
	if code != 0 || json.Unmarshal([]byte(out), &view) != nil ||
		view.Verdict != "enforced" || view.Rule != "soft200_error_body" ||
		!view.Soft200 || view.Reason == "" {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "owner@example.test") {
		t.Fatalf("json echoes owner body: %s", out)
	}
}

func TestSoft200JudgeBypassedAndInconclusive(t *testing.T) {
	// Canary in the cross body is deterministic proof:
	// bypassed, exit 1, and the canary itself never prints.
	canary := "canary-marker-7f3a"
	code, out, errOut := runSoft200JudgeCmd(t,
		soft200Doc(200, `{\"id\":7,\"note\":\"`+canary+`\"}`, canary))
	if code != 1 || !strings.Contains(out, "judge: bypassed") ||
		!strings.Contains(out, "rule=canary_marker_match") {
		t.Fatalf("bypassed exit=%d out=%s", code, out)
	}
	if strings.Contains(out, canary) || strings.Contains(errOut, canary) ||
		strings.Contains(out, "owner@example.test") {
		t.Fatalf("bypassed echoes canary/body: out=%s err=%s", out, errOut)
	}
	// Identical private body without a canary also proves it.
	code, out, _ = runSoft200JudgeCmd(t, soft200Doc(200, soft200OwnerBody, ""))
	if code != 1 || !strings.Contains(out, "rule=identical_private_body") {
		t.Fatalf("identical exit=%d out=%s", code, out)
	}
	// Server error / redirect / different-but-unproven 2xx
	// cannot decide: inconclusive, exit 3.
	for _, tc := range []struct {
		status int
		body   string
		rule   string
	}{
		{500, `internal error`, "server_error"},
		{302, ``, "redirect"},
		{200, `{\"id\":8,\"email\":\"other@example.test\"}`, "unproven_2xx"},
	} {
		code, out, _ = runSoft200JudgeCmd(t, soft200Doc(tc.status, tc.body, ""))
		if code != 3 || !strings.Contains(out, "judge: inconclusive") ||
			!strings.Contains(out, "rule="+tc.rule) {
			t.Fatalf("status %d exit=%d out=%s, want 3 %s", tc.status, code, out, tc.rule)
		}
	}
	// Invalid owner baseline is inconclusive, never enforced.
	code, out, _ = runSoft200JudgeCmd(t,
		`{"owner":{"status":500,"body":"boom"},"cross":{"status":403,"body":"forbidden"}}`)
	if code != 3 || !strings.Contains(out, "rule=invalid_owner_baseline") {
		t.Fatalf("baseline exit=%d out=%s", code, out)
	}
}

func TestSoft200JudgeMalformedAndFlagHandling(t *testing.T) {
	// Malformed JSON: exit 2, file contents never echoed.
	code, _, errOut := runSoft200JudgeCmd(t, `{"owner": "should-not-echo",`)
	if code != 2 || strings.Contains(errOut, "should-not-echo") {
		t.Fatalf("malformed exit=%d err=%s", code, errOut)
	}
	// Unknown field, trailing data, wrong types: input errors.
	for _, doc := range []string{
		`{"owner":{"status":200,"body":"x"},"cross":{"status":403,"body":"y"},"bogus":1}`,
		`{"owner":{"status":200,"body":"x"}} {"cross":{}}`,
		`{"owner":{"status":"200","body":"x"},"cross":{"status":403,"body":"y"}}`,
	} {
		if code, _, _ := runSoft200JudgeCmd(t, doc); code != 2 {
			t.Fatalf("doc %s exit=%d, want 2", doc, code)
		}
	}
	var out, errBuf bytes.Buffer
	for _, argv := range [][]string{
		{},
		{"--json"},
		{"a.json", "b.json"},
		{"--json", "--json", "a.json"},
		{"--bogus=should-not-echo", "a.json"},
		{filepath.Join(t.TempDir(), "missing.json")},
	} {
		out.Reset()
		errBuf.Reset()
		if code := cmdSoft200Judge(argv, &out, &errBuf); code != 2 ||
			strings.Contains(errBuf.String(), "should-not-echo") {
			t.Fatalf("cmdSoft200Judge(%v) exit=%d err=%s, want 2 without echo",
				argv, code, errBuf.String())
		}
	}
}
