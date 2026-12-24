package matrixreport

import (
	"encoding/json"
	"strings"
	"testing"
)

func sampleRows() []Row {
	return []Row{
		{Name: "read canary", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true, CleanupVerified: true,
			Detail: "canary marker returned to second identity", DurationMillis: 120},
		{Name: "update canary", Method: "PUT", Verdict: "CONFIRMED",
			Class: "object_write", Candidate: true, CleanupVerified: true,
			Detail: "confirmed once; no clean second run", DurationMillis: 240},
		{Name: "patch canary", Method: "PATCH", Verdict: "INCONCLUSIVE",
			CleanupVerified: true, Detail: "server error on replay", DurationMillis: 90},
		{Name: "delete canary", Method: "DELETE", Verdict: "NOT_CONFIRMED",
			CleanupVerified: true, Detail: "refused with 404", DurationMillis: 80},
		{Name: "read other", Method: "GET", Verdict: "not confirmed",
			CleanupVerified: true, Detail: "refused with 403", DurationMillis: 60},
	}
}

func TestMarkdownCountsAndIdentities(t *testing.T) {
	out := Markdown(sampleRows(), "alice", "bob")
	for _, want := range []string{
		"# B0LA-HUNT3R authorization matrix report",
		"- Owner identity: alice",
		"- Accessed as: bob",
		"- Checks run: 5",
		"- Reportable findings: 1",
		"- Candidates (not reportable): 1",
		"- Inconclusive: 1",
		"- Not confirmed: 2",
		"- Total checks: 5",
		"| read canary | GET | CONFIRMED | object_read | - | true | false | true | 120 |",
		"Cleanup verified for every check.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "Cleanup not verified") {
		t.Errorf("verified cleanup must not warn\n---\n%s", out)
	}
}

func TestMarkdownFindingsFixGuidance(t *testing.T) {
	out := Markdown(sampleRows(), "alice", "bob")
	findings := out[strings.Index(out, "## Findings"):strings.Index(out, "## Cleanup")]
	for _, want := range []string{
		"### read canary — GET",
		"scoped lookup",
		"owner_id",
		"404",
		"existence oracle",
		"two-user regression test",
	} {
		if !strings.Contains(findings, want) {
			t.Errorf("findings section missing %q\n---\n%s", want, findings)
		}
	}
	// Only the reportable row is a finding: the candidate
	// must not be promoted into the findings section.
	if strings.Contains(findings, "update canary") {
		t.Errorf("candidate row leaked into findings\n---\n%s", findings)
	}
}

func TestMarkdownEscapesPipesAndNewlines(t *testing.T) {
	rows := []Row{{
		Name: "a|b", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "first | second\nthird\r\nfourth",
	}}
	out := Markdown(rows, "al|ice", "bob")
	if !strings.Contains(out, `a\|b`) || !strings.Contains(out, `first \| second<br>third<br>fourth`) {
		t.Errorf("pipe/newline escaping missing\n---\n%s", out)
	}
	if !strings.Contains(out, `al\|ice`) {
		t.Errorf("identity pipe not escaped\n---\n%s", out)
	}
	// The check row stays on one physical line with the
	// expected number of unescaped cell separators (9
	// since the Rule column joined 2026-12-24).
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, `a\|b`) {
			if got := strings.Count(line, " | "); got != 9 {
				t.Errorf("table row separators = %d, want 9: %q", got, line)
			}
		}
		if strings.Contains(line, "third") && !strings.Contains(line, "first") {
			t.Errorf("detail newline broke the table row: %q", line)
		}
	}
}

func TestMarkdownCleanupWarning(t *testing.T) {
	rows := []Row{
		{Name: "delete canary", Method: "DELETE", Verdict: "CONFIRMED",
			Reportable: true, CleanupVerified: false,
			Detail: "restore failed: object gone"},
		{Name: "read canary", Method: "GET", Verdict: "NOT_CONFIRMED",
			CleanupVerified: true, Detail: "refused"},
	}
	out := Markdown(rows, "alice", "bob")
	if !strings.Contains(out, "Cleanup not verified for **delete canary** (DELETE)") {
		t.Errorf("cleanup warning missing\n---\n%s", out)
	}
	if !strings.Contains(out, "restore failed: object gone") {
		t.Errorf("cleanup warning should carry the detail\n---\n%s", out)
	}
	if strings.Contains(out, "Cleanup not verified for **read canary**") {
		t.Errorf("verified row must not warn\n---\n%s", out)
	}
	if strings.Contains(out, "Cleanup verified for every check.") {
		t.Errorf("must not claim full cleanup when a row is unverified\n---\n%s", out)
	}
}

func TestMarkdownEmptyRows(t *testing.T) {
	for _, rows := range [][]Row{nil, {}} {
		out := Markdown(rows, "", "")
		for _, want := range []string{
			"- Owner identity: (not specified)",
			"- Accessed as: (not specified)",
			"- Reportable findings: 0",
			"- Candidates (not reportable): 0",
			"- Inconclusive: 0",
			"- Not confirmed: 0",
			"- Total checks: 0",
			"No checks were recorded.",
			"No reportable findings.",
			"no cleanup to verify",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("empty report missing %q\n---\n%s", want, out)
			}
		}
		if strings.Contains(out, "| Check |") || strings.Contains(out, "Cleanup not verified") {
			t.Errorf("empty report should have no table or warnings\n---\n%s", out)
		}
	}
}

func TestParseRows(t *testing.T) {
	raw := []byte(`[
		{"name":"read canary","method":"GET","verdict":"CONFIRMED",
		 "class":"object_read","reportable":true,"candidate":false,
		 "cleanup_verified":true,"detail":"marker leaked","duration_ms":42},
		{"name":"delete canary","method":"DELETE","verdict":"NOT_CONFIRMED",
		 "reportable":false,"cleanup_verified":false,
		 "detail":"refused","duration_ms":7}
	]`)
	rows, err := ParseRows(raw)
	if err != nil {
		t.Fatalf("ParseRows: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0].Name != "read canary" || !rows[0].Reportable ||
		rows[0].Class != "object_read" || rows[0].DurationMillis != 42 ||
		!rows[0].CleanupVerified {
		t.Errorf("row 0 parsed wrong: %+v", rows[0])
	}
	if rows[1].Candidate || rows[1].CleanupVerified || rows[1].DurationMillis != 7 {
		t.Errorf("row 1 parsed wrong: %+v", rows[1])
	}

	// Round-trip: marshaling a Row uses the matrix JSON names.
	encoded, err := json.Marshal(rows[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{
		`"name"`, `"method"`, `"verdict"`, `"class"`, `"reportable"`,
		`"cleanup_verified"`, `"detail"`, `"duration_ms"`,
	} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("marshaled row missing key %s: %s", key, encoded)
		}
	}
}

func TestParseRowsEmptyAndInvalid(t *testing.T) {
	for _, raw := range []string{`[]`, `null`} {
		rows, err := ParseRows([]byte(raw))
		if err != nil {
			t.Errorf("ParseRows(%s): %v", raw, err)
		}
		if rows == nil || len(rows) != 0 {
			t.Errorf("ParseRows(%s) = %#v, want empty non-nil slice", raw, rows)
		}
	}
	for _, raw := range []string{``, `not json`, `{"name":"x"}`, `[{"duration_ms":"soon"}]`} {
		if _, err := ParseRows([]byte(raw)); err == nil {
			t.Errorf("ParseRows(%q) succeeded, want error", raw)
		}
	}
}

// TestMarkerMasking (2026-12-17): a raw canary marker
// hand-edited into row text or an identity must never
// reach the Markdown or HTML deliverable; its hash form
// stands in for it.
func TestMarkerMasking(t *testing.T) {
	const marker = "b0la-canary-0123456789abcdef0123456789abcdef"
	rows := []Row{{
		Name: "read " + marker, Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: false,
		Detail: "saw " + marker + " in body",
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, marker, "bob"),
		"html":     HTML(rows, marker, "bob"),
	} {
		if strings.Contains(out, marker) {
			t.Errorf("%s leaked raw marker", name)
		}
		if !strings.Contains(out, "canary-sha256:") {
			t.Errorf("%s missing hash form", name)
		}
	}
}
