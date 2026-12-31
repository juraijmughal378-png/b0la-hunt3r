package matrixreport

import (
	"strings"
	"testing"
)

// Lane J 2026-12-31: secret labels spelled with combining
// marks, mathematical/circled letters, accented letters,
// Cyrillic/Greek homoglyphs outside the old table, or a
// non-breaking-space "password is …" form read as the
// label to a reviewer but matched no redaction pattern,
// so the value reached the client report. Sibling
// surfaces (reportlint scan, SARIF) already fold most of
// these spellings; the matrix renderer must not be the
// surface that leaks them.
func TestLaneJMatrixHomoglyphSecretLabels(t *testing.T) {
	leaks := []string{
		"passwo\u0301rd=LaneJSecret99",
		"𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝=LaneJSecret99",
		"ⓟⓐⓢⓢⓦⓞⓡⓓ=LaneJSecret99",
		"pàssword=LaneJSecret99",
		"passworԁ=LaneJSecret99",
		"tokeη=LaneJSecret99",
		"password\u00a0is\u00a0LaneJSecret99",
		"pаssword=LaneJSecret99", // Cyrillic а: already folded, control
		"passw0rd=LaneJSecret99",
		"p@ssword=LaneJSecret99",
		"$ecret=LaneJSecret99",
		"t0ken=LaneJSecret99",
		"pass-word=LaneJSecret99",
		"pass word=LaneJSecret99",
		"pass_phrase=LaneJSecret99",
	}
	for _, detail := range leaks {
		out := Markdown([]Row{{Name: "x", Method: "GET",
			Verdict: "INCONCLUSIVE", Detail: detail}}, "a", "b")
		if strings.Contains(out, "LaneJSecret99") {
			t.Errorf("detail %q leaked its secret value", detail)
		}
		html := HTML([]Row{{Name: "x", Method: "GET",
			Verdict: "INCONCLUSIVE", Detail: detail}}, "a", "b")
		if strings.Contains(html, "LaneJSecret99") {
			t.Errorf("HTML detail %q leaked its secret value", detail)
		}
	}
	// Positive controls: ordinary prose, including
	// non-Latin and accented words, survives untouched.
	for _, prose := range []string{
		"password reset required before retest",
		"café menu checked, no findings",
		"token count reviewed with the owner",
	} {
		out := Markdown([]Row{{Name: "x", Method: "GET",
			Verdict: "INCONCLUSIVE", Detail: prose}}, "a", "b")
		if !strings.Contains(out, prose) {
			t.Errorf("prose %q was mangled: %s", prose, out)
		}
	}
}

// Lane J 2026-12-31 (wave 3): a negative duration is
// impossible accounting and rendered verbatim ("-5 ms")
// in the client table.
func TestLaneJNegativeDurationClamped(t *testing.T) {
	row := Row{Name: "x", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true, DurationMillis: -5}
	for name, out := range map[string]string{
		"md": Markdown([]Row{row}, "a", "b"), "html": HTML([]Row{row}, "a", "b")} {
		if strings.Contains(out, "-5") {
			t.Errorf("%s renders negative duration", name)
		}
	}
	row.DurationMillis = 42
	if out := Markdown([]Row{row}, "a", "b"); !strings.Contains(out, "42") {
		t.Errorf("positive duration lost: %s", out)
	}
}

// Lane J 2026-12-31 (wave 5): a row whose owner and
// accessed-as identities are the same identity is
// expected access, not cross-identity proof — yet it
// counted and rendered as a reportable finding. The
// scope identities being identical likewise shipped
// with no warning on the face of the report.
func TestLaneJSameIdentityRowNotReportable(t *testing.T) {
	for _, pair := range [][2]string{
		{"alice", "alice"},
		{"Alice", " alice "},
		{"alice", "аlice"}, // Cyrillic а
	} {
		row := Row{Name: "x", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true, Candidate: true,
			CleanupVerified: true, Owner: pair[0], AccessedAs: pair[1]}
		if EffectiveReportable(row) || EffectiveCandidate(row) {
			t.Errorf("same-identity row %q/%q still reportable/candidate",
				pair[0], pair[1])
		}
		out := Markdown([]Row{row}, pair[0], pair[1])
		if !strings.Contains(out, "Reportable findings: 0") {
			t.Errorf("same-identity row counted as finding: %s", out)
		}
	}
	// Positive controls: distinct identities, and legacy
	// rows with no recorded tuple, still count.
	row := Row{Name: "x", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Owner: "alice", AccessedAs: "bob"}
	if !EffectiveReportable(row) {
		t.Error("cross-identity row demoted")
	}
	row.Owner, row.AccessedAs = "", ""
	if !EffectiveReportable(row) {
		t.Error("legacy row without identity tuple demoted")
	}
	// Scope warning when the report-level identities match.
	out := Markdown([]Row{row}, "alice", "Alice")
	if !strings.Contains(out, "same identity") {
		t.Errorf("identical scope identities carry no warning: %s", out)
	}
	html := HTML([]Row{row}, "alice", "alice")
	if !strings.Contains(html, "same identity") {
		t.Errorf("HTML identical scope identities carry no warning")
	}
}

// Lane J 2026-12-31 (wave 9, fuzz-found): malformed
// JSON with a missing colon made the duplicate-key token
// scan loop forever — Token() errored, the scan treated
// it as "let Unmarshal report it" and returned, but the
// parent array loop re-entered on the same stuck
// decoder position. ParseRows must error, never hang.
func TestLaneJParseRowsMalformedNoHang(t *testing.T) {
	for _, raw := range []string{
		`[{"name":"x","method" "GET"}]`,
		`[{"name":"x" "method":"GET"}]`,
		`[{"name":}]`,
		`[[[{"name":"x"}]]`,
	} {
		if _, err := ParseRows([]byte(raw)); err == nil {
			t.Errorf("ParseRows(%q) succeeded on malformed JSON", raw)
		}
	}
}
