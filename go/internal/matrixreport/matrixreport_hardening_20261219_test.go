package matrixreport

import (
	"strings"
	"testing"
)

// Adversarial hardening 2026-12-19: hand-edited or
// target-influenced matrix rows must never vanish from
// the summary, be promoted past their verdict/class, or
// smuggle markers, secrets or markup into a deliverable.

func hardeningOutputs(rows []Row, owner, accessedAs string) map[string]string {
	return map[string]string{
		"markdown": Markdown(rows, owner, accessedAs),
		"html":     HTML(rows, owner, accessedAs),
	}
}

// findingsSection returns the Findings section of either
// rendering (Markdown heading or HTML heading id).
func findingsSection(out string) string {
	start := strings.Index(out, "## Findings")
	end := strings.Index(out, "## Cleanup")
	if start < 0 {
		start = strings.Index(out, `id="findings-heading"`)
		end = strings.Index(out, `id="cleanup-heading"`)
	}
	return out[start:end]
}

func TestHardeningIndeterminateAndUnknownNeverVanishOrPromote(t *testing.T) {
	rows := []Row{
		{Name: "indeterminate", Method: "GET", Verdict: "INDETERMINATE", CleanupVerified: true},
		{Name: "error", Method: "GET", Verdict: "ERROR", CleanupVerified: true},
		{Name: "blank", Method: "GET", Verdict: "", CleanupVerified: true},
		{Name: "confirmed-unclassified", Method: "GET", Verdict: "CONFIRMED", CleanupVerified: true},
		{Name: "inconclusive", Method: "GET", Verdict: " inconclusive ", CleanupVerified: true},
		{Name: "not-confirmed", Method: "GET", Verdict: "not\tconfirmed", CleanupVerified: true},
	}
	for name, out := range hardeningOutputs(rows, "alice", "bob") {
		for _, want := range []string{
			"Reportable findings: 0",
			"Candidates (not reportable): 0",
			"Inconclusive: 1",
			"Not confirmed: 1",
			"Other (indeterminate/unclassified): 4",
			"Total checks: 6",
			"No reportable findings.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q\n---\n%s", name, want, out)
			}
		}
	}
}

func TestHardeningContradictoryFlagsDemotedByVerdict(t *testing.T) {
	rows := []Row{
		{Name: "rep-inconclusive", Method: "GET", Verdict: "INCONCLUSIVE",
			Class: "object_read", Reportable: true, CleanupVerified: true},
		{Name: "rep-not-confirmed", Method: "GET", Verdict: "NOT_CONFIRMED",
			Class: "object_read", Reportable: true, CleanupVerified: true},
		{Name: "rep-indeterminate", Method: "GET", Verdict: "INDETERMINATE",
			Class: "object_read", Reportable: true, CleanupVerified: true},
		{Name: "cand-inconclusive", Method: "PUT", Verdict: "INCONCLUSIVE",
			Class: "object_write", Candidate: true, CleanupVerified: true},
		{Name: "cand-not-confirmed", Method: "PUT", Verdict: "NOT_CONFIRMED",
			Class: "object_write", Candidate: true, CleanupVerified: true},
		{Name: "real-candidate", Method: "PUT", Verdict: " confirmed ",
			Class: "object_write", Candidate: true, CleanupVerified: true},
		{Name: "real-finding", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true, Candidate: true, CleanupVerified: true},
	}
	for name, out := range hardeningOutputs(rows, "alice", "bob") {
		for _, want := range []string{
			"Reportable findings: 1",
			"Candidates (not reportable): 1",
			"Inconclusive: 2",
			"Not confirmed: 2",
			"Other (indeterminate/unclassified): 1",
			"Total checks: 7",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q\n---\n%s", name, want, out)
			}
		}
		findings := findingsSection(out)
		if !strings.Contains(findings, "real-finding") {
			t.Errorf("%s: real finding missing from findings\n---\n%s", name, findings)
		}
		for _, banned := range []string{
			"rep-inconclusive", "rep-not-confirmed", "rep-indeterminate",
			"cand-inconclusive", "cand-not-confirmed", "real-candidate",
		} {
			if strings.Contains(findings, banned) {
				t.Errorf("%s: %s promoted into findings\n---\n%s", name, banned, findings)
			}
		}
	}
	// The checks table must not contradict the summary by
	// printing the raw reportable flag for a demoted row.
	md := Markdown(rows, "alice", "bob")
	for _, line := range strings.Split(md, "\n") {
		if strings.Contains(line, "rep-inconclusive") &&
			!strings.Contains(line, "| false | false |") {
			t.Errorf("demoted row still shows raw flags: %q", line)
		}
		if strings.HasPrefix(line, "| real-finding") &&
			!strings.Contains(line, "| true | false |") {
			t.Errorf("reportable row should not also read as candidate: %q", line)
		}
	}
}

func TestHardeningMarkerVariantsAndSecretsNeverLeak(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	secrets := []string{
		marker,
		strings.ToUpper(marker),
		"b0la-canary-\u200b0123456789abcdef0123456789abcdef",
		"b0la-canary&#45;0123456789abcdef0123456789abcdef",
		"b0la-canary%2d0123456789abcdef0123456789abcdef",
		"Bearer " + strings.Repeat("Ab1", 8),
		"Authorization: Basic " + strings.Repeat("QWIx", 6),
		"Cookie: session=" + strings.Repeat("s3cr3t", 4),
		"password=" + strings.Repeat("hunter", 3),
		`"api_key": "` + strings.Repeat("keyvalue", 3) + `"`,
		"client_secret: " + strings.Repeat("shhh", 5),
		"https://user:" + strings.Repeat("p4ss", 4) + "@example.invalid/x?token=" + strings.Repeat("tok", 6),
		"ghp_" + strings.Repeat("A1", 18),
		"sk-" + strings.Repeat("B2", 12),
		"AKIA" + strings.Repeat("C3", 8),
		"eyJ" + strings.Repeat("a", 10) + "." + strings.Repeat("b", 10) + "." + strings.Repeat("c", 10),
	}
	detail := strings.Join(secrets, "\n")
	rows := []Row{{
		Name: "read " + marker, Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: false,
		Detail: detail,
	}}
	for name, out := range hardeningOutputs(rows, "owner "+secrets[5], "bob "+secrets[8]) {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q", name, secret)
			}
			// The bare credential part must not survive
			// either (e.g. after a redacted label).
			if i := strings.LastIndexAny(secret, "=: "); i >= 0 {
				if frag := secret[i+1:]; len(frag) >= 8 && strings.Contains(out, frag) {
					t.Errorf("%s leaked credential fragment %q", name, frag)
				}
			}
		}
		if !strings.Contains(out, "canary-sha256:") {
			t.Errorf("%s: exact marker should keep its hash form", name)
		}
		if !strings.Contains(out, "[redacted") {
			t.Errorf("%s: secrets should be visibly redacted, not silently dropped", name)
		}
	}
	// Ordinary prose about credentials is not a secret.
	prose := []Row{{Name: "login check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "basic authentication refused; token returned to owner only; password reset required"}}
	for name, out := range hardeningOutputs(prose, "alice", "bob") {
		if !strings.Contains(out, "basic authentication refused") ||
			!strings.Contains(out, "password reset required") {
			t.Errorf("%s: ordinary prose was over-redacted\n---\n%s", name, out)
		}
	}
}

func TestHardeningMarkdownEscaping(t *testing.T) {
	rows := []Row{{
		Name:   "x|y\\|z <script>alert(1)</script> [click](javascript:alert(1)) `code` **bold**",
		Method: "GET\n## injected heading",
		// Verdict/class are attacker-influenced too.
		Verdict:         "NOT_CONFIRMED",
		Class:           "<img src=x onerror=alert(1)>",
		CleanupVerified: false,
		Detail: "first\u2028second\u0085third\x00\x1b[31mred\u202espoof " +
			"![img](https://example.invalid/x.png) </td><script>alert(2)</script>",
	}}
	out := Markdown(rows, "al|ice <b>owner</b>\n# heading", "bob")
	for _, banned := range []string{
		"<script", "<img", "<b>owner</b>", "[click](", "![img](",
		"\n## injected", "\n# heading", "\x00", "\x1b", "\u202e", "\u2028", "\u0085",
		"`code`", "**bold**",
	} {
		if strings.Contains(out, banned) {
			t.Errorf("markdown contains unescaped %q\n---\n%s", banned, out)
		}
	}
	// The check row stays one physical line: an input
	// backslash before a pipe must not reopen the cell.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "alert(1)") && strings.Contains(line, "| GET") {
			if got := strings.Count(line, " | "); got != 8 {
				t.Errorf("table row separators = %d, want 8: %q", got, line)
			}
		}
	}
}

func TestHardeningHTMLEscapingAndControls(t *testing.T) {
	rows := []Row{{
		Name:            "</style><script>alert(1)</script>",
		Method:          `GET"><svg onload=alert(1)>`,
		Verdict:         "CONFIRMED",
		Class:           "object_read",
		Reportable:      true,
		CleanupVerified: false,
		Detail:          "a\x00b\x1b[31mc\u202ed\u200be </li></ul><script>alert(2)</script>",
	}}
	out := HTML(rows, "</title><script>alert(3)</script>", `bob & "friends"`)
	for _, banned := range []string{
		"<script", "<svg", "</style><", "\x00", "\x1b", "\u202e", "\u200b",
	} {
		if strings.Contains(out, banned) {
			t.Errorf("html contains unescaped/control %q", banned)
		}
	}
	if strings.Count(out, "<style>") != 1 || strings.Count(out, "</style>") != 1 {
		t.Errorf("injected style element changed document structure")
	}
}

func TestHardeningDuplicateRowsPreservedNotMerged(t *testing.T) {
	dup := Row{Name: "read canary", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: false,
		Detail: "same check recorded three times", DurationMillis: 10}
	rows := []Row{dup, dup, dup}
	for name, out := range hardeningOutputs(rows, "alice", "bob") {
		if !strings.Contains(out, "Reportable findings: 3") ||
			!strings.Contains(out, "Total checks: 3") {
			t.Errorf("%s: duplicate rows must count as recorded\n---\n%s", name, out)
		}
		if got := strings.Count(out, "same check recorded three times"); got < 3 {
			t.Errorf("%s: detail appears %d times, want at least 3 (table rows)", name, got)
		}
		if got := strings.Count(out, "Cleanup not verified for"); got != 3 {
			t.Errorf("%s: cleanup warnings = %d, want 3", name, got)
		}
	}
	md := Markdown(rows, "alice", "bob")
	if got := strings.Count(md, "### read canary — GET"); got != 3 {
		t.Errorf("markdown findings = %d, want 3 duplicate findings preserved", got)
	}
	// Near-duplicates differing only in verdict are
	// distinct evidence and must not merge either.
	near := []Row{
		{Name: "check", Method: "GET", Verdict: "CONFIRMED", Class: "object_read",
			Reportable: true, CleanupVerified: true},
		{Name: "check", Method: "GET", Verdict: "INCONCLUSIVE", CleanupVerified: true},
	}
	out := Markdown(near, "alice", "bob")
	if !strings.Contains(out, "Reportable findings: 1") ||
		!strings.Contains(out, "Inconclusive: 1") ||
		!strings.Contains(out, "Total checks: 2") {
		t.Errorf("near-duplicates merged or miscounted\n---\n%s", out)
	}
}

func TestHardeningClassLabelling(t *testing.T) {
	rows := []Row{
		{Name: "canonical", Method: "GET", Verdict: "CONFIRMED",
			Class: " object-read ", Reportable: true, CleanupVerified: true},
		{Name: "upper", Method: "DELETE", Verdict: "CONFIRMED",
			Class: "OBJECT_DELETE", Reportable: true, CleanupVerified: true},
		{Name: "unknown", Method: "GET", Verdict: "CONFIRMED",
			Class: "critical_rce", Reportable: true, CleanupVerified: true},
		{Name: "blank", Method: "GET", Verdict: "NOT_CONFIRMED",
			Class: "  ", CleanupVerified: true},
		{Name: "function-kind", Kind: "function", Method: "POST", Verdict: "CONFIRMED",
			Reportable: true, CleanupVerified: true},
		{Name: "function-mismatch", Kind: "function", Method: "POST", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true, CleanupVerified: true},
		{Name: "cache", Method: "GET", Verdict: "CONFIRMED",
			Class: "cache_leak", Reportable: true, CleanupVerified: true},
		{Name: "stripped", Method: "GET", Verdict: "CONFIRMED",
			Class: "field_stripped_read", Candidate: true, CleanupVerified: true},
	}
	for name, out := range hardeningOutputs(rows, "alice", "bob") {
		for _, want := range []string{
			"object_read", "object_delete", "unclassified", "function_level",
			// cache_leak / field_stripped_read are never
			// reportable findings (oracle downgrades
			// them); they land in Other, not vanished.
			"Reportable findings: 5",
			"Candidates (not reportable): 0",
			"Other (indeterminate/unclassified): 2",
			"Total checks: 8",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q\n---\n%s", name, want, out)
			}
		}
		if !strings.Contains(out, "unclassified (critical_rce)") ||
			strings.Contains(out, "| critical_rce |") ||
			strings.Contains(out, "Class: critical_rce") ||
			strings.Contains(out, "Class:</li>") && strings.Contains(out, "<li>Class: critical_rce</li>") {
			t.Errorf("%s: unknown class not labelled unclassified", name)
		}
		findings := findingsSection(out)
		for _, banned := range []string{"cache", "stripped"} {
			// Heading form only; the fix guidance prose
			// must not be mistaken for a finding.
			if strings.Contains(findings, banned+" —") ||
				strings.Contains(findings, banned+" —") {
				t.Errorf("%s: %s promoted into findings", name, banned)
			}
		}
		// A function-kind check must not be labelled as a
		// plain object read (BFLA is not BOLA).
		if !strings.Contains(out, "object_read (kind: function)") {
			t.Errorf("%s: kind/class mismatch not labelled\n---\n%s", name, out)
		}
	}
}
