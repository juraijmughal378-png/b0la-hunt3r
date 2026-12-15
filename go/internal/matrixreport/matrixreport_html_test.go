package matrixreport

import (
	"strings"
	"testing"
)

func TestHTMLCountsAndIdentities(t *testing.T) {
	out := HTML(sampleRows(), "alice", "bob")
	for _, want := range []string{
		"<!DOCTYPE html>",
		"<title>B0LA-HUNT3R authorization matrix report</title>",
		"<h1>B0LA-HUNT3R authorization matrix report</h1>",
		"<li>Owner identity: alice</li>",
		"<li>Accessed as: bob</li>",
		"<li>Checks run: 5</li>",
		"<li>Reportable findings: 1</li>",
		"<li>Candidates (not reportable): 1</li>",
		"<li>Inconclusive: 1</li>",
		"<li>Not confirmed: 2</li>",
		"<li>Total checks: 5</li>",
		"<td>read canary</td><td>GET</td><td>CONFIRMED</td><td>object_read</td>",
		"<td>true</td><td>false</td><td>true</td><td class=\"num\">120</td>",
		"<h3>read canary — GET</h3>",
		"scoped lookup",
		"owner_id",
		"existence oracle",
		"two-user regression test",
		"Cleanup verified for every check.",
		// Standalone document: inline CSS only, landmarks,
		// skip link, colour-scheme and print rules.
		"<style>",
		"prefers-color-scheme: dark",
		"@media print",
		"<a class=\"skip-link\" href=\"#main\">Skip to main content</a>",
		"<header>",
		"<main id=\"main\">",
		"<footer>",
		"<section aria-labelledby=\"scope-heading\">",
		"<th scope=\"col\">Check</th>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "Cleanup not verified") {
		t.Errorf("verified cleanup must not warn\n---\n%s", out)
	}
	// No external assets or scripts: the file stands alone.
	for _, banned := range []string{"<script", "http://", "https://", "<link", "src="} {
		if strings.Contains(out, banned) {
			t.Errorf("standalone report must not contain %q\n---\n%s", banned, out)
		}
	}
	// Only the reportable row is a finding: the candidate
	// must not be promoted into the findings section.
	findings := out[strings.Index(out, "id=\"findings-heading\""):strings.Index(out, "id=\"cleanup-heading\"")]
	if strings.Contains(findings, "update canary") {
		t.Errorf("candidate row leaked into findings\n---\n%s", findings)
	}
}

func TestHTMLEscapesDynamicValues(t *testing.T) {
	rows := []Row{{
		Name:            `<script>alert("name")</script>`,
		Method:          `GET"><svg onload=alert(1)>`,
		Verdict:         "CONFIRMED",
		Class:           `<b>object_read</b>`,
		Reportable:      true,
		CleanupVerified: false,
		Detail:          `<img src=x onerror="alert('detail')"> & done`,
		DurationMillis:  42,
	}}
	out := HTML(rows, `<script>alert("owner")</script>`, `bob & "friends"`)
	// No injected markup may survive anywhere: table,
	// findings, cleanup warning, or scope identities.
	for _, banned := range []string{
		"<script", "<svg", "<img", "<b>object_read</b>",
		`onerror="alert`, `onload=alert(1)>`,
	} {
		if strings.Contains(out, banned) {
			t.Errorf("unescaped injection %q in report\n---\n%s", banned, out)
		}
	}
	for _, want := range []string{
		`&lt;script&gt;alert(&#34;name&#34;)&lt;/script&gt;`,
		`&lt;script&gt;alert(&#34;owner&#34;)&lt;/script&gt;`,
		`bob &amp; &#34;friends&#34;`,
		`&lt;b&gt;object_read&lt;/b&gt;`,
		`&lt;img src=x onerror=&#34;alert(&#39;detail&#39;)&#34;&gt; &amp; done`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("escaped form missing %q\n---\n%s", want, out)
		}
	}
}

func TestHTMLCleanupWarning(t *testing.T) {
	rows := []Row{
		{Name: "delete canary", Method: "DELETE", Verdict: "CONFIRMED",
			Reportable: true, CleanupVerified: false,
			Detail: "restore failed: object gone"},
		{Name: "read canary", Method: "GET", Verdict: "NOT_CONFIRMED",
			CleanupVerified: true, Detail: "refused"},
	}
	out := HTML(rows, "alice", "bob")
	if !strings.Contains(out, "Cleanup not verified for <strong>delete canary</strong> (DELETE)") {
		t.Errorf("cleanup warning missing\n---\n%s", out)
	}
	if !strings.Contains(out, "restore failed: object gone") {
		t.Errorf("cleanup warning should carry the detail\n---\n%s", out)
	}
	if strings.Contains(out, "Cleanup not verified for <strong>read canary</strong>") {
		t.Errorf("verified row must not warn\n---\n%s", out)
	}
	if strings.Contains(out, "Cleanup verified for every check.") {
		t.Errorf("must not claim full cleanup when a row is unverified\n---\n%s", out)
	}
}

func TestHTMLEmptyRows(t *testing.T) {
	for _, rows := range [][]Row{nil, {}} {
		out := HTML(rows, "", "")
		for _, want := range []string{
			"<li>Owner identity: (not specified)</li>",
			"<li>Accessed as: (not specified)</li>",
			"<li>Reportable findings: 0</li>",
			"<li>Candidates (not reportable): 0</li>",
			"<li>Inconclusive: 0</li>",
			"<li>Not confirmed: 0</li>",
			"<li>Total checks: 0</li>",
			"No checks were recorded.",
			"No reportable findings.",
			"no cleanup to verify",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("empty report missing %q\n---\n%s", want, out)
			}
		}
		if strings.Contains(out, "<table>") || strings.Contains(out, "Cleanup not verified") {
			t.Errorf("empty report should have no table or warnings\n---\n%s", out)
		}
	}
}
