package evidence

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// A write/delete pack's HTML report carries the deleted
// title, the state-verification section and the full
// summary/matrix/remediation, with attacker-controlled
// endpoint/reason text HTML-escaped and no raw marker or
// token anywhere.
func TestHTMLWritePackEscapedAndComplete(t *testing.T) {
	in, marker := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.Decision.Reason = `bob deleted alice's object <script>alert(1)</script>`
	in.WritesUsed = true
	// Inject markup into every endpoint the report prints.
	for _, ex := range []*string{
		&in.Baseline.URL, &in.First.Exchange.URL, &in.Second.Exchange.URL,
	} {
		*ex += `/<script>alert(2)</script>`
	}
	in.First.Exchange.Method = "DELETE"
	in.Second.Exchange.Method = "DELETE"
	in.Write = &WriteEvidence{
		Method:          "DELETE",
		PreStateHash:    strings.Repeat("a", 64),
		PostStateHash:   strings.Repeat("b", 64),
		PreStatus:       200,
		PostStatus:      404,
		CleanupVerified: true,
		CleanupDetail:   "canary object re-planted and owner read verified",
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	html := pack.HTML

	for _, want := range []string{
		"<!DOCTYPE html>",
		`<a class="skip-link" href="#main">Skip to main content</a>`,
		`<main id="main">`,
		"<header>", "<footer>",
		"BOLA: bob deleted alice's private object",
		"high", "API1:2023", "CWE-639",
		"alice", "bob",
		string(oracle.Confirmed), "object_delete",
		pack.Contract.Canary.MarkerSHA256,
		// Comparison matrix rows.
		"A -&gt; A (owner baseline)",
		"B -&gt; A (cross-identity, run 1)",
		"B -&gt; A (cross-identity, run 2)",
		"B -&gt; B (accessed-as baseline)",
		// Write state section.
		"State verification (write/delete)",
		strings.Repeat("a", 64), strings.Repeat("b", 64),
		"Cleanup verified",
		"canary object re-planted and owner read verified",
		// Remediation.
		"Enforce object-level authorization in the data layer",
		// Standalone styling: inline, scheme-aware, printable.
		"<style>", "prefers-color-scheme: dark", "@media print",
		// Injected markup, escaped in reason; in endpoints
		// the wave-16 URL scrub percent-encodes it instead.
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"%3Cscript%3Ealert%282%29%3C/script%3E",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("write HTML missing %q:\n%s", want, html)
		}
	}
	for _, banned := range []string{
		"<script>alert", "<script", "<link", "src=",
		marker, "bob-token", "alice-token", "Bearer ",
		"cleanup was not verified",
	} {
		if strings.Contains(html, banned) {
			t.Errorf("write HTML must not contain %q:\n%s", banned, html)
		}
	}
}

// A read pack's HTML has no state-verification section
// (and no cleanup warning), but still carries the title,
// matrix and remediation, redacted.
func TestHTMLReadPackHasNoStateSection(t *testing.T) {
	in, marker := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	html := pack.HTML
	for _, banned := range []string{
		"State verification", "Cleanup verified", "WARNING",
		marker, "bob-token", "alice-token", "Bearer ", "<script",
	} {
		if strings.Contains(html, banned) {
			t.Errorf("read HTML must not contain %q:\n%s", banned, html)
		}
	}
	for _, want := range []string{
		"BOLA: bob accessed alice's private object",
		"Comparison matrix", "B -&gt; A (cross-identity, run 1)",
		pack.Contract.Canary.MarkerSHA256,
		"Enforce object-level authorization in the data layer",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("read HTML missing %q:\n%s", want, html)
		}
	}
}

// An unverified cleanup is warned about in the HTML too,
// never silently dropped.
func TestHTMLCleanupUnverifiedWarning(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectWrite
	in.WritesUsed = true
	in.Write = &WriteEvidence{
		Method:          "PUT",
		PreStateHash:    strings.Repeat("c", 64),
		PostStateHash:   strings.Repeat("d", 64),
		PreStatus:       200,
		PostStatus:      200,
		CleanupVerified: false,
		CleanupDetail:   "owner read after restore did not match pre-state",
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.HTML, "BOLA: bob modified alice's private object") ||
		!strings.Contains(pack.HTML, "WARNING: cleanup was not verified") {
		t.Fatalf("HTML missing modified title or cleanup warning:\n%s", pack.HTML)
	}
}
