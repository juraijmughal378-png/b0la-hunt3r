package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Hardening tests (2026-12-15): signal subjects come from recorded
// traffic, so they are attacker-controlled strings. Neither report
// format may let a subject inject markup or document structure into
// a client-facing report. Counts, the empty state, and the HTML
// print/dark stylesheets are pinned down at the same time.

func hardeningSignals() []signals.Signal {
	return []signals.Signal{
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/users",
			Detail: "served both identities", Loud: true},
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/settings",
			Detail: "served both identities", Loud: false},
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/billing",
			Detail: "served both identities", Loud: false},
		{Module: "safetypolicy", Verdict: "unsafe_write_no_idempotency", Subject: "POST /items",
			Detail: "no idempotency key observed", Loud: true},
		{Module: "safetypolicy", Verdict: "unsafe_write_no_idempotency", Subject: "POST /orders",
			Detail: "no idempotency key observed", Loud: false},
	}
}

func TestHardeningHTMLSubjectMarkupEscaped(t *testing.T) {
	subjects := []string{
		`<script>alert(1)</script>`,
		`<img src=x onerror="alert(1)">`,
		`"><svg onload=alert(1)>`,
		`a & b < c > d "e" 'f'`,
		`&lt;already-escaped&gt;`,
	}
	for _, subject := range subjects {
		found := []signals.Signal{
			{Module: "adminpath", Verdict: "privileged_route_open",
				Subject: subject, Detail: "observed", Loud: true},
		}
		out := HTML(found, Meta{ExchangesScanned: 1})
		// The subject must never appear verbatim when it carries
		// markup-significant characters.
		if strings.Contains(out, subject) {
			t.Errorf("subject %q appears raw in HTML:\n%s", subject, out)
		}
		for _, raw := range []string{"<script>", "<img", "<svg", `onerror="`, "onload="} {
			// "onload=" may survive as inert escaped text inside
			// &lt;svg ...&gt;; only a live tag is a failure, which
			// the raw-subject and "<svg" checks above already catch.
			if raw == "onload=" {
				continue
			}
			if strings.Contains(out, raw) {
				t.Errorf("subject %q: raw markup %q in HTML:\n%s", subject, raw, out)
			}
		}
	}
	// Escaped forms stay readable rather than being dropped.
	out := HTML([]signals.Signal{
		{Module: "adminpath", Verdict: "privileged_route_open",
			Subject: `<script>alert(1)</script> & "quoted"`, Detail: "observed"},
	}, Meta{ExchangesScanned: 1})
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&amp;",
		"&#34;quoted&#34;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("escaped subject missing %q:\n%s", want, out)
		}
	}
	// A pre-escaped subject is escaped again, not passed through
	// as live markup after one decoding round.
	out = HTML([]signals.Signal{
		{Module: "adminpath", Verdict: "privileged_route_open",
			Subject: `&lt;script&gt;`, Detail: "observed"},
	}, Meta{ExchangesScanned: 1})
	if !strings.Contains(out, "&amp;lt;script&amp;gt;") {
		t.Errorf("pre-escaped subject not double-escaped:\n%s", out)
	}
}

func TestHardeningMarkdownSubjectMarkupEscaped(t *testing.T) {
	// Markdown is routinely rendered to HTML by viewers, so raw
	// HTML in a subject is stored XSS in the rendered report, and
	// backticks/newlines break out of the heading's code span and
	// inject document structure.
	cases := []struct {
		name    string
		subject string
		banned  []string
	}{
		{
			name:    "script tag",
			subject: `<script>alert(1)</script>`,
			banned:  []string{`<script>alert(1)</script>`, "<script>"},
		},
		{
			name:    "img onerror",
			subject: `<img src=x onerror="alert(1)">`,
			banned:  []string{`<img src=x onerror="alert(1)">`, "<img"},
		},
		{
			name:    "backtick breaks code span",
			subject: "a` — injected **[loud]** `b",
			banned:  []string{"### `a` — injected"},
		},
		{
			name:    "newline injects heading",
			subject: "/admin/users\n\n# Injected heading\n\nForged paragraph.",
			banned:  []string{"\n# Injected heading", "\nForged paragraph."},
		},
		{
			name:    "carriage return injects heading",
			subject: "/admin/users\r\n\r\n# Injected heading",
			banned:  []string{"\n# Injected heading", "\r# Injected heading"},
		},
		{
			name:    "markdown link and image",
			subject: `[click](javascript:alert(1)) ![x](https://evil.example/x.png)`,
			banned:  []string{"[click](javascript:alert(1))", "![x](https://evil.example/x.png)"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			found := []signals.Signal{
				{Module: "adminpath", Verdict: "privileged_route_open",
					Subject: tc.subject, Detail: "observed", Loud: false},
			}
			out := Markdown(found, Meta{ExchangesScanned: 1})
			for _, raw := range tc.banned {
				if strings.Contains(out, raw) {
					t.Errorf("subject %q: raw injection %q in Markdown:\n%s",
						tc.subject, raw, out)
				}
			}
			// The signal itself must still be reported (one
			// heading), not silently dropped to stay safe.
			if got := strings.Count(out, "\n### "); got != 1 {
				t.Errorf("subject %q: signal heading count = %d, want 1:\n%s",
					tc.subject, got, out)
			}
			if !strings.Contains(out, "Signals: 1 (0 loud)") {
				t.Errorf("subject %q: summary count missing:\n%s", tc.subject, out)
			}
		})
	}
}

func TestHardeningCountsCorrect(t *testing.T) {
	found := hardeningSignals() // 5 signals, 2 loud, adminpath 3, safetypolicy 2

	md := Markdown(found, Meta{ExchangesScanned: 123, SpecIncluded: true})
	for _, want := range []string{
		"- Exchanges scanned: 123",
		"- Signals: 5 (2 loud)",
		"| adminpath | 3 |",
		"| safetypolicy | 2 |",
		"- Spec-side inventories included: shadow, bulk",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown counts missing %q:\n%s", want, md)
		}
	}
	if got := strings.Count(md, "**[loud]**"); got != 2 {
		t.Errorf("Markdown loud markers = %d, want 2:\n%s", got, md)
	}
	if got := strings.Count(md, "\n### "); got != 5 {
		t.Errorf("Markdown signal headings = %d, want 5:\n%s", got, md)
	}

	htmlOut := HTML(found, Meta{ExchangesScanned: 123, SpecIncluded: true})
	for _, want := range []string{
		"Exchanges scanned: <strong>123</strong>",
		"Signals: <strong>5</strong>",
		"Loud signals: <strong>2</strong>",
		"<tr><td>adminpath</td><td>3</td></tr>",
		"<tr><td>safetypolicy</td><td>2</td></tr>",
		"Spec-side inventories included: shadow, bulk",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("HTML counts missing %q:\n%s", want, htmlOut)
		}
	}
	if got := strings.Count(htmlOut, "[loud]"); got != 2 {
		t.Errorf("HTML loud markers = %d, want 2:\n%s", got, htmlOut)
	}
	if got := strings.Count(htmlOut, "<article"); got != 5 {
		t.Errorf("HTML signal articles = %d, want 5:\n%s", got, htmlOut)
	}

	// Spec line is omitted, not zero-filled, when not included.
	if strings.Contains(Markdown(found, Meta{ExchangesScanned: 1}),
		"Spec-side inventories included") {
		t.Error("Markdown spec line present without SpecIncluded")
	}
	if strings.Contains(HTML(found, Meta{ExchangesScanned: 1}),
		"Spec-side inventories included") {
		t.Error("HTML spec line present without SpecIncluded")
	}

	// All-loud and none-loud edges.
	allLoud := hardeningSignals()
	for i := range allLoud {
		allLoud[i].Loud = true
	}
	if out := Markdown(allLoud, Meta{}); !strings.Contains(out, "Signals: 5 (5 loud)") {
		t.Errorf("Markdown all-loud count wrong:\n%s", out)
	}
	noneLoud := hardeningSignals()
	for i := range noneLoud {
		noneLoud[i].Loud = false
	}
	if out := HTML(noneLoud, Meta{}); !strings.Contains(out, "Loud signals: <strong>0</strong>") {
		t.Errorf("HTML none-loud count wrong:\n%s", out)
	}
}

func TestHardeningEmptyReportRenders(t *testing.T) {
	for _, found := range [][]signals.Signal{nil, {}} {
		md := Markdown(found, Meta{ExchangesScanned: 42})
		for _, want := range []string{
			"# B0LA-HUNT3R access-control triage report",
			"Signals are not findings",
			"- Exchanges scanned: 42",
			"- Signals: 0 (0 loud)",
			"not proof the target is safe",
		} {
			if !strings.Contains(md, want) {
				t.Errorf("empty Markdown missing %q:\n%s", want, md)
			}
		}
		if strings.Contains(md, "## Signals") || strings.Contains(md, "| Module |") {
			t.Errorf("empty Markdown must have no signals section/table:\n%s", md)
		}

		htmlOut := HTML(found, Meta{ExchangesScanned: 42})
		for _, want := range []string{
			"<!DOCTYPE html>",
			"Exchanges scanned: <strong>42</strong>",
			"Signals: <strong>0</strong>",
			"Loud signals: <strong>0</strong>",
			"No signals",
			"not proof the target is safe",
			"</html>",
		} {
			if !strings.Contains(htmlOut, want) {
				t.Errorf("empty HTML missing %q:\n%s", want, htmlOut)
			}
		}
		if strings.Contains(htmlOut, "<article") ||
			strings.Contains(htmlOut, "<caption>Signals by module</caption>") {
			t.Errorf("empty HTML must have no articles/module table:\n%s", htmlOut)
		}
	}
}

func TestHardeningHTMLPrintAndDarkCSS(t *testing.T) {
	out := HTML(hardeningSignals(), Meta{ExchangesScanned: 5})
	// Print stylesheet: paper output must not depend on the
	// screen palette or split a signal across pages.
	for _, want := range []string{
		"@media print{",
		"@page{margin:18mm}",
		".skip-link{display:none}",
		"break-inside:avoid",
		"page-break-inside:avoid",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML print CSS missing %q:\n%s", want, out)
		}
	}
	// Dark stylesheet: a client opening the file in a dark-mode
	// browser must get a dark palette, not a glaring light page.
	if !strings.Contains(out, "@media (prefers-color-scheme: dark)") {
		t.Errorf("HTML dark-mode CSS missing (@media (prefers-color-scheme: dark)):\n%s", out)
	}
	// The dark block must actually restyle the page background
	// and text, not merely exist as an empty query.
	if idx := strings.Index(out, "prefers-color-scheme: dark"); idx >= 0 {
		rest := out[idx:]
		if !strings.Contains(rest, "background:") || !strings.Contains(rest, "color:") {
			t.Errorf("dark-mode block sets no background/color:\n%s", out)
		}
	}
}
