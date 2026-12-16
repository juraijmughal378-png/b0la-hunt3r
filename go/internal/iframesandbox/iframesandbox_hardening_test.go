package iframesandbox

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-16 (wave 3): adversarial FP/TP shapes.
// Every behaviour change below was confirmed failing first.

func TestHardeningCommentsAndQuotedLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<!-- <iframe src="https://evil.example.test/"></iframe> -->`+
				// Sandbox lookalike inside a quoted title is inert:
				// this frame is really unsandboxed cross-origin.
				`<iframe title=" sandbox='allow-scripts allow-same-origin' " src="https://widget.example.test/"></iframe>`+
				`<iframe title="a>b" src="/local" sandbox="allow-scripts"></iframe>`),
		page("https://app.example.test/other",
			`<p>x</p><!-- <iframe src="https://evil.example.test/"></iframe>`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictEscapeCombo]; ok {
		t.Fatalf("title lookalike manufactured escape combo: %+v", entries)
	}
	if e := by[VerdictCrossOriginUnsandboxed]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSandboxed]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningEntitiesSolidusAndBareSrcdoc(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			// Entity-decoded sandbox tokens still escape.
			`<iframe src="https://widget.example.test/" sandbox="allow&#45;scripts allow&#45;same-origin"></iframe>`+
				// Solidus before attribute names parses.
				`<iframe/src="https://widget.example.test/"/sandbox="allow-scripts"></iframe>`+
				// Bare srcdoc is present (empty inline document).
				`<iframe srcdoc sandbox="allow-scripts"></iframe>`+
				// First duplicate sandbox wins (empty = restrictive).
				`<iframe src="https://widget.example.test/" sandbox="" sandbox="allow-scripts allow-same-origin"></iframe>`),
	})
	by := verdicts(entries)
	if e := by[VerdictEscapeCombo]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSandboxed]; e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSrcdoc]; e.Hits != 1 {
		t.Fatalf("bare srcdoc missed: %+v", entries)
	}
}

func TestHardeningURLCleanupsPortsAndTokenSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			// Backslash references are cross-origin, not local.
			`<iframe src="https:\\widget.example.test\embed"></iframe>`+
				`<iframe src="\\widget.example.test\embed"></iframe>`+
				// Default port with leading zeros is same-origin.
				`<iframe src="https://app.example.test:0443/frame"></iframe>`+
				// NBSP does not separate sandbox tokens: one
				// unknown token, not the escape combo.
				"<iframe src=\"https://widget.example.test/\" sandbox=\"allow-scripts\u00a0allow-same-origin\"></iframe>"),
	})
	by := verdicts(entries)
	if e := by[VerdictCrossOriginUnsandboxed]; !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSameOriginUnsandboxed]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictEscapeCombo]; ok {
		t.Fatalf("NBSP manufactured escape combo: %+v", entries)
	}
	if e := by[VerdictSandboxed]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningUnknownAllowTokensNotEchoed(t *testing.T) {
	secret := "allow-" + strings.Repeat("plantedsecret", 20)
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<iframe src="https://widget.example.test/" sandbox="`+secret+` allow-forms"></iframe>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxed {
		t.Fatalf("entries = %+v", entries)
	}
	for _, s := range entries[0].Shapes {
		if strings.Contains(s, "plantedsecret") {
			t.Fatalf("shape echoes unknown allow-* token: %v", entries[0].Shapes)
		}
	}
	if !strings.Contains(strings.Join(entries[0].Shapes, ","), "allow-forms") {
		t.Fatalf("known token dropped: %v", entries[0].Shapes)
	}
	// Direct helper boundaries: port 0 never folds.
	if effectivePort(mustParse(t, "https://h.example.test:0")) != "0" ||
		templateOf("://bad") != "/" {
		t.Fatalf("helper boundary mismatch")
	}
}
