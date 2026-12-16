package frameguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 4 (2026-12-16): adversarial FP/TP shapes.
// Every case here failed against the pre-hardening regex
// scanner unless noted as a pin.

// Commented-out iframes, attribute lookalikes inside a
// quoted title, and data-* attributes are inert; a '>'
// inside a quoted value must not truncate the tag before
// the real src; srcdoc takes precedence over src in
// browsers, so a srcdoc frame does not frame its src.
func TestHardeningInertMarkupAndSrcdocPrecedence(t *testing.T) {
	for _, body := range []string{
		`<!-- <iframe src="https://widget.example.net/x"></iframe> -->`,
		`<!-- unterminated <iframe src="https://widget.example.net/x">`,
		`<iframe title="src='https://widget.example.net/x'"></iframe>`,
		`<iframe data-src="https://widget.example.net/x"></iframe>`,
		`<iframe srcdoc="<p>hi</p>" src="https://widget.example.net/x"></iframe>`,
		`<iframe src="/local" src="https://widget.example.net/x"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("body %q loud entry %+v, want none loud", body, e)
			}
		}
	}
	// '>' in a quoted title before src: the real cross-origin
	// src still counts (was truncated away).
	entries := Analyze([]models.Exchange{
		page(`<iframe title="a>b" src="https://widget.example.net/x"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
		t.Fatalf("quoted-> entries = %+v, want cross-origin loud", entries)
	}
	// A sandbox lookalike inside title must not hide the loud
	// unsandboxed verdict, and data-sandbox is not sandbox.
	for _, body := range []string{
		`<iframe title="sandbox='allow-scripts'" src="https://widget.example.net/x"></iframe>`,
		`<iframe data-sandbox="allow-scripts" src="https://widget.example.net/x"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
			t.Errorf("body %q entries = %+v, want unsandboxed loud", body, entries)
		}
	}
}

// Browsers entity-decode attribute values, accept unquoted
// values and a solidus before attributes, strip tab/LF/CR
// from URLs and read backslashes as slashes in
// special-scheme references. Each spelling below frames
// the same cross-origin (or opaque) document.
func TestHardeningBrowserSpellingsStillFrame(t *testing.T) {
	for _, body := range []string{
		`<iframe src=https://widget.example.net/x></iframe>`,
		`<iframe/src="https://widget.example.net/x"></iframe>`,
		`<iframe src="https&#58;//widget.example.net/x"></iframe>`,
		`<iframe src="https:\\widget.example.net\x"></iframe>`,
		`<iframe src="\\widget.example.net/x"></iframe>`,
		"<iframe src=\"ht\ttps://widget.example.net/x\"></iframe>",
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
			t.Errorf("body %q entries = %+v, want cross-origin loud", body, entries)
		}
	}
	// Entity-tab inside the scheme is stripped by browsers:
	// this is a data: frame.
	entries := Analyze([]models.Exchange{
		page(`<iframe src="da&#9;ta:text/html,hi"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictOpaqueSrc]; !ok {
		t.Fatalf("entity-tab data entries = %+v, want opaque loud", entries)
	}
}

// Default ports (including leading zeros) and host case do
// not make a frame cross-origin; a non-default port does.
// NBSP does not separate sandbox tokens, and entity-encoded
// sandbox tokens are the tokens browsers enforce.
func TestHardeningOriginAndSandboxTokens(t *testing.T) {
	for _, body := range []string{
		`<iframe src="https://app.example.test:443/panel"></iframe>`,
		`<iframe src="https://APP.EXAMPLE.TEST:0443/panel"></iframe>`,
		`<iframe src="https://app.example.test./panel"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictSameOrigin]; !ok {
			t.Errorf("body %q entries = %+v, want same-origin quiet", body, entries)
		}
		for _, e := range entries {
			if e.Loud {
				t.Errorf("body %q loud %+v, want none loud", body, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://app.example.test:8443/panel"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginUnsandboxed]; !ok {
		t.Fatalf("non-default port entries = %+v, want cross-origin loud", entries)
	}
	// NBSP-joined tokens are one unknown token: sandboxed,
	// not the escape combo.
	entries = Analyze([]models.Exchange{
		page("<iframe src=\"https://widget.example.net/x\" sandbox=\"allow-scripts\u00a0allow-same-origin\"></iframe>"),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictSandboxEscapeCombo]; ok {
		t.Fatalf("NBSP sandbox entries = %+v, want no escape combo", entries)
	}
	if _, ok := by[VerdictSandboxed]; !ok {
		t.Fatalf("NBSP sandbox entries = %+v, want sandboxed quiet", entries)
	}
	// Entity-encoded escape combo is still the escape combo.
	entries = Analyze([]models.Exchange{
		page(`<iframe src="https://widget.example.net/x" sandbox="allow&#45;scripts allow-same-origin"></iframe>`),
	})
	if _, ok := verdicts(entries)[VerdictSandboxEscapeCombo]; !ok {
		t.Fatalf("entity sandbox entries = %+v, want escape combo loud", entries)
	}
}

// Huge bodies stay bounded and concurrent Analyze calls do
// not race or lose aggregation.
func TestHardeningHugeAndConcurrent(t *testing.T) {
	body := strings.Repeat(`<iframe src="https://widget.example.net/x"></iframe>`, 2000)
	ex := []models.Exchange{page(body)}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			entries := Analyze(ex)
			if len(entries) != 1 || entries[0].Hits == 0 {
				t.Errorf("concurrent entries = %+v", entries)
			}
		}()
	}
	wg.Wait()
}
