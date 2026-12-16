package pingguard

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-16 (wave 3): adversarial FP/TP shapes.
// Every behaviour change below was confirmed failing first.

func TestHardeningCommentsAndQuotedLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<!-- <a href="/x" ping="https://evil.example.test/p">x</a> -->`+
				`<a title=" ping=https://evil.example.test/p " href="/x" ping="/track">ok</a>`+
				`<a title="a>b" href="/y" ping="https://analytics.example.test/p">cross</a>`),
		page("https://app.example.test/other",
			`<p>x</p><!-- <a href="/x" ping="/t">x</a>`),
	})
	by := verdicts(entries)
	if e := by[VerdictSameOriginPing]; e.Hits != 1 {
		t.Fatalf("title lookalike hijacked ping: %+v", entries)
	}
	if e := by[VerdictCrossOriginPing]; e.Hits != 1 {
		t.Fatalf("comment/quoted-> mishandled: %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningURLCleanupsAndDefaultPorts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			// Entity-decoded scheme letter.
			`<a href="/a" ping="&#106;avascript:alert(1)">a</a>`+
				// Backslash protocol-relative / special scheme.
				`<a href="/b" ping="\\analytics.example.test\p">b</a>`+
				`<a href="/c" ping="https:\\analytics.example.test\p">c</a>`+
				`<a href="/d" ping="http:\\app.example.test\track">d</a>`+
				// Default ports fold, leading zeros included.
				`<a href="/e" ping="https://app.example.test:443/track">e</a>`+
				`<a href="/f" ping="https://app.example.test:0443/track">f</a>`),
	})
	by := verdicts(entries)
	if e := by[VerdictPingBadScheme]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOriginPing]; e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictPingDowngrade]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSameOriginPing]; e.Hits != 2 {
		t.Fatalf("default port read as cross-origin: %+v", entries)
	}
}

func TestHardeningTokenSplittingAndOriginCounting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			// NBSP does not separate ping targets (ASCII
			// whitespace only): one cross-origin target.
			"<a href=\"/a\" ping=\"https://a.example.test/p\u00a0https://b.example.test/p\">a</a>"+
				// Same origin spelled three ways is one origin.
				`<a href="/b" ping="/local https://APP.example.test:443/track https://app.example.test/track">b</a>`+
				// First duplicate attribute wins.
				`<a href="/c" ping="/local" ping="https://evil.example.test/p">c</a>`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictMultiTargetPing]; ok {
		t.Fatalf("NBSP/origin spelling manufactured multi-target: %+v", entries)
	}
	if e := by[VerdictCrossOriginPing]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSameOriginPing]; e.Hits != 4 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningHugeTargetList(t *testing.T) {
	ping := strings.Repeat("/track ", 20000)
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="/x" ping="`+ping+`">x</a>`),
	})
	by := verdicts(entries)
	if e := by[VerdictSameOriginPing]; e.Hits != 20000 {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictMultiTargetPing]; ok {
		t.Fatalf("one origin repeated read as multi: %+v", entries)
	}
	// Direct helper boundaries.
	pageURL, _ := url.Parse("http://app.example.test/home")
	if v, loud, shape, _ := classifyTarget(pageURL, "%zz"); v != VerdictPingBadScheme || !loud || shape != "target:unparseable" {
		t.Fatalf("classifyTarget unparseable = %q %v %q", v, loud, shape)
	}
	if v, _, _, _ := classifyTarget(pageURL, "http://app.example.test:080/track"); v != VerdictSameOriginPing {
		t.Fatalf("classifyTarget :080 = %q", v)
	}
	if normalizeRef(`a\b`) != `a\b` {
		t.Fatalf("normalizeRef rewrote relative backslash")
	}
}
