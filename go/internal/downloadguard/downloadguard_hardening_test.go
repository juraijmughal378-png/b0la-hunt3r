package downloadguard

import (
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-16 (wave 3): adversarial FP/TP shapes.
// Every behaviour change below was confirmed failing first.

func TestHardeningCommentsAndQuotedLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<!-- <a href="javascript:alert(1)" download>x</a> -->`+
				`<a title=" href=https://evil.example.test/f download " href="/f.zip" download>ok</a>`+
				`<a title="a>b" href="https://cdn.example.test/f.zip" download>cross</a>`),
		page("https://app.example.test/other",
			`<p>x</p><!-- <a href="/f.zip" download>x</a>`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictDangerousSchemeDownload]; ok {
		t.Fatalf("commented link flagged: %+v", entries)
	}
	if e := by[VerdictSameOriginDownload]; e.Hits != 1 {
		t.Fatalf("title lookalike hijacked href: %+v", entries)
	}
	if e := by[VerdictCrossOriginDownload]; e.Hits != 1 {
		t.Fatalf("quoted > truncated tag: %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningURLCleanupsAndDefaultPorts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			// Entity-decoded tab is stripped by URL parsing:
			// this is a javascript: href.
			`<a href="java&#9;script:alert(1)" download>a</a>`+
				// Backslashes are slashes in special schemes and
				// protocol-relative references.
				`<a href="https:\\cdn.example.test\f.zip" download>b</a>`+
				`<a href="\\cdn.example.test\f.zip" download>c</a>`+
				`<a href="http:\\app.example.test\f.zip" download>d</a>`+
				// Default ports fold, leading zeros included.
				`<a href="https://app.example.test:443/f.zip" download>e</a>`+
				`<a href="https://app.example.test:0443/f.zip" download>f</a>`+
				// Non-default port stays cross-origin.
				`<a href="https://app.example.test:8443/f.zip" download>g</a>`),
	})
	by := verdicts(entries)
	if e := by[VerdictDangerousSchemeDownload]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOriginDownload]; e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictDownloadDowngrade]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSameOriginDownload]; e.Hits != 2 {
		t.Fatalf("default port read as cross-origin: %+v", entries)
	}
}

func TestHardeningAreaDownloadAndDuplicateAttrs(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			// <area> carries download like <a>.
			`<area href="https://cdn.example.test/f.zip" download>`+
				// First duplicate attribute wins in HTML parsing.
				`<a href="/f.zip" href="https://cdn.example.test/f.zip" download>x</a>`+
				`<a/href="/g.zip" download>y</a>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCrossOriginDownload]; e.Hits != 1 {
		t.Fatalf("area download missed: %+v", entries)
	}
	if e := by[VerdictSameOriginDownload]; e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningConcurrentAndHuge(t *testing.T) {
	// Concurrent Analyze must be race-free (the attribute
	// regex caches are shared package state).
	body := `<a href="/f.zip" download>` + strings.Repeat("x", 100000) + `</a>`
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			entries := Analyze([]models.Exchange{
				page("https://app.example.test/files", body)})
			if len(entries) != 1 || entries[0].Hits != 1 {
				t.Errorf("entries = %+v", entries)
			}
		}()
	}
	wg.Wait()
	// Direct helper boundaries: backslashes in a query are
	// data, not slashes; port 0 never folds to a default.
	if normalizeRef(`https://h.example.test/p?q=a\b`) != `https://h.example.test/p?q=a\b` {
		t.Fatalf("normalizeRef rewrote query backslash")
	}
	pageURL, _ := url.Parse("http://app.example.test/files")
	if v, _, _ := classifyLink(pageURL, "http://app.example.test:080/f.zip"); v != VerdictSameOriginDownload {
		t.Fatalf("classifyLink :080 = %q", v)
	}
	if v, _, _ := classifyLink(pageURL, "http://app.example.test:0/f.zip"); v != VerdictCrossOriginDownload {
		t.Fatalf("classifyLink :0 = %q", v)
	}
	if v, _, _ := classifyLink(pageURL, "%zz"); v != "" {
		t.Fatalf("classifyLink unparseable = %q", v)
	}
}
