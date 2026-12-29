package downloadguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Browsers IDNA-map unicode label separators (U+3002,
// U+FF0E, U+FF61) and fullwidth letters in a host before
// resolving it, so those spellings are the same origin as
// the ASCII spelling — and localhost with a unicode-dot
// trailing separator is still the loopback secure context.
func TestUnicodeHostSpellings20261229(t *testing.T) {
	same := []string{
		"https://app。example。test/report.zip", // ideographic full stops
		"https://app．example．test/report.zip", // fullwidth full stops
		"https://app｡example｡test/report.zip", // halfwidth ideographic full stops
		"https://ａｐｐ.example.test/report.zip", // fullwidth letters
	}
	for _, href := range same {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/files",
				`<a href="`+href+`" download>file</a>`),
		})
		by := verdicts(entries)
		if e, ok := by[VerdictSameOriginDownload]; !ok || e.Loud {
			t.Errorf("href %q: entries = %+v, want same-origin", href, entries)
		}
		if _, ok := by[VerdictCrossOriginDownload]; ok {
			t.Errorf("href %q: judged cross-origin: %+v", href, entries)
		}
	}

	// http loopback spelled with a unicode dot is not a
	// downgrade: browsers treat it as a secure context.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<a href="http://localhost。/report.zip" download>file</a>`),
	})
	if _, ok := verdicts(entries)[VerdictDownloadDowngrade]; ok {
		t.Errorf("loopback unicode-dot judged downgrade: %+v", entries)
	}
}

// Positive controls: a genuinely different host spelled
// with unicode dots is still cross-origin, an http target
// on a real host is still a loud downgrade, and a
// javascript: download is still dangerous.
func TestUnicodeHostControls20261229(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<a href="https://cdn。example。test/report.zip" download>file</a>`),
	})
	if _, ok := verdicts(entries)[VerdictCrossOriginDownload]; !ok {
		t.Errorf("different unicode-dot host: entries = %+v, want cross-origin", entries)
	}

	entries = Analyze([]models.Exchange{
		page("https://app.example.test/files",
			`<a href="http://app.example.test/report.zip" download>file</a>`+
				`<a href="javascript:alert(1)" download>bad</a>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictDownloadDowngrade]; !ok || !e.Loud {
		t.Errorf("known-bad downgrade: entries = %+v", entries)
	}
	if e, ok := by[VerdictDangerousSchemeDownload]; !ok || !e.Loud {
		t.Errorf("known-bad scheme: entries = %+v", entries)
	}
}
