package contenttypeguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 5: tag names need a real boundary
// (<htmlx> is not HTML), fragments after comments are
// HTML, and an <html> element inside an XML root does
// not turn the document into HTML.
func TestHardeningSniffTagBoundaries(t *testing.T) {
	for _, body := range []string{`<htmlx>hi</htmlx>`, `<svgx>hi</svgx>`, `<scriptx>hi</scriptx>`} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
			t.Errorf("%s flagged HTML: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", "<a\thref=\"/x\">y</a>", "text/plain; charset=utf-8"),
		page("https://app.example.test/a", `<!-- note --><form action="/x"></form>`, "text/plain; charset=utf-8"),
		page("https://app.example.test/a", "\ufeff<!-- note --><html></html>", "image/png"),
	})
	if e := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !e.Loud || e.Hits != 3 {
		t.Fatalf("fragment/comment HTML = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/a", `<root><html>inner</html></root>`, "application/xml"),
		page("https://app.example.test/a", `<!DOCTYPE svg><svg></svg>`, "image/svg+xml"),
	})
	if e := verdicts(entries)[VerdictTypeMatchesBody]; e.Hits != 2 {
		t.Fatalf("xml/svg match = %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
		t.Fatalf("xml root flagged HTML: %+v", entries)
	}
}

// Charset parameters parse as MIME parameters: a
// semicolon inside a quoted note is not a parameter,
// single quotes do not quote, the first duplicate wins,
// and spacing around '=' and inside quotes is fine.
func TestHardeningCharsetParams(t *testing.T) {
	missing := []string{
		`text/html; note="; charset=utf-8"`,
		`text/html; charset='utf-8'`,
		`text/html; charset=; charset=utf-8`,
	}
	for _, ct := range missing {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `<html></html>`, ct),
		})
		if _, ok := verdicts(entries)[VerdictMissingCharset]; !ok {
			t.Errorf("%s: entries = %+v, want missing charset", ct, entries)
		}
	}
	present := []string{
		`text/html; note="x;y"; charset = " utf-8 "`,
		`text/html; CHARSET=UTF-8`,
	}
	for _, ct := range present {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `<html></html>`, ct),
		})
		if _, ok := verdicts(entries)[VerdictMissingCharset]; ok {
			t.Errorf("%s: entries = %+v, want charset present", ct, entries)
		}
		if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; !ok {
			t.Errorf("%s: entries = %+v, want match", ct, entries)
		}
	}
}

// Body shapes: UTF-16 HTML, JSON scalars, JSON with
// trailing garbage, WebP and gzip magic.
func TestHardeningBodyShapes(t *testing.T) {
	utf16 := "\xff\xfe<\x00h\x00t\x00m\x00l\x00>\x00<\x00/\x00h\x00t\x00m\x00l\x00>\x00"
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", utf16, "text/plain; charset=utf-8"),
	})
	if e := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !e.Loud || e.Hits != 1 {
		t.Fatalf("utf16 html = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://api.example.test/a", `123`, "application/json"),
		page("https://api.example.test/a", `"ok"`, "application/json"),
		page("https://api.example.test/a", "RIFF\x24\x00\x00\x00WEBPVP8 ", "image/webp"),
		page("https://api.example.test/a", "\x1f\x8b\x08\x00rest", "application/gzip"),
	})
	if e := verdicts(entries)[VerdictTypeMatchesBody]; e.Hits != 4 {
		t.Fatalf("shape matches = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://api.example.test/a", `{"a":1} garbage`, "application/json"),
	})
	if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; ok {
		t.Fatalf("trailing garbage matched JSON: %+v", entries)
	}
}

// An NBSP-only body is content, not emptiness; huge
// truncated JSON still shapes as JSON; concurrent use
// is race-free.
func TestHardeningBoundariesHugeConcurrent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", "\u00a0", "text/html"),
	})
	if _, ok := verdicts(entries)[VerdictMissingCharset]; !ok {
		t.Fatalf("nbsp body = %+v", entries)
	}
	hugeJSON := `{"data":"` + strings.Repeat("x", 300000) + `"}`
	entries = Analyze([]models.Exchange{
		page("https://api.example.test/a", hugeJSON, "application/json"),
	})
	if e := verdicts(entries)[VerdictTypeMatchesBody]; e.Hits != 1 {
		t.Fatalf("huge json = %+v", entries)
	}
	exchanges := []models.Exchange{
		page("https://api.example.test/a", hugeJSON, "application/json"),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := Analyze(exchanges); len(got) != 1 {
				t.Errorf("concurrent Analyze = %+v", got)
			}
		}()
	}
	wg.Wait()
}

// Adversarial shape corpus: FTYP brands, UTF-16
// variants, unterminated markup prologues, invalid media
// types and escaped charset quotes.
func TestHardeningShapeCorpus(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", "\x00\x00\x00\x18ftypavif....", "image/avif"),
		page("https://app.example.test/a", "\x00\x00\x00\x18ftypmp42....", "video/mp4"),
		page("https://app.example.test/a", "\xfe\xff\x00<\x00h\x00t\x00m\x00l\x00>", "text/plain; charset=utf-8"),
		page("https://app.example.test/a", "<\x00h\x00t\x00m\x00l\x00>\x00", "text/plain; charset=utf-8"),
	})
	by := verdicts(entries)
	// Wave 41 CU: the mp42/video body now matches as
	// media->media instead of falling silent as "other".
	if by[VerdictTypeMatchesBody].Hits != 2 ||
		by[VerdictHTMLBodyNonHTMLType].Hits != 2 {
		t.Fatalf("ftyp/utf16 = %+v", entries)
	}
	for body, ct := range map[string]string{
		`<!-- never closed`:       "text/html; charset=utf-8",
		`<?xml version="1.0"`:     "application/xml",
		`<!DOCTYPE`:               "text/html; charset=utf-8",
		`< 3 and <3`:              "text/plain; charset=utf-8",
		`{"a":"} not a close"} x`: "application/json",
	} {
		_ = Analyze([]models.Exchange{
			page("https://app.example.test/a", body, ct),
		})
	}
	// Invalid media type essence is "other": no mismatch
	// is invented, and it is not a text type.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/a", `hello`, "text / html"),
		page("https://app.example.test/a", `<html></html>`, `text/html; charset="utf\"8"`),
	})
	if _, ok := verdicts(entries)[VerdictMissingCharset]; ok {
		t.Fatalf("invalid/escaped charset = %+v", entries)
	}
}
