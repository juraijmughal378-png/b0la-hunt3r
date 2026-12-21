package contenttypeguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 12 AD: duplicate Content-Type records are judged
// each (which duplicate a stack reads is stack-dependent),
// WHATWG HTML signatures <b>/<font> shape as HTML, a
// doctype internal subset cannot hide the root element,
// and Unicode separators/zero-widths cannot split
// aggregation or inject detail lines.

func TestWave12ADDupContentTypeJudgedEach(t *testing.T) {
	mk := func(body string, cts ...string) models.Exchange {
		ex := page("https://app.example.test/u", body, "")
		for _, ct := range cts {
			ex.ResponseHeaders = append(ex.ResponseHeaders,
				models.HeaderRecord{Name: "content-type", Present: true, Value: ct})
		}
		return ex
	}
	// HTML body: first duplicate says html, second plain.
	// Judging only the first misses the loud shape.
	entries := Analyze([]models.Exchange{
		mk("<html>hi</html>", "text/html; charset=utf-8", "text/plain; charset=utf-8"),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictHTMLBodyNonHTMLType]; !ok || e.Hits != 1 {
		t.Fatalf("dup html/plain: %+v, want loud hits=1", entries)
	}
	// Identical duplicates count once, not per record.
	entries = Analyze([]models.Exchange{
		mk("<html>hi</html>", "text/plain; charset=utf-8", "text/plain; charset=utf-8"),
	})
	if e := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; e.Hits != 1 {
		t.Fatalf("identical dups: %+v, want hits=1", entries)
	}
	// JSON body with a text/html duplicate is loud even
	// when the first duplicate is the honest JSON type.
	entries = Analyze([]models.Exchange{
		mk(`{"ok":true}`, "application/json", "text/html; charset=utf-8"),
	})
	if _, ok := verdicts(entries)[VerdictNonHTMLBodyHTMLType]; !ok {
		t.Fatalf("dup json/html: %+v, want loud", entries)
	}
	// A charset-less text duplicate is reported even when
	// its sibling carries a charset.
	entries = Analyze([]models.Exchange{
		mk("plain words", "text/plain; charset=utf-8", "text/plain"),
	})
	if _, ok := verdicts(entries)[VerdictMissingCharset]; !ok {
		t.Fatalf("dup charset: %+v, want missing charset", entries)
	}
}

func TestWave12ADWhatwgHTMLSignatures(t *testing.T) {
	for _, body := range []string{
		"<b onmouseover=alert(1)>x</b>",
		"<font color=red>x</font>",
		"<B>x</B>",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/u", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
			t.Errorf("body %q: %+v, want loud html", body, entries)
		}
	}
	// Lookalikes stay non-HTML.
	for _, body := range []string{"<bx>x</bx>", "<fontx>x</fontx>"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/u", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
			t.Errorf("body %q flagged html: %+v", body, entries)
		}
	}
}

func TestWave12ADDoctypeInternalSubset(t *testing.T) {
	// The '>' ending the ENTITY declaration inside the
	// subset must not end the doctype: the SVG root after
	// it is the shape, loud under a plain type.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/i",
			`<!DOCTYPE svg [ <!ENTITY x "y"> ]><svg onload=alert(1)></svg>`,
			"text/plain; charset=utf-8"),
	})
	if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
		t.Fatalf("svg subset doctype: %+v, want loud", entries)
	}
	// Same document honestly declared svg matches.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/i",
			`<!DOCTYPE svg [ <!ENTITY x "y>z"> ]><svg></svg>`,
			"image/svg+xml"),
	})
	if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; !ok {
		t.Fatalf("svg subset declared svg: %+v, want match", entries)
	}
	// XML root after a subset doctype stays XML.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/i",
			`<!DOCTYPE root [ <!ENTITY x "y"> ]><root><html>inner</html></root>`,
			"application/xml"),
	})
	if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; !ok {
		t.Fatalf("xml subset doctype: %+v, want match", entries)
	}
	if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
		t.Fatalf("xml subset flagged html: %+v", entries)
	}
}

func TestWave12ADUnicodeSeparatorInjection(t *testing.T) {
	var exchanges []models.Exchange
	for _, tc := range []struct{ identity, method, url string }{
		{"alice", "GET", "https://app.example.test/x"},
		{"alice\u2028FAKE", "G\u200bET", "https://app.example.test/x/%e2%80%a8"},
		{"alice\u00a0bob", "G\u00a0ET", "https://app.example.test/x"},
	} {
		ex := page(tc.url, "<html>hi</html>", "text/plain; charset=utf-8")
		ex.IdentityLabel, ex.Method = tc.identity, tc.method
		exchanges = append(exchanges, ex)
	}
	entries := Analyze(exchanges)
	e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]
	if !ok || e.Hits != 3 || e.Method != "GET" ||
		len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.ContainsAny(e.Template+e.Detail(), "\n\r\u2028\u2029") {
		t.Fatalf("injection: template %q detail %q", e.Template, e.Detail())
	}
}

func TestWave12ADManyCommentsNotQuadratic(t *testing.T) {
	for _, unit := range []string{"<!--x-->", "<!--x--!>"} {
		body := strings.Repeat(unit, 28000) + "<html>hi</html>"
		start := time.Now()
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/u", body, "text/plain; charset=utf-8"),
		})
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("unit %q sniff took %v (quadratic?)", unit, elapsed)
		}
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
			t.Fatalf("unit %q entries = %+v, want loud html", unit, entries)
		}
	}
}
