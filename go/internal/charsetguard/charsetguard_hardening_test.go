package charsetguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A captured non-HTML content type settles the question:
// the response is not judged as HTML even when the body
// looks like markup and the charset is dangerous.
// application/xhtml+xml is still HTML for this guard.
func TestHardeningNonHTMLContentTypeSkippedXHTMLJudged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/api",
			`<html><head><meta charset="utf-7"></head></html>`),
			"application/json; charset=utf-7"),
		withCT(page("https://app.example.test/feed",
			`<html><head></head><body>x</body></html>`),
			"application/xhtml+xml; charset=utf-8"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early ||
		entries[0].Template != "/feed" ||
		strings.Join(entries[0].Shapes, ",") != "header:utf-8" {
		t.Fatalf("entries = %+v", entries)
	}
}

// An early meta declaring a legacy (or unknown) charset,
// with no header charset to cover it, is the non-UTF-8
// verdict with the meta category shape — known names are
// recorded, unknown names collapse to "other".
func TestHardeningMetaNonUTF8Early(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/legacy",
			`<html><head><meta charset="windows-1252"></head></html>`),
		page("https://app.example.test/unknown",
			`<html><head><meta charset="iso-8859-9"></head></html>`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	byTemplate := map[string]Entry{}
	for _, e := range entries {
		byTemplate[e.Template] = e
	}
	if e := byTemplate["/legacy"]; e.Verdict != VerdictNonUTF8Charset ||
		e.Loud || strings.Join(e.Shapes, ",") != "meta:windows-1252" {
		t.Fatalf("legacy entry = %+v", e)
	}
	if e := byTemplate["/unknown"]; e.Verdict != VerdictNonUTF8Charset ||
		strings.Join(e.Shapes, ",") != "meta:other" {
		t.Fatalf("unknown entry = %+v", e)
	}
}

// The http-equiv form is judged through its content
// attribute when the charset parameter is not preceded by
// whitespace (so the plain charset attribute scan does not
// see it first): "text/html;charset=..." with no space
// after the semicolon, single-quoted content, and an empty
// charset attribute alongside a real http-equiv value.
func TestHardeningHTTPEquivContentCharset(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/nospace",
			`<html><head><meta http-equiv="Content-Type" content="text/html;charset=windows-1252"></head></html>`),
		page("https://app.example.test/single",
			`<html><head><meta http-equiv='content-type' content='text/html;charset=utf-8'></head></html>`),
		page("https://app.example.test/emptyattr",
			`<html><head><meta http-equiv="content-type" charset="" content="text/html;charset=shift_jis"></head></html>`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	byTemplate := map[string]Entry{}
	for _, e := range entries {
		byTemplate[e.Template] = e
	}
	if e := byTemplate["/nospace"]; e.Verdict != VerdictNonUTF8Charset ||
		strings.Join(e.Shapes, ",") != "meta:windows-1252" {
		t.Fatalf("nospace entry = %+v", e)
	}
	if e := byTemplate["/single"]; e.Verdict != VerdictUTF8Early ||
		strings.Join(e.Shapes, ",") != "meta:utf-8" {
		t.Fatalf("single entry = %+v", e)
	}
	if e := byTemplate["/emptyattr"]; e.Verdict != VerdictNonUTF8Charset ||
		strings.Join(e.Shapes, ",") != "meta:shift_jis" {
		t.Fatalf("emptyattr entry = %+v", e)
	}
}

// An http-equiv meta whose content carries no charset does
// not stop the scan: a later meta declaration still wins.
// A content attribute on a meta that is not http-equiv
// content-type is not a charset declaration at all.
func TestHardeningHTTPEquivWithoutCharsetFallsThrough(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/later",
			`<html><head><meta http-equiv="Content-Type" content="text/html"><meta charset="utf-8"></head></html>`),
		page("https://app.example.test/not-equiv",
			`<html><head><meta name="description" content="text/html;charset=utf-8"></head></html>`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	byTemplate := map[string]Entry{}
	for _, e := range entries {
		byTemplate[e.Template] = e
	}
	if e := byTemplate["/later"]; e.Verdict != VerdictUTF8Early ||
		strings.Join(e.Shapes, ",") != "meta:utf-8" {
		t.Fatalf("later entry = %+v", e)
	}
	if e := byTemplate["/not-equiv"]; e.Verdict != VerdictMissingCharset ||
		strings.Join(e.Shapes, ",") != "meta:absent+header:not-captured" {
		t.Fatalf("not-equiv entry = %+v", e)
	}
}

// Loud entries sort before quiet ones even when the loud
// template would sort last alphabetically, and a set of
// quiet same-method entries orders by template then
// verdict. Each homogeneous set forces the comparator
// down the branch under test.
func TestHardeningSortLoudThenTemplateVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/aaa",
			`<html><head><meta charset="utf-8"></head></html>`),
		page("https://app.example.test/zzz",
			`<html><head><meta charset="utf-7"></head></html>`),
	})
	if len(entries) != 2 || !entries[0].Loud ||
		entries[0].Template != "/zzz" || entries[1].Loud {
		t.Fatalf("loud-first entries = %+v", entries)
	}

	var exchanges []models.Exchange
	for i := 11; i >= 0; i-- {
		exchanges = append(exchanges, page(
			fmt.Sprintf("https://app.example.test/p%02d", i),
			`<html><head><meta charset="utf-8"></head></html>`))
	}
	entries = Analyze(exchanges)
	if len(entries) != 12 {
		t.Fatalf("entries = %+v", entries)
	}
	for i, e := range entries {
		if want := fmt.Sprintf("/p%02d", i); e.Template != want {
			t.Fatalf("entries[%d].Template = %q, want %q (all: %+v)",
				i, e.Template, want, entries)
		}
	}

	// Same method and template, quiet verdicts only: the
	// verdict tiebreak decides the order.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/same",
			`<html><head><meta charset="utf-8"></head></html>`),
		page("https://app.example.test/same",
			`<html><head></head><body>x</body></html>`),
		page("https://app.example.test/same",
			`<html><head><meta charset="windows-1252"></head></html>`),
	})
	if len(entries) != 3 ||
		entries[0].Verdict != VerdictMissingCharset ||
		entries[1].Verdict != VerdictNonUTF8Charset ||
		entries[2].Verdict != VerdictUTF8Early {
		t.Fatalf("verdict-order entries = %+v", entries)
	}
}
