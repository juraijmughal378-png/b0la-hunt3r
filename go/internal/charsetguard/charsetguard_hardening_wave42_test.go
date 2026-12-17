package charsetguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const w42URL = "https://app.example.test/page"

// Wave 42: meta declarations in comments, script
// strings, template and textarea are inert markup.
func TestWave42InertMetaContexts(t *testing.T) {
	for _, body := range []string{
		`<html><head><!-- <meta charset="utf-7"> --><meta charset="utf-8"></head></html>`,
		`<html><head><script>var s = '<meta charset="utf-7">';</script><meta charset="utf-8"></head></html>`,
		`<html><head><template><meta charset="utf-7"></template><meta charset="utf-8"></head></html>`,
		`<html><head><textarea><meta charset="utf-7"></textarea><meta charset="utf-8"></head></html>`,
		`<html><head><meta name="x" content="charset=utf-7"><meta charset="utf-8"></head></html>`,
		`<html><head><meta data-charset="utf-7"><meta charset="utf-8"></head></html>`,
	} {
		entries := Analyze([]models.Exchange{page(w42URL, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early || entries[0].Loud {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
}

// Wave 42: WHATWG UTF-7 labels are dangerous; an
// unquoted http-equiv content still declares; a late
// meta is ignored by the prescan, not loud.
func TestWave42CharsetSpellings(t *testing.T) {
	for _, label := range []string{
		"unicode-1-1-utf-7", "unicode-2-0-utf-7", "x-unicode-2-0-utf-7",
	} {
		body := `<html><head><meta charset="` + label + `"></head></html>`
		entries := Analyze([]models.Exchange{page(w42URL, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictDangerousCharset {
			t.Fatalf("label %s entries = %+v", label, entries)
		}
	}
	body := `<html><head><meta http-equiv=content-type content=text/html;charset=utf-8></head></html>`
	if entries := Analyze([]models.Exchange{page(w42URL, body)}); len(entries) != 1 ||
		entries[0].Verdict != VerdictUTF8Early {
		t.Fatalf("unquoted http-equiv entries = %+v", entries)
	}
	late := "<html><head>" + strings.Repeat(" ", 1100) +
		`<meta charset="utf-7"></head></html>`
	entries := Analyze([]models.Exchange{page(w42URL, late)})
	if len(entries) != 1 || entries[0].Verdict != VerdictLateCharset || entries[0].Loud {
		t.Fatalf("late dangerous meta entries = %+v", entries)
	}
	// Header UTF-8 covers a late meta entirely.
	covered := Analyze([]models.Exchange{
		withCT(page(w42URL, late), "text/html; charset=utf-8")})
	if len(covered) != 1 || covered[0].Verdict != VerdictUTF8Early {
		t.Fatalf("covered late meta entries = %+v", covered)
	}
}

// Wave 42: <header> and commented markup are not HTML
// evidence; a real head is.
func TestWave42HTMLDetection(t *testing.T) {
	for _, body := range []string{
		`<header>nav</header><p>text</p>`,
		`<!-- <html><head> --><p>text</p>`,
		`{"note":"<html><head>"}`,
	} {
		if entries := Analyze([]models.Exchange{page(w42URL, body)}); len(entries) != 0 {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(w42URL,
		`<html lang="en"><head><meta charset="utf-8"></head></html>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early {
		t.Fatalf("real html entries = %+v", entries)
	}
}

// Wave 42: identity/method padding aggregates; planted
// charset text never lands in a report.
func TestWave42PaddingSecrets(t *testing.T) {
	body := `<html><head><meta charset="sekrit42-charset"></head></html>`
	mk := func(id, method string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method,
			Status: 200, URL: w42URL + "?token=sekrit42", ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", "G ET"), mk("alice\nFAKE", "get"), mk("alice\u200b", "GET"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "sekrit42") ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("detail leak: %q", entries[0].Detail())
	}
}

// Wave 42: empty/malformed/huge inputs stay bounded
// and deterministic.
func TestWave42StressDeterminism(t *testing.T) {
	for _, body := range []string{"", "<", "<html><head><meta", "\x00\xff<html>"} {
		_ = Analyze([]models.Exchange{page(w42URL, body)})
	}
	huge := "<html><head>" + strings.Repeat("<!-- x -->", 40000) +
		`<meta charset="utf-8"></head></html>`
	first := Analyze([]models.Exchange{page(w42URL, huge)})
	second := Analyze([]models.Exchange{page(w42URL, huge)})
	if len(first) != len(second) || (len(first) > 0 && first[0].Detail() != second[0].Detail()) {
		t.Fatalf("nondeterministic: %+v vs %+v", first, second)
	}
}
