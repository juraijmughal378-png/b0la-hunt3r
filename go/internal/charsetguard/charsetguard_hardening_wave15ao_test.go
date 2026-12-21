package charsetguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const w15aoURL = "https://app.example.test/page"
const w15aoBody = `<html><head></head><body>x</body></html>`

func w15aoCTs(ex models.Exchange, cts ...string) models.Exchange {
	for _, ct := range cts {
		ex.ResponseHeaders = append(ex.ResponseHeaders,
			models.HeaderRecord{Name: "content-type", Present: true, Value: ct})
	}
	return ex
}

// Wave 15 AO: duplicate Content-Type records are judged
// each (parity with contenttypeguard wave 12 AD): a
// dangerous second duplicate is not hidden by a clean
// first, a non-HTML first duplicate does not skip an
// HTML second, identical duplicates count once.
func TestWave15AODupContentTypeJudgedEach(t *testing.T) {
	entries := Analyze([]models.Exchange{w15aoCTs(page(w15aoURL, w15aoBody),
		"text/html; charset=utf-8", "text/html; charset=utf-7")})
	by := verdicts(entries)
	if e, ok := by[VerdictDangerousCharset]; !ok || !e.Loud || e.Hits != 1 {
		t.Fatalf("dangerous duplicate hidden: %+v", entries)
	}
	if e, ok := by[VerdictUTF8Early]; !ok || e.Hits != 1 {
		t.Fatalf("clean duplicate lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{w15aoCTs(page(w15aoURL, w15aoBody),
		"application/json", "text/html; charset=utf-7")})
	if e, ok := verdicts(entries)[VerdictDangerousCharset]; !ok || !e.Loud {
		t.Fatalf("non-html first duplicate skipped html second: %+v", entries)
	}
	entries = Analyze([]models.Exchange{w15aoCTs(page(w15aoURL, w15aoBody),
		"text/html; charset=utf-8", "text/html; charset=utf-8",
		"TEXT/HTML; CHARSET=UTF-8")})
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("identical duplicates double-counted: %+v", entries)
	}
	// All duplicates non-HTML: still skipped entirely.
	entries = Analyze([]models.Exchange{w15aoCTs(page(w15aoURL, w15aoBody),
		"application/json", "text/plain; charset=utf-7")})
	if len(entries) != 0 {
		t.Fatalf("non-html duplicates judged: %+v", entries)
	}
}

// Wave 15 AO: Unicode separators (NBSP, line separator,
// ideographic space, zero-width) cannot split method or
// identity aggregation or inject into the template
// (parity with contenttypeguard wave 12 AD).
func TestWave15AOUnicodeSeparatorParity(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		ex := page("https://app.example.test/x/%e2%80%a8FAKE",
			`<html><head><meta charset="utf-8"></head></html>`)
		ex.IdentityLabel, ex.Method = id, method
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET"), mk("alice\u00a0", "G\u00a0ET"),
		mk("alice\u2028FAKE", "G\u2028ET"), mk("\u3000alice", "G\u200bET"),
	})
	if len(entries) != 1 || entries[0].Hits != 4 ||
		entries[0].Method != "GET" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.ContainsAny(entries[0].Template+entries[0].Detail(), "\u2028\u2029") {
		t.Fatalf("separator injection: %q", entries[0].Detail())
	}
}

// Wave 15 AO: an escaped quote inside a quoted parameter
// does not end it (a charset= after it is still inside
// the value), spaced quoted charsets and WHATWG UTF-8
// label aliases are UTF-8, not "other"/conflict.
func TestWave15AOCharsetParamSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{w15aoCTs(page(w15aoURL, w15aoBody),
		`text/html; note="a\";charset=utf-7"; charset=utf-8`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early || entries[0].Loud {
		t.Fatalf("escaped-quote param: %+v", entries)
	}
	for _, ct := range []string{
		`text/html; charset=" utf-8 "`,
		`text/html; charset=unicode11utf8`,
		`text/html; charset=unicode20utf8`,
		`text/html; charset=x-unicode20utf8`,
		"\ufefftext/html; charset=utf-8",
	} {
		entries = Analyze([]models.Exchange{w15aoCTs(page(w15aoURL, w15aoBody), ct)})
		if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early {
			t.Errorf("ct %q: %+v, want utf8 early", ct, entries)
		}
	}
	// Alias header vs canonical meta is not a conflict.
	entries = Analyze([]models.Exchange{w15aoCTs(
		page(w15aoURL, `<html><head><meta charset="utf-8"></head></html>`),
		"text/html; charset=unicode11utf8")})
	if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early {
		t.Fatalf("alias conflict invented: %+v", entries)
	}
}

// Wave 15 AO: a stray '<' is text, not a bogus comment:
// a meta after it is real, and a body of stray '<'
// cannot make the meta scan quadratic. Bogus-comment
// openers (<? <! </) still hide markup to the next '>'.
func TestWave15AOStrayLessThanBounded(t *testing.T) {
	for _, body := range []string{
		`<html><head>< <meta charset="utf-7"></head></html>`,
		`<html><head><3 <meta charset="utf-7"></head></html>`,
	} {
		entries := Analyze([]models.Exchange{page(w15aoURL, body)})
		if e, ok := verdicts(entries)[VerdictDangerousCharset]; !ok || !e.Loud {
			t.Errorf("body %q: %+v, want loud dangerous", body, entries)
		}
	}
	for _, body := range []string{
		`<html><head><?php <meta charset="utf-7"> ?><meta charset="utf-8"></head></html>`,
		`<html><head><!bogus <meta charset="utf-7">><meta charset="utf-8"></head></html>`,
	} {
		entries := Analyze([]models.Exchange{page(w15aoURL, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictUTF8Early {
			t.Errorf("bogus comment body %q: %+v", body, entries)
		}
	}
	huge := "<html><head>" + strings.Repeat("<", 150000) + ">" +
		`<meta charset="utf-8"></head></html>`
	start := time.Now()
	entries := Analyze([]models.Exchange{page(w15aoURL, huge)})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stray '<' scan took %v (quadratic?)", elapsed)
	}
	if len(entries) != 1 || entries[0].Verdict != VerdictLateCharset {
		t.Fatalf("huge stray body: %+v", entries)
	}
}
