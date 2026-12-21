package contenttypeguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41 CU reviewer second pass: HTML fragment elements
// beyond the original tag set shaped as xml (never loud),
// an absent Content-Type over an HTML/SVG body stayed
// quiet, a text body under a known non-text type was
// silently suppressed, audio/video/font/wasm types were
// "other", several binary magics were unrecognised,
// NDJSON shaped as generic text, and zero-width padding
// around the charset parameter name invented a missing
// charset. Each was confirmed failing before the fix.

func TestWave41CUHTMLFragmentTagsLoud(t *testing.T) {
	for _, body := range []string{
		`<i onclick=alert(1)>x</i>`, `<td onclick=alert(1)>x</td>`,
		`<tr><td>x</td></tr>`, `<option>x</option>`,
		`<noscript><p>x</p></noscript>`, `<center>x</center>`,
		`<listing>x</listing>`, `<plaintext>x`, `<u>x</u>`,
		`<frameset><frame></frameset>`, `<marquee>x</marquee>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body, "text/plain; charset=utf-8"),
		})
		if e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok || !e.Loud {
			t.Errorf("body %q: %+v, want loud html-body", body, entries)
		}
	}
	// A MathML root is not an HTML sniff signature.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<math><mi>x</mi></math>`,
			"text/plain; charset=utf-8"),
	})
	if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; ok {
		t.Fatalf("math flagged html: %+v", entries)
	}
}

func TestWave41CUMissingContentTypeHTMLLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<html><script>alert(1)</script>`, ""),
		page("https://app.example.test/a", `<svg onload=alert(1)>`, ""),
		page("https://app.example.test/a", `{"ok":true}`, ""),
	})
	var loud, quiet *Entry
	for i := range entries {
		if entries[i].Verdict != VerdictMissingContentType {
			t.Fatalf("unexpected entry %+v", entries[i])
		}
		if entries[i].Loud {
			loud = &entries[i]
		} else {
			quiet = &entries[i]
		}
	}
	if loud == nil || loud.Hits != 2 {
		t.Fatalf("loud missing-ct = %+v, entries %+v", loud, entries)
	}
	if quiet == nil || quiet.Hits != 1 {
		t.Fatalf("quiet missing-ct = %+v, entries %+v", quiet, entries)
	}
	// Order must not decide loudness.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/a", `{"ok":true}`, ""),
		page("https://app.example.test/a", `<html></html>`, ""),
	})
	if len(entries) != 2 || !entries[0].Loud {
		t.Fatalf("reordered entries = %+v, want loud first of two", entries)
	}
}

func TestWave41CUTextBodyKnownTypeMismatch(t *testing.T) {
	for _, ct := range []string{
		"image/png", "application/pdf", "application/json",
		"application/zip", "video/mp4", "font/woff2",
		"application/wasm", "image/svg+xml",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", "plain words here", ct),
		})
		if _, ok := verdicts(entries)[VerdictDeclaredMismatch]; !ok {
			t.Errorf("ct %q: %+v, want mismatch", ct, entries)
		}
	}
	// Opaque/unknown declared types still prove nothing.
	for _, ct := range []string{
		"application/octet-stream", "application/x-custom",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", "plain words here", ct),
		})
		if len(entries) != 0 {
			t.Errorf("ct %q: %+v, want silence", ct, entries)
		}
	}
	// JSON under a media/font type is a mismatch, not silence.
	for _, ct := range []string{"video/mp4", "font/woff2", "audio/mpeg"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `{"ok":true}`, ct),
		})
		if _, ok := verdicts(entries)[VerdictDeclaredMismatch]; !ok {
			t.Errorf("json ct %q: %+v, want mismatch", ct, entries)
		}
	}
}

func TestWave41CUMediaFontWasmMagicsMatch(t *testing.T) {
	cases := []struct{ body, ct string }{
		{"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00", "image/bmp"},
		{"\x00\x00\x02\x00\x01\x00", "image/x-icon"},
		{"PK\x05\x06" + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", "application/zip"},
		{"PK\x07\x08rest", "application/zip"},
		{"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00", "video/mp4"},
		{"\x1aE\xdf\xa3rest", "video/webm"},
		{"ID3\x03\x00rest", "audio/mpeg"},
		{"RIFF\x24\x00\x00\x00WAVEfmt ", "audio/wav"},
		{"OggSrest", "audio/ogg"},
		{"wOF2rest", "font/woff2"},
		{"\x00\x01\x00\x00rest", "font/ttf"},
		{"\x00asm\x01\x00\x00\x00", "application/wasm"},
	}
	for _, c := range cases {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", c.body, c.ct),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictTypeMatchesBody {
			t.Errorf("ct %q body %q: %+v, want match", c.ct, c.body, entries)
		}
	}
	// Plain text starting "BM" is not a BMP.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", "BM words and more words here",
			"text/plain; charset=utf-8"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTypeMatchesBody {
		t.Fatalf("BM text: %+v, want text match", entries)
	}
}

func TestWave41CUNDJSONAndCharsetPadding(t *testing.T) {
	ndjson := "{\"a\":1}\n{\"b\":2}\n"
	for _, ct := range []string{
		"application/json", "application/x-ndjson",
		"application/jsonlines",
	} {
		entries := Analyze([]models.Exchange{
			page("https://api.example.test/a", ndjson, ct),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictTypeMatchesBody {
			t.Errorf("ndjson ct %q: %+v, want match", ct, entries)
		}
	}
	// Trailing garbage after two JSON lines is not NDJSON.
	entries := Analyze([]models.Exchange{
		page("https://api.example.test/a",
			"{\"a\":1}\n{\"b\":2}\ngarbage\n", "application/json"),
	})
	if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; ok {
		t.Fatalf("garbage ndjson matched: %+v", entries)
	}
	// Zero-width/BOM padding around the charset name/value.
	for _, ct := range []string{
		"text/html; charset\u200b=utf-8",
		"text/html; \ufeffcharset=utf-8",
		"text/html; charset=\u200butf-8",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", "<html></html>", ct),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictTypeMatchesBody {
			t.Errorf("ct %q: %+v, want match (no missing charset)", ct, entries)
		}
	}
}
