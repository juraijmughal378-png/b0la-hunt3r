package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane U adversarial review (2026-12-23): URI/path steering
// headers missing from the unkeyed set, lookalike/format
// Cache-Control directive spellings judged literally (in
// both directions), single-quoted Vary, and scheme-less
// "//word" body text (JS comments, a//b) read as a foreign
// host.

var laneUPublic = []models.HeaderRecord{hdr("cache-control", "public, max-age=300")}

func TestLaneUURIPathSteeringHeaders(t *testing.T) {
	for _, name := range []string{
		"x-original-uri", "x-forwarded-uri", "x-forwarded-path",
		"X-Original-URI", "x_original_uri",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200,
				[]models.HeaderRecord{hdr(name, "")}, laneUPublic, ""),
		})
		e := only(t, entries, VerdictUnkeyedCacheable)
		if !e.Loud || len(e.Headers) != 1 {
			t.Fatalf("%s entry = %+v, want loud unkeyed", name, e)
		}
	}
}

// Directive names fold like header names: a folded public
// is cacheable, and a folded no-store/private still
// forbids shared storage (the false-loud direction).
func TestLaneUDirectiveLookalikeFolding(t *testing.T) {
	unkeyed := []models.HeaderRecord{hdr("x-forwarded-host", "")}
	for _, cc := range []string{
		"ｐｕｂｌｉｃ", "pub\u200blic", "public\u200b",
		"ｓ-maxage=300", "max-age\u200b=300",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200, unkeyed,
				[]models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		if e := only(t, entries, VerdictUnkeyedCacheable); !e.Loud {
			t.Fatalf("cc %q entry = %+v, want loud", cc, e)
		}
	}
	for _, cc := range []string{
		"no-store\u200b, max-age=300",
		"private\u200b, max-age=300",
		"ｎｏ-ｓｔｏｒｅ, public",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200, unkeyed,
				[]models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("cc %q loud entry = %+v, want quiet only", cc, e)
			}
		}
		only(t, entries, VerdictUnkeyedPresent)
	}
	// Folded Pragma: no-cache suppresses a future Expires.
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/page", 200, unkeyed,
			[]models.HeaderRecord{
				hdr("pragma", "ｎｏ-ｃａｃｈｅ"),
				hdr("expires", "Wed, 01 Jan 2042 00:00:00 GMT"),
			}, ""),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("folded pragma loud entry = %+v", e)
		}
	}
}

func TestLaneUVarySingleQuoted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://app.example.test/page", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{
				hdr("cache-control", "public, max-age=300"),
				hdr("vary", "'x-forwarded-host'"),
			}, ""),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("single-quoted Vary loud entry = %+v", e)
		}
	}
	only(t, entries, VerdictUnkeyedPresent)
}

// Scheme-less "//word" in code/path text is not a reflected
// host; a dotted protocol-relative URL still is.
func TestLaneUForeignHostCommentShapes(t *testing.T) {
	for _, body := range []string{
		`{"path":"a//b"}`,
		"<script>//evilcomment\nvar x = 1;</script>",
		"<script>var y = a//b;</script>",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200, nil, laneUPublic, body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`<a href="//evil.example.net/x">y</a>`,
		`<a href="//localhost:8080/x">y</a>`,
		`{"next":"https://evil.example.net/x"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "https://app.example.test/page", 200, nil, laneUPublic, body),
		})
		if e := only(t, entries, VerdictForeignHost); !e.Loud || e.ForeignHosts != 1 {
			t.Fatalf("body %q entry = %+v, want loud foreign host", body, e)
		}
	}
}
