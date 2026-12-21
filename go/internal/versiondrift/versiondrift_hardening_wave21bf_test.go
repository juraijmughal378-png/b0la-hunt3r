package versiondrift

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening extra wave 21 BF (2026-12-20):
// protocol-relative recordings dropped whole, host
// spellings (fullwidth, format chars, trailing dots,
// punycode) splitting one service, unbounded template
// segment count and identity-label length bloating the
// report, and a leading-zero dotted component winning
// the display spelling.

// A protocol-relative recording names a host without a
// scheme: variants on that host still group (and can
// show asymmetry), but they must not merge with the
// https origin of the same host — the scheme is unknown.
func TestWave21BFProtocolRelativeGroupsByHost(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "//lab.example.test/api/v2/users/4", 403),
		ex("alice", "GET", "//lab.example.test/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("protocol-relative family = %+v, want asymmetry", f)
	}
	// The backslash spelling resolves the same way.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", `\\lab.example.test\api\v2\users\4`, 403),
		ex("alice", "GET", "//lab.example.test/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("backslash protocol-relative family = %+v", f)
	}
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "//lab.example.test/api/v2/users/4", 403),
		ex("alice", "GET", "https://lab.example.test/api/users/4", 200),
	})
	if len(families) != 0 {
		t.Fatalf("protocol-relative merged with https origin: %+v", families)
	}
}

// Fullwidth, format-char, multi-trailing-dot and
// punycode spellings of one host are one service;
// splitting them misses the asymmetry.
func TestWave21BFHostSpellingsGroup(t *testing.T) {
	pairs := [][2]string{
		{"https://ｌａｂ.example.test/api/v2/users/4",
			"https://lab.example.test/api/users/4"},
		{"https://lab\u200b.example.test/api/v2/users/4",
			"https://lab.example.test/api/users/4"},
		{"https://lab.example.test../api/v2/users/4",
			"https://lab.example.test/api/users/4"},
		{"https://münchen.example.test/api/v2/users/4",
			"https://xn--mnchen-3ya.example.test/api/users/4"},
	}
	for _, pair := range pairs {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 403),
			ex("alice", "GET", pair[1], 200),
		}))
		if f.Verdict != VerdictAsymmetry {
			t.Fatalf("host spellings %q / %q split: %+v", pair[0], pair[1], f)
		}
	}
}

// A path with thousands of segments is a value, not
// route structure: it must not print a multi-kilobyte
// template (or fabricate a family by truncation), and
// an over-long identity label is redacted like an
// over-long method instead of printing verbatim.
func TestWave21BFBoundedTemplateAndIdentity(t *testing.T) {
	huge := strings.Repeat("seg/", 5000)
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/"+huge+"users/4", 403),
		ex("alice", "GET", "http://lab/api/"+huge+"users/4", 200),
	})
	if len(families) != 0 {
		t.Fatalf("huge-segment path fabricated family (template %d bytes)",
			len(families[0].Template))
	}
	longLabel := strings.Repeat("alice-", 200)
	f := only(t, Analyze([]models.Exchange{
		ex(longLabel, "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
	}))
	for _, v := range f.Variants {
		for _, id := range v.Identities {
			if len(id) > 64 {
				t.Fatalf("variant %s identity length %d unbounded", v.Name, len(id))
			}
		}
	}
	if rendered := renderedAll([]Family{f}); strings.Contains(rendered, longLabel) {
		t.Fatalf("long identity label printed verbatim")
	}
}

// v2.07 is the v2.7 variant; the plain spelling, not
// the leading-zero one, is the display name.
func TestWave21BFDisplayLeadingZeroComponent(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2.07/users/4", 403),
		ex("alice", "GET", "http://lab/api/v2.7/users/4", 200),
		ex("alice", "GET", "http://lab/api/users/4", 200),
	}))
	if got := variantNames(f); !reflect.DeepEqual(
		got, []string{"unversioned", "v2.7"}) {
		t.Fatalf("variants = %v, want [unversioned v2.7]", got)
	}
}
