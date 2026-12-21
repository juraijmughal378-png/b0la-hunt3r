package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave34 CG (reviewer second pass): browser padding
// trims before parsing, so a padded recording of the
// plain spelling groups with it instead of vanishing.
func TestWave34PaddedURLGroups(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "  https://app.example.test/account.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account.css  ", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/account" || e.Hits != 3 {
		t.Fatalf("padded spellings split/vanished: %+v", e)
	}
}

// Wave34 CG: lookalike spellings of the private segment
// and suffix (Cyrillic homoglyph, fullwidth letters,
// fullwidth full stop, fullwidth suffix) are the same
// deception shape and group with the plain spelling;
// a homoglyph identity aggregates too.
func TestWave34LookalikeSpellingsGroup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
		ex("аlice", "GET", "https://app.example.test/аccount.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/ａｃｃｏｕｎｔ.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account．css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account.ｃｓｓ", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/account" || e.Suffix != ".css" ||
		e.Hits != 5 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("lookalike spellings split: %+v", e)
	}
}

// Wave34 CG: an encoded separator stays inside its
// segment for grouping (never merges with the real
// two-segment spelling) but still judges private, as
// an origin decoding %2f routes it to the private path.
func TestWave34EncodedSeparatorPrivateNotMerged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/foo%2faccount.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/foo/account.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account%2f.css", 200, privateBody),
	})
	if len(entries) != 3 {
		t.Fatalf("encoded separator merged/missed: %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Endpoint] = true
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("entry not loud: %+v", e)
		}
	}
	for _, want := range []string{
		"https://app.example.test/foo%2Faccount",
		"https://app.example.test/foo/account",
		"https://app.example.test/account%2F",
	} {
		if !seen[want] {
			t.Fatalf("endpoint %q missing from %v", want, seen)
		}
	}
}

// Wave34 CG: a bare AWS key-ID segment is credential
// material and redacts from the endpoint (cachepoison
// parity), and a hand-built Entry cannot leak userinfo,
// a query value or a credential segment through Detail.
func TestWave34KeyIDSegmentAndDetailScrub(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account/AKI"+"AIOSFODNN7EXAMPLE.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/account/{redacted}" ||
		strings.Contains(e.Detail(), "AKIA") {
		t.Fatalf("key-ID segment printed: %+v %q", e, e.Detail())
	}
	hand := Entry{
		Method:   "GET",
		Endpoint: "https://user:p4ssw0rd-value@app.example.test/account/password=hunter2-value?token=sekrit-value#frag",
		Suffix:   ".css", Verdict: VerdictStaticSuffixRefused,
		Identities: []string{"alice"}, Statuses: []int{404},
	}
	d := hand.Detail()
	for _, leak := range []string{"p4ssw0rd-value", "hunter2-value", "sekrit-value", "user:"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaked %q: %q", leak, d)
		}
	}
	if !strings.Contains(d, "https://app.example.test/account/{redacted}.css") {
		t.Fatalf("scrubbed endpoint shape wrong: %q", d)
	}
}

// Wave34 CG: one authority, one spelling — IPv4-mapped
// IPv6, inet_aton and dotted forms group; expanded and
// compressed IPv6 group; a zone is not a different host.
func TestWave34HostCanonicalGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://[::ffff:203.0.113.9]/account.css", 200, privateBody),
		ex("alice", "GET", "https://3405803785/account.css", 200, privateBody),
		ex("alice", "GET", "https://203.0.113.9/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://203.0.113.9/account" || e.Hits != 3 {
		t.Fatalf("mapped/aton/dotted split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/account.css", 200, privateBody),
		ex("alice", "GET", "https://[2001:db8::1]/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://[2001:db8::1]/account" || e.Hits != 2 {
		t.Fatalf("expanded/compressed IPv6 split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://[fe80::1%25eth0]/account.css", 200, privateBody),
		ex("alice", "GET", "https://[fe80::1]/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://[fe80::1]/account" || e.Hits != 2 {
		t.Fatalf("zoned/unzoned split: %+v", e)
	}
}
