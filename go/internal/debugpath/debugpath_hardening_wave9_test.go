package debugpath

// Hardening wave 9 (extra session): mirror adminpath's
// 2026-12-19 lookalike/secret scrubbing — lookalike debug
// segments and fullwidth methods must not dodge the
// inventory, secret-shaped identity labels and methods must
// never print, control bytes cannot inject report lines,
// host spellings (leading-zero ports, trailing dots,
// fullwidth letters) group together, and hand-built Detail
// values are scrubbed like Analyze output.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave9LookalikeSegmentsAndMethods(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("bob", "\uff27\uff25\uff34", "https://api.example.test/\uff41ctuator", 403), // fullwidth GET + a
		ex("bob", "GET", "https://api.example.test/\u0430ctuator", 403),                // Cyrillic a
		ex("bob", "GET", "https://api.example.test/act\u200buator", 403),               // zero-width
		ex("bob", "GET", "https://api.example.test/api\uff0factuator", 403),            // fullwidth slash
	})
	// The /api/actuator spelling is a different endpoint;
	// the other four spellings are one row.
	var e Entry
	for _, en := range entries {
		if en.Endpoint == "https://api.example.test/actuator" {
			e = en
		}
	}
	if len(entries) != 2 || e.Hits != 4 || e.Method != "GET" {
		t.Fatalf("entries = %+v, want GET actuator (4 hits) + /api/actuator", entries)
	}
}

func TestWave9SecretLabelAndMethodRedacted(t *testing.T) {
	secret := "sk-" + "live-9f8e7d6c5b4a"
	entries := Analyze([]models.Exchange{
		ex("ghp_"+"1234567890abcdefghij", "GET", "https://api.example.test/actuator", 200),
		ex("alice@example.test", secret, "https://api.example.test/actuator", 200),
		ex(strings.Repeat("x", 500), strings.Repeat("X", 500), "https://api.example.test/actuator", 200),
	})
	for _, e := range entries {
		blob := e.Method + "|" + e.Endpoint + "|" + strings.Join(e.Identities, ",") + "|" + e.Detail()
		for _, bad := range []string{secret, "SK-LIVE", "ghp_", "alice@example.test", strings.Repeat("x", 200), strings.Repeat("X", 100)} {
			if strings.Contains(blob, bad) {
				t.Fatalf("leaked %q in %q", bad, blob)
			}
		}
	}
}

func TestWave9IdentityLookalikesAggregateCaseKept(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("\uff41lice", "GET", "https://api.example.test/actuator", 403),
		ex("\u0430lice", "GET", "https://api.example.test/actuator", 403),
		ex("alice\u00ad", "GET", "https://api.example.test/actuator", 403),
		ex("alice\u2060", "GET", "https://api.example.test/actuator", 403),
		ex("Alice", "GET", "https://api.example.test/actuator", 403),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"Alice", "alice"}) {
		t.Fatalf("identities = %q, want [Alice alice] (lookalikes folded, case kept)", e.Identities)
	}
}

func TestWave9ControlSegmentAndHostSpellings(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("bob", "GET", "https://api.example.test:0443/actuator", 403),
		ex("bob", "GET", "https://api.example.test../actuator.", 403),
		ex("bob", "GET", "https://\uff41pi.example.test/actuator%01evil", 403),
		ex("bob", "GET", "https://api.example.test/actuator/%0aFAKE-LINE", 403),
	}))
	if e.Hits != 5 || e.Endpoint != "https://api.example.test/actuator" {
		t.Fatalf("entry = %+v, want one grouped actuator row, 5 hits", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator/%0aFAKE-LINE", 200),
	})
	for _, en := range entries {
		if strings.ContainsAny(en.Endpoint+en.Detail(), "\r\n\x01") || strings.Contains(en.Endpoint, "FAKE") {
			t.Fatalf("control segment leaked: %+v detail %q", en, en.Detail())
		}
	}
}

func TestWave9DetailScrubsHandBuilt(t *testing.T) {
	secret := "sk-" + "live-9f8e7d6c5b4a"
	e := Entry{
		Method: secret, Verdict: VerdictServed, Kind: secret + "\nFAKE-LINE",
		Endpoint:   "https://user:" + secret + "@api.example.test/actuator/" + secret + "?token=" + secret,
		Identities: []string{"alice@example.test", "bob\u202e"},
		Hits:       1, Statuses: []int{200},
	}
	detail := e.Detail()
	for _, bad := range []string{secret, "SK-LIVE", "alice@example.test", "\n", "\u202e", "FAKE-LINE"} {
		if strings.Contains(detail, bad) {
			t.Fatalf("Detail leaked %q: %q", bad, detail)
		}
	}
}
