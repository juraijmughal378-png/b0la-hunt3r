package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6A (dead oldest): the old-version axis must not
// stop at the oldest variant. v1 retired and refusing
// while v2 still serves beside v3 is the same zombie
// shape — the check is any older-than-newest variant
// still serving, and Oldest names that served variant so
// the Detail stays true.
func TestWave6ADeadOldestStillFlagsServedOlder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 404, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/invoices/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("entries=%+v, want one old-version zombie", entries)
	}
	if entries[0].Oldest != "v2" || entries[0].Newest != "v3" {
		t.Fatalf("oldest/newest=%s/%s, want served v2 to v3", entries[0].Oldest, entries[0].Newest)
	}
	if !strings.Contains(entries[0].Detail(), "oldest version v2 still serves") {
		t.Fatalf("detail must name the served older variant: %s", entries[0].Detail())
	}
	// Every older variant dead is not a zombie.
	none := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 404, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/invoices/1", 410, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/invoices/1", 200, "{}"),
	})
	if len(none) != 0 {
		t.Fatalf("all older dead flagged: %+v", none)
	}
}

// Wave 6A (deprecated served): deprecation evidence on a
// refused old variant plus a success on the new variant
// is a healthy migration, not a deprecated endpoint still
// serving. The evidence and the success must belong to
// the same variant (not necessarily the same exchange:
// the pinned same-variant mixed case still verdicts).
func TestWave6ADeprecatedEvidenceMustMatchServedVariant(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/invoices/1", 404,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("alice", "GET", "https://api.example.test/v2/invoices/1", 200, "{}"),
	})
	for _, e := range entries {
		if e.Verdict == VerdictDeprecatedServed {
			t.Fatalf("cross-variant evidence fabricated deprecated-served: %+v", entries)
		}
	}
	// Same variant: evidence on the refusal, success on a
	// later exchange of that variant — still served.
	entries = Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/invoices/1", 404,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("same-variant deprecated entries=%+v", entries)
	}
}

// Wave 6A (spelling): invisible/fullwidth version
// segments and browser URL spellings name the same route
// the siblings already group; stg/preprod/nonprod and
// underscore-affixed staging labels are non-production
// hosts; a BOM-prefixed JSON body and a numeric 1.0
// marker are deprecation evidence a JSON stack reads.
func TestWave6ASpellingAndMarkerShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v\u200b1/invoices/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/ｖ２/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1" || entries[0].Newest != "v2" {
		t.Fatalf("invisible/fullwidth version entries=%+v", entries)
	}
	for _, host := range []string{
		"stg.example.test", "preprod.example.test",
		"nonprod.example.test", "staging_eu.example.test",
		"api_staging.example.test",
	} {
		if !isNonProdHost(host) {
			t.Errorf("%s not recognised as non-production", host)
		}
	}
	if isNonProdHost("prod.example.test") || isNonProdHost("stgery.example.test") {
		t.Errorf("production-looking host flagged non-production")
	}
	// Browser spelling: backslashes after an https scheme.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", `https:\\staging.example.test\v1\invoices\1`, 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Fatalf("browser-spelled staging entries=%+v", entries)
	}
	for _, body := range []string{
		"\ufeff" + `{"deprecated":true}`,
		`{"deprecated":1.0}`,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/invoices/1", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
			t.Errorf("body %q entries=%+v, want deprecated served", body, entries)
		}
	}
	// Identity/method invisible and fullwidth spellings
	// aggregate with the plain form and never print raw.
	if got := cleanIdentity("alice\u202e"); got != "alice" {
		t.Errorf("cleanIdentity bidi = %q, want alice", got)
	}
	if got := cleanMethod("ＰＯＳＴ"); got != "POST" {
		t.Errorf("cleanMethod fullwidth = %q, want POST", got)
	}
}
