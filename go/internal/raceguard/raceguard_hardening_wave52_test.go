package raceguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 52: identity/method padding, cross-host grouping,
// matrix/backslash/dot spellings, empty guard values.

func TestWave52IdentityAndMethodPaddingAggregate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", " post ", "https://api.test/api/redeem", 200, "{}"),
		ex("alice\nFAKE", "POST", "https://api.test/api/redeem", 200, "{}"),
		ex("alice\u200b", "P OST", "https://api.test/api/redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess || e.MaxDuplicates != 3 {
		t.Fatalf("padded spellings split duplicates: %+v", e)
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
	if strings.Contains(e.Detail(), "\n") || strings.Contains(e.Detail(), "FAKE") {
		t.Fatalf("detail injection: %q", e.Detail())
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST2", "https://api.test/api/redeem", 200, "{}"),
		ex("bob", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].MaxDuplicates != 1 {
		t.Fatalf("POST2/bob merged: %+v", entries)
	}
}

func TestWave52CrossHostNotMerged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://a.test/api/redeem", 200, "{}"),
		ex("alice", "POST", "https://b.test/api/redeem", 200, "{}"),
	})
	for _, e := range entries {
		if e.Verdict == VerdictDuplicateSuccess {
			t.Fatalf("cross-host fabricated duplicate: %+v", entries)
		}
	}
	if len(entries) != 2 {
		t.Fatalf("want one entry per host, got %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://API.test.:443/api/redeem", 200, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess || e.MaxDuplicates != 2 {
		t.Fatalf("same-host spellings split: %+v", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test:8443/api/redeem", 200, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	for _, e := range entries {
		if e.Verdict == VerdictDuplicateSuccess {
			t.Fatalf("cross-port fabricated duplicate: %+v", entries)
		}
	}
}

func TestWave52MatrixBackslashDotSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/redeem;jsessionid=SECRETVALUE123", 200, "{}"),
		ex("alice", "POST", "https://api.test/api/./redeem", 200, "{}"),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess || e.Template != "/api/redeem" {
		t.Fatalf("matrix/dot spelling missed or split: %+v", e)
	}
	if strings.Contains(e.Template+e.Detail(), "SECRETVALUE123") {
		t.Fatalf("matrix value leaked: %+v %q", e, e.Detail())
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", `https://api.test\api\redeem`, 200, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 200, "{}"),
	})
	e = hardeningOnly(t, entries)
	if e.Verdict != VerdictDuplicateSuccess {
		t.Fatalf("backslash spelling missed: %+v", entries)
	}
}

func TestWave52GuardPresenceOnlyValueNeverRead(t *testing.T) {
	// Documented contract: presence only is judged,
	// values are never read (recorded values may be
	// redacted to empty). A present guard header
	// suppresses whatever its recorded value, and the
	// value never reaches the entry or Detail.
	entries := Analyze([]models.Exchange{
		exH("alice", "POST", "https://api.test/api/redeem", 200, "{}",
			[]models.HeaderRecord{{Name: "Idempotency-Key", Present: true, Value: "SECRETKEYVALUE"}}),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictUnguardedSurface {
		t.Fatalf("present guard header: %+v", e)
	}
	if strings.Contains(e.Detail()+e.Template+e.Host, "SECRETKEYVALUE") {
		t.Fatalf("guard value leaked: %+v", e)
	}
}

func TestWave52MalformedAndHugeInputs(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/api/redeem", 600, big),
		ex("alice", "POST", "://bad url", 200, "{}"),
		ex("alice", "POST", "", 200, "{}"),
		ex("alice", "POST", "https://api.test/api/redeem", 0, "{}"),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("malformed/nonsense status went loud: %+v", e)
		}
		if strings.Contains(e.Detail(), big[:64]) {
			t.Fatal("body leaked into detail")
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil input: %+v", got)
	}
}
