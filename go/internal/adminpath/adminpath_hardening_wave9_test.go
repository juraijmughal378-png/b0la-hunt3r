package adminpath

// Hardening wave 9 (extra session): Windows/IIS segment
// spellings (trailing dot/space, NUL truncation, NTFS ADS)
// aggregate with the plain privileged route; secret-shaped
// methods cannot dodge redaction behind lookalike or spaced
// spellings; method-override resolution is deterministic and
// folds lookalike values; hand-built Detail values cannot
// inject lines or print a secret through Segment/Template.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave9SegmentSpellingsAggregate(t *testing.T) {
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/users", 200),
		h19ex("bob", "GET", "http://lab/admin./users", 403),
		h19ex("bob", "GET", "http://lab/admin%20/users", 403),
		h19ex("bob", "GET", "http://lab/admin%00.png/users", 403),
		h19ex("bob", "GET", "http://lab/admin::$DATA/users", 403),
	}))
	if r.Template != "/admin/users" || r.Hits != 5 || r.Verdict != VerdictRefused {
		t.Fatalf("route = %+v, want one /admin/users refused row, 5 hits", r)
	}
	// Dot segments keep their meaning: ".." still pops.
	if routes := Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/../users", 200),
	}); len(routes) != 0 {
		t.Fatalf("popped admin still flagged: %+v", routes)
	}
}

func TestWave9SecretMethodSpellingsRedacted(t *testing.T) {
	secret := "sk-" + "live-9f8e7d6c5b4a"
	r := h19only(t, Analyze([]models.Exchange{
		// Fullwidth spelling of the secret prefix.
		h19ex("alice", "\uff53\uff4b-live-9f8e", "http://lab/admin/users", 200),
		// Spaced spelling: whitespace is dropped by
		// normalisation, gluing the prefix back together.
		h19ex("alice", "s k-live-9f8e", "http://lab/admin/users", 200),
		h19ex("alice", "GET", "http://lab/admin/users", 200),
	}))
	h19noLeak(t, r, secret, "SK-LIVE", "sk-live")
	for _, m := range r.Methods {
		if m != "GET" && m != "{redacted}" {
			t.Fatalf("methods = %v, want only GET/{redacted}", r.Methods)
		}
	}
}

func TestWave9MethodOverrideDeterministicAndFolded(t *testing.T) {
	// Both override keys present: _method wins, every run
	// (map iteration must not pick the verb).
	for i := 0; i < 50; i++ {
		r := h19only(t, Analyze([]models.Exchange{
			h19ex("alice", "GET", "http://lab/admin/users/42?_method=DELETE&method_override=PUT", 200),
		}))
		if len(r.Methods) != 1 || r.Methods[0] != "DELETE" || r.WriteSuccesses != 1 {
			t.Fatalf("run %d route = %+v, want DELETE write", i, r)
		}
	}
	// Fullwidth override value and key still tunnel a write.
	r := h19only(t, Analyze([]models.Exchange{
		h19ex("alice", "GET", "http://lab/admin/users/42?_method=\uff24\uff25\uff2c\uff25\uff34\uff25", 200),
	}))
	if r.WriteSuccesses != 1 || len(r.Methods) != 1 || r.Methods[0] != "DELETE" {
		t.Fatalf("fullwidth override route = %+v, want DELETE write", r)
	}
}

func TestWave9DetailScrubsSegmentAndTemplate(t *testing.T) {
	secret := "sk-" + "live-9f8e7d6c5b4a"
	r := Route{
		Template:  "/admin/\nFAKE-LINE",
		Segment:   secret + "\nFAKE-LINE",
		Successes: 1, Verdict: VerdictOpen,
		Identities: []string{"alice"},
	}
	detail := r.Detail()
	for _, bad := range []string{secret, "\n", "FAKE-LINE"} {
		if strings.Contains(detail, bad) {
			t.Fatalf("Detail leaked %q: %q", bad, detail)
		}
	}
}
