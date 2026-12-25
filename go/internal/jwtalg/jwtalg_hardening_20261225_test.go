package jwtalg

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AG (2026-12-25): disguised alg/kid spellings,
// secret-shaped host labels, hand-built Detail scrubbing.

func TestAG25DisguisedNoneAlg(t *testing.T) {
	for name, header := range map[string]string{
		"zero width": "{\"alg\":\"n\u200bone\"}",
		"fullwidth":  "{\"alg\":\"\uff4e\uff4f\uff4e\uff45\"}",
		"homoglyph":  "{\"alg\":\"n\u043ene\"}",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/api/me", 200, token(header, "sig"), ""),
		}))
		if e.Verdict != VerdictAlgNoneServed || e.Algorithm != "none" {
			t.Fatalf("%s: disguised none missed: %+v", name, e)
		}
	}
}

func TestAG25DisguisedKidTraversal(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/api/me", 200,
			token("{\"alg\":\"HS256\",\"kid\":\"..\\u2215..\\u2215etc/passwd\"}", "sig"), ""),
	}))
	if e.Verdict != VerdictKidInjectionShapedServed {
		t.Fatalf("unicode-slash kid missed: %+v", e)
	}
}

func TestAG25SecretHostLabelAndHandBuiltDetail(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://canarysecretvalue123.example.test/api/me", 200,
			token(`{"alg":"none"}`, "sig"), ""),
	}))
	if strings.Contains(e.Endpoint+e.Detail(), "canarysecretvalue123") {
		t.Fatalf("secret host label leaked: %+v", e)
	}
	hb := Entry{
		Method:     "GET\nFAKE",
		Endpoint:   "https://app.example.test/api?token=canarysecretvalue123",
		Verdict:    VerdictAlgNoneServed,
		Algorithm:  "none\nFAKE",
		Identities: []string{"alice@example.test"},
	}
	d := hb.Detail()
	for _, bad := range []string{"\n", "FAKE", "canarysecretvalue123", "alice@example.test"} {
		if strings.Contains(d, bad) {
			t.Fatalf("hand-built detail leaked %q: %q", bad, d)
		}
	}
}
