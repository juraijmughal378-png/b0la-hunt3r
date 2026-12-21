package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6 (extra): longest proven lifetime across expiry
// mechanisms, duplicated Akamai fields, microsecond and
// ISO-8601 epochs, Qiniu / CloudFront / weak-token expiry
// shapes, relative body links, hand-built Detail scrub.

func TestWave6LongestLifetimeAcrossMechanisms(t *testing.T) {
	// A short duration must not mask a long iat/exp window
	// on the same URL.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?sig=x&expires_in=60&iat=1000000000&exp=1002592000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 || entries[0].Param != "exp" {
		t.Fatalf("duration masked iat/exp: %+v", entries)
	}
	// Nor a short iat/exp an Akamai window.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?sig=x&iat=1000000000&exp=1000000060&hdnea=st=1000000000~exp=1002592000~hmac=abc", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("iat/exp masked akamai: %+v", entries)
	}
	// Ties keep the earlier mechanism's parameter.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?sig=x&expires_in=2592000&iat=1000000000&exp=1002592000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Param != "expires_in" {
		t.Fatalf("tie param = %+v, want expires_in", entries)
	}
}

func TestWave6AkamaiDuplicateFields(t *testing.T) {
	// Duplicated exp/st prove the longest window; an empty
	// hmac beside a real one does not unsign the token.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?hdnea=st=1000000060~st=1000000000~exp=1002592000~exp=1000000060~hmac=~hmac=abc", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("akamai duplicates: %+v", entries)
	}
}

func TestWave6EpochUnitsAndISO(t *testing.T) {
	// Microsecond epochs are 60 seconds here, not 60M.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?sig=x&iat=1000000000000000&exp=1000000060000000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictShortLived ||
		entries[0].MaxLifetimeSeconds != 60 {
		t.Fatalf("microsecond epoch: %+v", entries)
	}
	// ISO-8601 iat/exp pair proves its window.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?sig=x&iat=2026-01-01T00:00:00Z&exp=2026-02-01T00:00:00Z", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 31*24*60*60 {
		t.Fatalf("ISO iat/exp: %+v", entries)
	}
}

func TestWave6ProviderExpiryShapes(t *testing.T) {
	// Qiniu private URL: token= beside e=<epoch> is a
	// minted link, expiry unjudgeable without an issue time.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://cdn.example.test/o?e=1893456000&token=ak:signvalue", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable || entries[0].Param != "e" {
		t.Fatalf("qiniu: %+v", entries)
	}
	// A bare e= with no token stays quiet.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://cdn.example.test/o?e=1893456000", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("bare e inventoried: %+v", entries)
	}
	// Weak token beside a Tencent window proves lifetime.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?token=x&q-sign-time=1000000000;1002592000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("weak token + q-sign-time: %+v", entries)
	}
	// CloudFront policy URL: expiry rides in Policy, so it
	// is unjudgeable, never "no expiry".
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://d.example.test/o?Policy=eyJleHBpcnkiOjE4OTM0NTYwMDB9&Signature=x&Key-Pair-Id=K1", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable || entries[0].Param != "Policy" {
		t.Fatalf("cloudfront policy: %+v", entries)
	}
	// Policy without Key-Pair-Id is not the CloudFront shape.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://d.example.test/o?Policy=abc&Signature=x", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNoExpiry {
		t.Fatalf("policy without key pair: %+v", entries)
	}
	// PHP array spelling sig[]= is the same signature.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?sig[]=x&expires_in=2592000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
		t.Fatalf("sig[]: %+v", entries)
	}
}

func TestWave6BodyRelativeShapes(t *testing.T) {
	for name, body := range map[string]string{
		"dotdot":   `{"u":"../download?sig=x&expires_in=2592000"}`,
		"dot":      `{"u":"./download?sig=x&expires_in=2592000"}`,
		"bare":     `{"u":"download?sig=x&expires_in=2592000"}`,
		"query":    `{"u":"?sig=x&expires_in=2592000"}`,
		"markdown": "**https://b.example.test/o?sig=x&expires_in=2592000**",
		"brace":    "{https://b.example.test/o?sig=x&expires_in=2592000}",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/api", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictLongLived || entries[0].Hits != 1 {
			t.Errorf("%s body link: %+v, want one long-lived hit", name, entries)
		}
	}
	// An absolute URL in a body is still exactly one hit:
	// the relative matchers must not recount its tail.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/api", 200,
			`{"u":"https://b.example.test/o?sig=x&expires_in=2592000"}`),
	})
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("absolute body link double-counted: %+v", entries)
	}
}

func TestWave6DetailSchemePortScrub(t *testing.T) {
	secret := "ghp_" + "0123456789abcdefghij"
	for _, endpoint := range []string{
		secret + "://b.example.test/o?sig=abc123",
		"https://b.example.test:" + secret + "/o",
		"https://user:hunter2@b.example.test/o",
	} {
		hand := Entry{Method: "GET", Endpoint: endpoint, Verdict: VerdictLongLived,
			Param: "expires_in", Identities: []string{"alice"}, Hits: 1,
			Statuses: []int{200}, MaxLifetimeSeconds: 9999999}
		d := hand.Detail()
		for _, leak := range []string{secret, "hunter2", "abc123"} {
			if strings.Contains(d, leak) {
				t.Fatalf("hand-built detail leaked %q", leak)
			}
		}
	}
}
