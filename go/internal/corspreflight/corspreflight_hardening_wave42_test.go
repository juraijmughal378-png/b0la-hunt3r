package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 42: OPTIONS2 is not OPTIONS — method
// normalisation must not strip digits into a preflight.
func TestWave42MethodLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS2", "https://api.example.test/items", 200, "", ""),
		ex("alice", "OPTIONS-2", "https://api.example.test/items", 200, "", ""),
	})
	if len(entries) != 0 {
		t.Fatalf("lookalike method entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", " options ", "https://api.example.test/items", 200, "", ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPreflightServed {
		t.Fatalf("padded OPTIONS entries = %+v", entries)
	}
}

// Wave 42: a malformed query pair must not drop the
// origin parameter beside it; JSON-escaped reflection
// counts; a bare scheme is not a meaningful origin.
func TestWave42OriginReflectionShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/x?bad=%zz&origin=https://app.example.test",
			200, "", `{"origin":"https://app.example.test"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Fatalf("partial query entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/x?origin=https://app.example.test",
			200, "", `{"origin":"https:\/\/app.example.test"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Fatalf("escaped reflection entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/x?origin=https://app.example.test",
			200, "", `{"origin":"\u0068ttps://app.example.test"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Fatalf("unicode-escaped reflection entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/x?origin=https://",
			200, "", `{"docs":"https://example.test/help"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("bare scheme entries = %+v", entries)
	}
	// Reflection inside a longer host is not reflection.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/x?origin=https://app.example.test",
			200, "", `{"origin":"https://app.example.test.evil.test"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("suffix host entries = %+v", entries)
	}
}

// Wave 42: endpoint spellings group — percent host,
// scheme-correct default ports, IPv6 default port.
func TestWave42EndpointSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://%61pi.example.test:443/items", 200, "", ""),
		ex("bob", "OPTIONS", "https://api.example.test/items", 200, "", ""),
		ex("alice", "OPTIONS", "http://api.example.test:443/items", 200, "", ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Endpoint == "https://api.example.test/items" &&
			e.Verdict != VerdictPreflightServedMultiIdentity {
			t.Fatalf("grouped entry = %+v", e)
		}
		if strings.Contains(e.Endpoint, "%61") {
			t.Fatalf("percent host not decoded: %+v", e)
		}
	}
	v6 := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "https://[::1]:443/items", 200, "", ""),
		ex("bob", "OPTIONS", "https://[::1]/items", 200, "", ""),
	})
	if len(v6) != 1 || v6[0].Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("ipv6 entries = %+v", v6)
	}
}

// Wave 42: identity padding aggregates and never
// injects detail lines; origin values stay out.
func TestWave42PaddingSecrets(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", "OPTIONS", "https://api.example.test/items?origin=https://sekrit42.example.test", 200, "", ""),
		ex("alice\nFAKE", "OPTIONS", "https://api.example.test/items", 200, "", ""),
		ex("alice\u200b", "OPTIONS", "https://api.example.test/items", 200, "", ""),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].Verdict != VerdictPreflightServed {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "sekrit42") ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("detail leak: %q", entries[0].Detail())
	}
}

// Wave 42: empty/malformed/huge inputs bounded and
// deterministic.
func TestWave42StressDeterminism(t *testing.T) {
	_ = Analyze(nil)
	_ = Analyze([]models.Exchange{ex("", "", "://bad", 0, "{", "")})
	huge := strings.Repeat(`{"origin":"https://app.example.test"},`, 20000)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 200,
			`{"origin":"https://app.example.test"}`, huge),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOriginParamReflected {
		t.Fatalf("huge entries = %+v", entries)
	}
}
