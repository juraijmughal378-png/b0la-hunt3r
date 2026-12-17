package cookieprefix

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 39: every WHATWG loopback spelling is
// exempt from insecure-transport, lookalikes are not, an
// unparseable/hostless URL invents no transport shape, and
// identity/method padding cannot split or inject.

func TestWave39LoopbackSpellingsExempt(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	for _, raw := range []string{
		"http://127.1:4000/",
		"http://0x7f000001:4000/",
		"http://2130706433:4000/",
		"http://0177.0.0.1:4000/",
		"http://127.0.1:4000/",
		"http://[::ffff:127.0.0.1]:4000/",
		"http://[0:0:0:0:0:0:0:1]:4000/",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostOK || entries[0].Loud {
			t.Fatalf("url %s entries = %+v, want host-ok", raw, entries)
		}
	}
	for _, raw := range []string{
		"http://127.0.0.1.evil.example/",
		"http://0x7f000001.evil.example/",
		"http://3232235521/", // 192.168.0.1
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation {
			t.Fatalf("url %s entries = %+v, want violation", raw, entries)
		}
	}
}

func TestWave39HostlessURLNoTransportShape(t *testing.T) {
	secureOK := models.CookieFlags{Prefix: "secure", Secure: true}
	for _, raw := range []string{"/relative", "http:///path", "://bad", ""} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, secureOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSecureOK {
			t.Fatalf("url %q entries = %+v, want secure-ok", raw, entries)
		}
	}
	// Missing Secure is still a violation whatever the URL.
	entries := Analyze([]models.Exchange{exchange("GET", "/relative", 200,
		models.CookieFlags{Prefix: "secure"})})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecureViolation ||
		strings.Contains(strings.Join(entries[0].Shapes, ","), "insecure-transport") {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestWave39IdentityMethodPadding(t *testing.T) {
	cookie := models.CookieFlags{Prefix: "secure"}
	entries := Analyze([]models.Exchange{
		func() models.Exchange {
			e := exchange(" get ", "https://app.example.test/", 200, cookie)
			e.IdentityLabel = " alice "
			return e
		}(),
		func() models.Exchange {
			e := exchange("G\x00ET", "https://app.example.test/", 200, cookie)
			e.IdentityLabel = "alice\nFAKE"
			return e
		}(),
		exchange("GET", "https://app.example.test/", 200, cookie),
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("entries = %+v", entries)
	}
	again := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/", 200, cookie),
		func() models.Exchange {
			e := exchange("G\x00ET", "https://app.example.test/", 200, cookie)
			e.IdentityLabel = "alice\nFAKE"
			return e
		}(),
		func() models.Exchange {
			e := exchange(" get ", "https://app.example.test/", 200, cookie)
			e.IdentityLabel = " alice "
			return e
		}(),
	})
	if !reflect.DeepEqual(entries, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
}

func TestWave39PrefixDriftAndHuge(t *testing.T) {
	// Recorder drift in the category still judges; unknown
	// categories with secret-shaped values never leak.
	for _, prefix := range []string{" HOST ", "Secure", "host-case\n"} {
		entries := Analyze([]models.Exchange{exchange("GET",
			"https://app.example.test/", 200, models.CookieFlags{Prefix: prefix})})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("prefix %q entries = %+v", prefix, entries)
		}
	}
	entries := Analyze([]models.Exchange{exchange("GET",
		"https://app.example.test/", 200,
		models.CookieFlags{Prefix: strings.Repeat("SECRET", 10000)})})
	if len(entries) != 0 {
		t.Fatalf("unknown huge prefix entries = %+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil entries = %+v", entries)
	}
}

func TestWave39CaseMismatchShapesStable(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "http://app.example.test/", 200,
			models.CookieFlags{Prefix: "secure-case", Secure: true}),
		exchange("GET", "http://app.example.test/", 200,
			models.CookieFlags{Prefix: "host-case", Secure: true,
				PathPresent: true, PathRoot: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCaseMismatch ||
		entries[0].Hits != 2 || len(entries[0].Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}
