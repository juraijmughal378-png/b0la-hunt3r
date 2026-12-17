package debugpath

// Hardening wave 46 (2026-12-17): zero-width identity
// padding, method digits, scheme-correct default ports,
// percent-encoded/backslash authorities, NTFS/null segment
// spellings, loopback host canonicalisation.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave46IdentityZeroWidthAndMethodDigits(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("\u200balice", "GET", "https://api.example.test/actuator", 200),
		ex("alice\ufeff", " get ", "https://api.example.test/actuator", 200),
		ex("\u00a0alice\u00a0", "G\x00ET", "https://api.example.test/actuator", 403),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) || e.Hits != 3 || e.Method != "GET" {
		t.Fatalf("entry = %+v, want one alice identity, GET, 3 hits", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("alice", "GET2", "https://api.example.test/actuator", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want GET and GET2 kept distinct", entries)
	}
}

func TestWave46SchemeDefaultPortOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://api.example.test/actuator", 200),
		ex("alice", "GET", "http://api.example.test:443/actuator", 403),
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("alice", "GET", "https://api.example.test:80/actuator", 403),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v, want 4 distinct scheme/port rows", entries)
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://[::1]/actuator", 200),
		ex("alice", "GET", "https://[::1]:443/actuator", 403),
		ex("alice", "GET", "https://[0:0:0:0:0:0:0:1]/actuator", 403),
	}))
	if e.Hits != 3 || e.Endpoint != "https://[::1]/actuator" {
		t.Fatalf("entry = %+v, want IPv6 spellings grouped", e)
	}
}

func TestWave46PercentHostAndBackslashAuthority(t *testing.T) {
	for _, raw := range []string{
		"https://%61pp.example.test/actuator",
		`https:\\app.example.test\actuator`,
		"https:/\\app.example.test/actuator",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		if e.Endpoint != "https://app.example.test/actuator" || e.Verdict != VerdictServed {
			t.Fatalf("%q entry = %+v, want served app.example.test/actuator", raw, e)
		}
	}
}

func TestWave46NTFSAndNullSegmentSpellings(t *testing.T) {
	for raw, kind := range map[string]string{
		"https://app.example.test/.env::$DATA":        KindDotEnv,
		"https://app.example.test/.env%00.png":        KindDotEnv,
		"https://app.example.test/phpinfo.php::$DATA": KindPHPInfo,
		"https://app.example.test/actuator%00":        KindActuator,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		if e.Kind != kind {
			t.Fatalf("%q kind = %s, want %s", raw, e.Kind, kind)
		}
		if strings.Contains(e.Endpoint, "\x00") || strings.Contains(e.Detail(), "\x00") {
			t.Fatalf("%q endpoint/detail carries NUL: %+v", raw, e)
		}
	}
}

func TestWave46LoopbackHostSpellingsGroup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.1/actuator", 200),
		ex("alice", "GET", "http://127.0.0.1/actuator", 403),
		ex("alice", "GET", "http://0x7f000001/actuator", 403),
		ex("alice", "GET", "http://2130706433/actuator", 403),
	}))
	if e.Hits != 4 || e.Endpoint != "http://127.0.0.1/actuator" {
		t.Fatalf("entry = %+v, want loopback spellings grouped", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/actuator;jsessionid=SHORTSECRET", 200),
	}))
	if strings.Contains(e.Endpoint+e.Detail(), "SHORTSECRET") {
		t.Fatalf("matrix secret leaked: %+v", e)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/actuatorx", 200),
		ex("alice", "GET", "https://app.example.test/xactuator", 200),
		ex("alice", "GET", "https://app.example.test/.gitignore", 200),
	}); len(entries) != 0 {
		t.Fatalf("lookalikes flagged: %+v", entries)
	}
}
