package sensitivefile

// Hardening wave 46 (2026-12-17): zero-width identity,
// method digits, scheme-correct default ports, percent /
// backslash / tab URL spellings, named-file variants,
// determinism under reordering.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave46IdentityZeroWidthAndMethodDigits(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("\u200balice", "GET", "https://app.example.test/.env", 200),
		ex("alice\ufeff", " get ", "https://app.example.test/.env", 200),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) || e.Hits != 2 {
		t.Fatalf("entry = %+v, want one alice identity, 2 hits", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET2", "https://app.example.test/.env", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want GET and GET2 distinct", entries)
	}
}

func TestWave46SchemeDefaultPortOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://app.example.test/.env", 200),
		ex("alice", "GET", "http://app.example.test:443/.env", 403),
		ex("alice", "GET", "https://app.example.test/.env", 200),
		ex("alice", "GET", "https://app.example.test:80/.env", 403),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v, want 4 distinct scheme/port rows", entries)
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.1/.env", 200),
		ex("alice", "GET", "http://127.0.0.1/.env", 403),
		ex("alice", "GET", "http://0x7f000001/.env", 403),
	}))
	if e.Hits != 3 || e.Endpoint != "http://127.0.0.1/.env" {
		t.Fatalf("entry = %+v, want loopback spellings grouped", e)
	}
}

func TestWave46PercentBackslashAndTabURLs(t *testing.T) {
	for _, raw := range []string{
		"https://%61pp.example.test/.env",
		`https:\\app.example.test\.env`,
		"https://app.example.test/.env\t",
		"https://app.example.test/.e\nnv",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		if e.Endpoint != "https://app.example.test/.env" || e.Kind != KindDotEnv {
			t.Fatalf("%q entry = %+v, want dotenv at app.example.test/.env", raw, e)
		}
	}
}

func TestWave46NamedFileVariants(t *testing.T) {
	for raw, kind := range map[string]string{
		"https://app.example.test/.git/credentials": KindGit,
		"https://app.example.test/id_dsa":           KindPrivateKey,
		"https://app.example.test/id_ed25519_sk":    KindPrivateKey,
		"https://app.example.test/id_ecdsa_sk":      KindPrivateKey,
		"https://app.example.test/.npmrc":           KindCredentials,
		"https://app.example.test/.pypirc":          KindCredentials,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", raw, 200),
		}))
		if e.Kind != kind {
			t.Fatalf("%q kind = %s, want %s", raw, e.Kind, kind)
		}
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/id_dsa.pub", 200),
		ex("alice", "GET", "https://app.example.test/.npmrc.example", 200),
	}); len(entries) != 0 {
		t.Fatalf("shareable variants flagged: %+v", entries)
	}
}

func TestWave46DeterminismAndHugePath(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "GET", "https://app.example.test/.env", 403),
		ex("alice", "GET", "https://app.example.test/config.php", 200),
		ex("alice", "POST", "https://app.example.test/.env", 200),
	}
	got := Analyze(exchanges)
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	if want := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, want)
	}
	huge := "https://app.example.test/" + strings.Repeat("segment/", 5000) + ".env"
	e := only(t, Analyze([]models.Exchange{ex("alice", "GET", huge, 200)}))
	if e.Kind != KindDotEnv {
		t.Fatalf("huge path kind = %s, want dotenv", e.Kind)
	}
}
