package grpcguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave51IdentityMethodPadding(t *testing.T) {
	url := "https://api.example.test/pkg.UserService/DeleteUser"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", url, 200),
		ex(" alice ", " post ", url, 200),
		ex("alice\nFAKE", "P OST", url, 200),
		ex("alice\u200b", "POST\u00a0", url, 200),
	})
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range entries {
		if e.Hits != 4 {
			t.Fatalf("entry not aggregated: %+v (all %+v)", e, entries)
		}
		if len(e.Identities) != 1 || e.Identities[0] != "alice" {
			t.Fatalf("identities = %v", e.Identities)
		}
		if strings.Contains(e.Detail(), "\n") {
			t.Fatalf("Detail carries injected line: %q", e.Detail())
		}
	}
}

// Plaintext to loopback is a secure-context dev shape, not
// loud; public plaintext stays loud.
func TestWave51LoopbackPlaintext(t *testing.T) {
	for _, rawURL := range []string{
		"http://localhost:50051/pkg.UserService/GetUser",
		"http://127.0.0.1:50051/pkg.UserService/GetUser",
		"http://127.1:50051/pkg.UserService/GetUser",
		"http://2130706433:50051/pkg.UserService/GetUser",
		"http://[::1]:50051/pkg.UserService/GetUser",
		"http://[::ffff:127.0.0.1]:50051/pkg.UserService/GetUser",
		"http://dev.localhost:50051/pkg.UserService/GetUser",
	} {
		for _, e := range Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)}) {
			if e.Verdict == VerdictPlaintext {
				t.Fatalf("%s read as plaintext exposure: %+v", rawURL, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://api.example.test/pkg.UserService/GetUser", 200),
		ex("alice", "POST", "http://localhost.evil.example.test/pkg.UserService/GetUser", 200),
	})
	plain := 0
	for _, e := range entries {
		if e.Verdict == VerdictPlaintext {
			plain += e.Hits
		}
	}
	if plain != 2 {
		t.Fatalf("public plaintext hits = %d, entries %+v", plain, entries)
	}
}

// Matrix parameter values never reach the template; the
// sensitive method is still judged.
func TestWave51MatrixParamStripped(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/pkg.UserService/DeleteUser;jsessionid=SHORTSECRET", 200),
		ex("alice", "POST", "https://api.example.test/pkg.UserService/GetUser%0AFAKE", 200),
	})
	sensitive := false
	for _, e := range entries {
		if strings.Contains(e.Template, "SHORTSECRET") || strings.Contains(e.Template, ";") ||
			strings.Contains(e.Template, "\n") || strings.Contains(e.RPCMethod, "SHORTSECRET") {
			t.Fatalf("leak in entry %+v", e)
		}
		if e.Verdict == VerdictSensitive {
			sensitive = true
		}
	}
	if !sensitive {
		t.Fatalf("sensitive method with matrix param missed: %+v", entries)
	}
}

// Browser URL spellings (backslashes, tabs) still detect.
func TestWave51BrowserURLSpellings(t *testing.T) {
	for _, rawURL := range []string{
		`https:\\api.example.test\pkg.UserService\DeleteUser`,
		"https://api.example.test/pkg.UserService/Delete\tUser",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictSensitive {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q not detected: %+v", rawURL, entries)
		}
	}
}

func TestWave51DeterminismBoundaries(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "POST", "https://api.example.test/pkg.UserService/DeleteUser", 200),
		ex("alice", "POST", "https://api.example.test/pkg.UserService/DeleteUser", 200),
		ex("alice", "POST", "https://api.example.test/pkg.UserService/GetUser", 500),
	}
	got := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if want := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("order-dependent: %+v vs %+v", got, want)
	}
	// Lookalikes stay quiet: keyword buried in a word, REST route.
	for _, rawURL := range []string{
		"https://api.example.test/pkg.UserService/MigrantList",
		"https://api.example.test/api/v1.2/thing",
	} {
		for _, e := range Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)}) {
			if e.Loud {
				t.Fatalf("%s loud: %+v", rawURL, e)
			}
		}
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty input: %+v", entries)
	}
}
