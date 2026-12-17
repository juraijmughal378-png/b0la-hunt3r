package deserial

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave51Ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, RequestBody: body}
}

// Padded identities/methods aggregate; no Detail-line injection.
func TestWave51IdentityMethodPadding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/load", 200, phpObject),
		wave51Ex(" alice ", " post ", "https://api.example.test/load", 200, phpObject),
		wave51Ex("alice\nFAKE", "P OST", "https://api.example.test/load", 200, phpObject),
		wave51Ex("alice\u200b", "POST\u00a0", "https://api.example.test/load", 200, phpObject),
	})
	if len(entries) != 1 || entries[0].Hits != 4 {
		t.Fatalf("want one aggregated entry with 4 hits, got %+v", entries)
	}
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("identities = %v", entries[0].Identities)
	}
	if strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("Detail carries injected line: %q", entries[0].Detail())
	}
}

// Endpoint spellings of one authority group together; matrix
// parameter values never reach the endpoint.
func TestWave51EndpointSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test:8443/load;jsessionid=SHORTSECRET", 200, phpObject),
		wave51Ex("alice", "POST", "https://api.example.test.:8443/load", 403, phpObject),
		wave51Ex("alice", "POST", "https://%61pi.example.test:8443/load", 403, phpObject),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("want one grouped entry, got %+v", entries)
	}
	if strings.Contains(entries[0].Endpoint, "SHORTSECRET") || strings.Contains(entries[0].Endpoint, ";") {
		t.Fatalf("matrix value leaked into endpoint %q", entries[0].Endpoint)
	}
	loop := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "http://127.0.0.1:8080/load", 200, phpObject),
		wave51Ex("alice", "POST", "http://127.1:8080/load", 403, phpObject),
		wave51Ex("alice", "POST", "http://localhost:8080/load", 403, phpObject),
	})
	if len(loop) != 1 || loop[0].Hits != 3 {
		t.Fatalf("loopback spellings split: %+v", loop)
	}
}

// Marker spellings count; lookalikes stay quiet.
func TestWave51MarkerSpellings(t *testing.T) {
	for name, body := range map[string]string{
		"yaml quoted":   `{"value":"!!python/object"}`,
		"yaml flow":     "[!!python/name:os.system]",
		"php in array":  `a:1:{i:0;O:8:"stdClass":0:{}}`,
		"dotnet urlb64": `{"data":"AAEAAAD_____AQAAAAAAAAAM"}`,
	} {
		if entries := Analyze([]models.Exchange{
			wave51Ex("alice", "POST", "https://api.example.test/load", 200, body),
		}); len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"yaml lookalike": "value: !!python/objective\n",
		"php lying len":  `O:9:"stdClass":0:{}`,
		"java prose":     "the rO0AB prefix is mentioned here",
	} {
		if entries := Analyze([]models.Exchange{
			wave51Ex("alice", "POST", "https://api.example.test/load", 200, body),
		}); len(entries) != 0 {
			t.Fatalf("%s: want quiet, got %+v", name, entries)
		}
	}
}

// A token full of '=' separators must not make candidate
// decoding quadratic.
func TestWave51Base64CandidateBound(t *testing.T) {
	body := strings.Repeat(strings.Repeat("A", 1000)+"=", 400)
	start := time.Now()
	Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/load", 200, body),
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("candidate decoding took %v", elapsed)
	}
}

// Determinism, secret-free Detail, status boundaries.
func TestWave51DeterminismSecretsBoundaries(t *testing.T) {
	input := []models.Exchange{
		wave51Ex("bob", "POST", "https://api.example.test/load", 403, phpObject+" SECRETVALUE"),
		wave51Ex("alice", "POST", "https://api.example.test/load", 500, phpObject),
		wave51Ex("alice", "PUT", "https://api.example.test/load", 200, phpObject),
	}
	got := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if want := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("order-dependent: %+v vs %+v", got, want)
	}
	for _, e := range got {
		if strings.Contains(e.Detail(), "SECRETVALUE") {
			t.Fatalf("body leaked into Detail: %q", e.Detail())
		}
	}
	for status, verdict := range map[int]string{
		199: VerdictMarkerInconclusive, 200: VerdictDeserializationMarkerServed,
		299: VerdictDeserializationMarkerServed, 300: VerdictMarkerInconclusive,
		400: VerdictMarkerRefused, 499: VerdictMarkerRefused,
		500: VerdictMarkerInconclusive, 0: VerdictMarkerInconclusive,
	} {
		e := Analyze([]models.Exchange{
			wave51Ex("alice", "POST", "https://api.example.test/load", status, phpObject),
		})
		if len(e) != 1 || e[0].Verdict != verdict {
			t.Fatalf("status %d: %+v want %s", status, e, verdict)
		}
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty input: %+v", entries)
	}
}
