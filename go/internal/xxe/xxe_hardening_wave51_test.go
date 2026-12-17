package xxe

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave51Entity = `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`

func wave51Ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, RequestBody: body}
}

func TestWave51IdentityMethodPadding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/xml", 200, wave51Entity),
		wave51Ex(" alice ", " post ", "https://api.example.test/xml", 200, wave51Entity),
		wave51Ex("alice\nFAKE", "P OST", "https://api.example.test/xml", 200, wave51Entity),
		wave51Ex("alice\u200b", "POST\u00a0", "https://api.example.test/xml", 200, wave51Entity),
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

// Unicode case folding must not misalign the scanner (panic),
// and a DOCTYPE quoted inside an attribute value is inert.
func TestWave51UnicodeAndQuotedDoctype(t *testing.T) {
	body := strings.Repeat("\u212a", 20) + wave51Entity
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/xml", 200, body),
	})
	if len(entries) != 1 {
		t.Fatalf("entity after Kelvin signs missed: %+v", entries)
	}
	quoted := `<r a="<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>">text</r>`
	if entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/xml", 200, quoted),
	}); len(entries) != 0 {
		t.Fatalf("quoted DOCTYPE counted: %+v", entries)
	}
	// A ']' inside a processing instruction in the subset must
	// not close the subset before the entity.
	pi := `<!DOCTYPE r [<?pi ] ?><!ENTITY x SYSTEM "file:///etc/passwd">]><r/>`
	if entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/xml", 200, pi),
	}); len(entries) != 1 {
		t.Fatalf("entity after PI bracket missed: %+v", entries)
	}
}

func TestWave51EndpointSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test:443/xml;jsessionid=SHORTSECRET", 200, wave51Entity),
		wave51Ex("alice", "POST", "https://api.example.test./xml", 403, wave51Entity),
		wave51Ex("alice", "POST", "https://%61pi.example.test/xml", 403, wave51Entity),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("want one grouped entry, got %+v", entries)
	}
	if strings.Contains(entries[0].Endpoint, "SHORTSECRET") || strings.Contains(entries[0].Endpoint, ";") {
		t.Fatalf("matrix value leaked into endpoint %q", entries[0].Endpoint)
	}
}

// Many comments inside the subset must not make comment
// stripping quadratic.
func TestWave51CommentStripBound(t *testing.T) {
	body := "<!DOCTYPE r [" + strings.Repeat("<!-- x -->", 30000) +
		`<!ENTITY x SYSTEM "file:///etc/passwd">]><r/>`
	start := time.Now()
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/xml", 200, body),
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("comment stripping took %v", elapsed)
	}
	if len(entries) != 1 {
		t.Fatalf("entity after comments missed: %+v", entries)
	}
}

func TestWave51DeterminismSecretsBoundaries(t *testing.T) {
	input := []models.Exchange{
		wave51Ex("bob", "POST", "https://api.example.test/xml", 403, wave51Entity),
		wave51Ex("alice", "POST", "https://api.example.test/xml", 500, wave51Entity),
		wave51Ex("alice", "PUT", "https://api.example.test/xml", 200, wave51Entity),
	}
	got := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if want := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("order-dependent: %+v vs %+v", got, want)
	}
	for _, e := range got {
		if strings.Contains(e.Detail(), "passwd") {
			t.Fatalf("body leaked into Detail: %q", e.Detail())
		}
	}
	for status, verdict := range map[int]string{
		199: VerdictMarkerInconclusive, 200: VerdictExternalEntityServed,
		299: VerdictExternalEntityServed, 300: VerdictMarkerInconclusive,
		400: VerdictMarkerRefused, 499: VerdictMarkerRefused,
		500: VerdictMarkerInconclusive, 0: VerdictMarkerInconclusive,
	} {
		e := Analyze([]models.Exchange{
			wave51Ex("alice", "POST", "https://api.example.test/xml", status, wave51Entity),
		})
		if len(e) != 1 || e[0].Verdict != verdict {
			t.Fatalf("status %d: %+v want %s", status, e, verdict)
		}
	}
	// Internal entity alone stays quiet.
	internal := `<!DOCTYPE r [<!ENTITY x "hello">]><r>&x;</r>`
	if entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/xml", 200, internal),
	}); len(entries) != 0 {
		t.Fatalf("internal entity counted: %+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty input: %+v", entries)
	}
}
