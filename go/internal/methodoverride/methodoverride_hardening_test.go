package methodoverride

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningEx(method, url, body string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method, URL: url, Status: status, RequestBody: body}
}

// Hardening wave 10 (2026-12-16): _method text that is not a
// field — prose, a nested JSON object, an escaped fake inside
// a JSON string, a form value — is not a tunnel.
func TestHardeningMethodTextIsNotAField(t *testing.T) {
	bodies := []string{
		"note: send _method=DELETE to remove it",
		`{"outer":{"_method":"DELETE"}}`,
		`{"note":"{\"_method\":\"DELETE\"}"}`,
		"note=_method%3DDELETE",
		"_method=DELETEfoo",
		"_method=DELETE%00",
		"_method=DELETE.",
		`{"_method":"DELETE\u0000"}`,
		`{"_method":123}`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			hardeningEx("POST", "https://api.example.test/orders/42", body, 200),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q flagged: %+v", body, entries)
		}
	}
}

// Real carriers frameworks read: percent-encoded field name,
// semicolon form separator, JSON unicode escapes, duplicate
// top-level JSON keys (first-vs-last stacks disagree), a
// multipart field, and an XML element.
func TestHardeningMethodCarriers(t *testing.T) {
	cases := []struct{ url, body string }{
		{"https://api.example.test/orders/42", "%5fmethod=DELETE"},
		{"https://api.example.test/orders/42", "a=1;_method=DELETE"},
		{"https://api.example.test/orders/42?a=1;_method=DELETE", ""},
		{"https://api.example.test/orders/42", `{"_meth\u006fd":"\u0044ELETE"}`},
		{"https://api.example.test/orders/42", `{"_method":"GET","_method":"DELETE"}`},
		{"https://api.example.test/orders/42", "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n"},
		{"https://api.example.test/orders/42", `<order><_method>DELETE</_method></order>`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{hardeningEx("POST", tc.url, tc.body, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel || !entries[0].Loud {
			t.Fatalf("url %q body %q: %+v", tc.url, tc.body, entries)
		}
	}
}

// POST is not a safe verb: tunnelling it through GET rides
// past the same safe-verb controls DELETE does. Through POST
// itself it is a no-op. (Corrects the coverage pin that
// _method=POST on GET has no verdict.)
func TestHardeningPostTargetThroughSafeVerb(t *testing.T) {
	entries := Analyze([]models.Exchange{
		hardeningEx("GET", "https://api.example.test/orders?_method=POST", "", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel || !entries[0].Loud {
		t.Fatalf("GET _method=POST: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		hardeningEx("POST", "https://api.example.test/orders?_method=POST", "", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("POST _method=POST flagged: %+v", entries)
	}
}

// Huge/unicode bodies: a real field at the end still counts,
// unicode lookalike verbs do not.
func TestHardeningHugeAndUnicode(t *testing.T) {
	body := strings.Repeat("note=héllo&", 30000) + "_method=delete"
	entries := Analyze([]models.Exchange{
		hardeningEx("POST", "https://api.example.test/orders/42", body, 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel {
		t.Fatalf("huge body: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		hardeningEx("POST", "https://api.example.test/orders/42", "_method=DÉLETE", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("unicode verb flagged: %+v", entries)
	}
}
