package existoracle

// Hardening wave 46 (2026-12-17): identity/method padding,
// matrix/dot/backslash template spellings, evidence secret
// shapes, cross-class truncation, body scan bound.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave46IdentityAndMethodPadding(t *testing.T) {
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex(" alice ", " get ", "/api/orders/1", 403, "forbidden"),
		ex("alice\u200b", "GET", "/api/orders/2", 404, "missing"),
		ex("", "G\x00ET", "/api/orders/3", 404, "missing"),
	}))
	if a.Verdict != VerdictStatusSplit || a.ErrorCount != 3 {
		t.Fatalf("analysis = %+v, want one status-split template", a)
	}
	if !reflect.DeepEqual(a.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", a.Identities)
	}
	if a.Method != "GET" || a.Template != "GET /api/orders/{id}" {
		t.Fatalf("method/template = %q %q", a.Method, a.Template)
	}
}

func TestWave46TemplateSpellings(t *testing.T) {
	for _, raw := range []string{
		"/api/orders/42;jsessionid=SHORTSECRET",
		`/api/orders\42`,
		"/api/orders/./42",
		"/api/orders/x/../42",
		"/api/orders/%34%32",
		"/api//orders//42/",
	} {
		if got := EndpointTemplate("GET", raw); got != "GET /api/orders/{id}" {
			t.Fatalf("EndpointTemplate(%q) = %q, want GET /api/orders/{id}", raw, got)
		}
	}
}

func TestWave46EvidenceSecretShapes(t *testing.T) {
	secret := "plainsecretvalue123"
	bodies := []string{
		`["` + secret + `"]`,
		`{'detail': '` + secret + `'}`,
		"token=" + secret,
		"error for session " + secret + " denied",
		`{"detail":"b0la-canary-0123456789abcdef0123456789abcdef"}`,
	}
	for _, body := range bodies {
		a := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "/api/orders/1", 403, body),
			ex("alice", "GET", "/api/orders/2", 404, "missing"),
		}))
		blob := strings.Join(append(a.Bodies403, a.Bodies404...), "|") + a.Detail()
		if strings.Contains(blob, secret) || strings.Contains(blob, "b0la-canary-") {
			t.Fatalf("body %q leaked into evidence: %q", body, blob)
		}
	}
}

func TestWave46CrossClassPastTruncation(t *testing.T) {
	prefix := strings.Repeat("error page padding ", 20)
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/orders/1", 403, prefix+"forbidden-variant"),
		ex("alice", "GET", "/api/orders/2", 404, prefix+"missing-variant"),
	}))
	if !a.CrossClassSplit {
		t.Fatalf("cross-class split missed past truncation: %+v", a)
	}
	if strings.Contains(a.Detail(), "identical across") {
		t.Fatalf("detail claims identical bodies: %q", a.Detail())
	}
}

func TestWave46BodyScanBoundAndDeterminism(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	exchanges := []models.Exchange{
		ex("alice", "GET", "/api/orders/1", 404, big+"alpha"),
		ex("alice", "GET", "/api/orders/2", 404, big+"beta"),
	}
	a := hardeningOnly(t, Analyze(exchanges))
	if a.Verdict != VerdictNoSplit {
		t.Fatalf("verdict = %s, want no_split past the scan bound", a.Verdict)
	}
	reversed := []models.Exchange{exchanges[1], exchanges[0]}
	b := hardeningOnly(t, Analyze(reversed))
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", a, b)
	}
}
