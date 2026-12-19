package shadow

// 2026-12-19 hardening: a credential glued to other text
// (identity label, operationId, recorded method, declared
// {param} name, user:password segment) must not print just
// because the secret is not the whole string, and
// fullwidth/confusable spellings of a method or identity
// aggregate and match like their plain forms instead of
// fabricating shadow traffic plus a zombie.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestH19EmbeddedSecretInLabelAndOperationID(t *testing.T) {
	secret := "sk-live-FAKESECRETVALUE123456"
	labels := []string{
		"alice " + secret,
		"alice:" + secret,
		"alice/" + secret,
		"alice-" + secret,
		"alice_" + secret,
		"prefix ghp_FAKESECRETVALUE1234567890",
		"alice AKIAFAKESECRETVALUE1",
	}
	for _, label := range labels {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex(label, "GET", "https://lab/api/admin", 200),
		})
		rendered := fmt.Sprintf("%+v", report)
		if strings.Contains(rendered, "FAKESECRET") {
			t.Fatalf("identity %q leaks: %s", label, rendered)
		}
		if len(report.Shadow) != 1 ||
			len(report.Shadow[0].Identities) != 1 ||
			report.Shadow[0].Identities[0] != "{redacted}" {
			t.Fatalf("identity %q not redacted: %+v", label, report.Shadow)
		}
	}

	// Same rule for a hostile operationId on a zombie op.
	spec := map[string]any{"paths": map[string]any{
		"/api/admin": map[string]any{
			"get": map[string]any{"operationId": "admin " + secret},
		},
	}}
	report := Analyze(spec, nil)
	if len(report.Zombie) != 1 ||
		report.Zombie[0].Operation.OperationID != "{redacted}" {
		t.Fatalf("operationId not redacted: %+v", report.Zombie)
	}

	// Ordinary labels stay readable.
	report = Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice smith", "GET", "https://lab/api/admin", 200),
		ex("bob-2", "GET", "https://lab/api/admin", 200),
	})
	if got := strings.Join(report.Shadow[0].Identities, ","); got != "alice smith,bob-2" {
		t.Fatalf("ordinary identities mangled: %q", got)
	}
}

func TestH19CredentialInMethodNeverPrinted(t *testing.T) {
	secret := "sk-live-FAKESECRETVALUE123456"
	methods := []string{
		"Bearer FAKECREDVALUE123456",
		"x " + secret,
		"GET " + secret,
		"GET\n" + secret,
		"alice@example.test",
		"Basic dXNlcjpoYWNrZXJwYXNz",
	}
	for _, method := range methods {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", method, "https://lab/api/admin", 200),
		})
		if len(report.Shadow) != 1 {
			t.Fatalf("method %q: shadow = %+v", method, report.Shadow)
		}
		route := report.Shadow[0]
		if strings.Contains(route.Method, "FAKE") ||
			strings.Contains(route.Detail(), "FAKE") ||
			strings.Contains(route.Method, "@") {
			t.Fatalf("method %q leaks: %+v", method, route)
		}
		if route.Method != "{redacted}" {
			t.Fatalf("method %q rendered %q, want {redacted}", method, route.Method)
		}
	}

	// Ordinary and custom methods stay readable and distinct.
	report := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice", "PROPFIND", "https://lab/api/a", 200),
		ex("alice", "M-SEARCH", "https://lab/api/b", 200),
		ex("alice", "GET2", "https://lab/api/c", 200),
	})
	seen := map[string]bool{}
	for _, route := range report.Shadow {
		seen[route.Method] = true
	}
	if !seen["PROPFIND"] || !seen["M-SEARCH"] || !seen["GET2"] {
		t.Fatalf("ordinary methods mangled: %+v", report.Shadow)
	}
}

func TestH19ParamWrappedSecretInSpecPath(t *testing.T) {
	secret := "sk-live-FAKESECRETVALUE123456"
	spec := map[string]any{"paths": map[string]any{
		"/api/reset/{" + secret + "}": map[string]any{
			"get": map[string]any{"operationId": "reset"},
		},
		"/api/documents/{userId}": map[string]any{
			"get": map[string]any{"operationId": "doc"},
		},
		"/api/files/{file-name}": map[string]any{
			"get": map[string]any{"operationId": "file"},
		},
	}}
	report := Analyze(spec, nil)
	rendered := fmt.Sprintf("%+v", report)
	if strings.Contains(rendered, "FAKESECRET") {
		t.Fatalf("param-wrapped secret leaks: %s", rendered)
	}
	paths := map[string]bool{}
	for _, zombie := range report.Zombie {
		paths[zombie.Operation.Path] = true
	}
	// The secret param folds to {id} like other glued
	// token segments; declared parameter names survive.
	if !paths["/api/reset/{id}"] ||
		!paths["/api/documents/{userId}"] ||
		!paths["/api/files/{file-name}"] {
		t.Fatalf("zombie paths = %v", paths)
	}
}

func TestH19ColonCredentialSegmentFolded(t *testing.T) {
	for _, seg := range []string{
		"user:hunter2secret",
		"username:hunter2secret",
		"password:hunter2secret",
		"root:hunter2secret",
		"passwd:hunter2secret",
	} {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", "GET", "https://lab/api/"+seg, 200),
		})
		if len(report.Shadow) != 1 {
			t.Fatalf("segment %q: shadow = %+v", seg, report.Shadow)
		}
		route := report.Shadow[0]
		if strings.Contains(route.Template, "hunter2") ||
			strings.Contains(route.Detail(), "hunter2") {
			t.Fatalf("segment %q leaks: %+v", seg, route)
		}
	}
	// Plain word pairs stay route structure.
	for _, seg := range []string{"en:us", "admin:panel", "urn:isbn"} {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", "GET", "https://lab/api/"+seg, 200),
		})
		if got := report.Shadow[0].Template; got != "/api/"+seg {
			t.Fatalf("word pair %q folded: %q", seg, got)
		}
	}
}

func TestH19FullwidthAndConfusableSpellingsMatch(t *testing.T) {
	// Fullwidth method spelling of a declared operation is
	// that operation, not shadow traffic plus a zombie;
	// fullwidth/confusable identity spellings are one
	// identity, not two.
	spec := map[string]any{"paths": map[string]any{
		"/api/documents/{id}": map[string]any{
			"get": map[string]any{"operationId": "doc"},
		},
	}}
	report := Analyze(spec, []models.Exchange{
		ex("alice", "ＧＥＴ", "https://lab/api/documents/9", 200),
		ex("ａｌｉｃｅ", "GET", "https://lab/api/admin", 200),
		ex("alice", "GET", "https://lab/api/admin", 200),
		ex("аlice", "GET", "https://lab/api/admin", 200), // Cyrillic а
	})
	if report.MatchedExchanges != 1 || report.ExercisedOps != 1 ||
		len(report.Zombie) != 0 {
		t.Fatalf("fullwidth method did not match: %+v", report)
	}
	if len(report.Shadow) != 1 || report.Shadow[0].Hits != 3 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	if got := strings.Join(report.Shadow[0].Identities, ","); got != "alice" {
		t.Fatalf("identity spellings split: %q", got)
	}
}
