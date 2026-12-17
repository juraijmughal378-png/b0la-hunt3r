package shadow

// Wave-60 hardening: padded/control-split method, identity
// and URL spellings must match and aggregate like their
// plain forms; hostile labels, segments and spec values
// must not inject report lines or leak secrets/IDs; route
// words that merely contain a digit stay route words; and
// hostile-size inputs render bounded, deterministically.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave60PaddedSpellingsMatchAndAggregate(t *testing.T) {
	// Padded / control-split / backslash / dot-segment /
	// matrix-parameter spellings of a declared operation
	// are that operation, not shadow traffic plus a zombie.
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", " get ", " https://lab/api/documents/9 ", 200),
		ex("alice", "GE\tT", `https://lab\api\documents\9`, 200),
		ex("alice", "GET", "https://lab/api/x/../documents/9", 200),
		ex("alice", "GET", "https://lab/api/documents/9;jsessionid=SECRETVALUE123", 200),
		ex("alice", "G\u200bET", "https://la\tb/api/documents/9", 200),
	})
	if report.MatchedExchanges != 5 || len(report.Shadow) != 0 {
		t.Fatalf("padded spellings = %+v", report)
	}
	if report.ExercisedOps != 1 || len(report.Zombie) != 2 {
		t.Fatalf("exercised/zombie = %+v", report)
	}
	if strings.Contains(fmt.Sprintf("%+v", report), "SECRETVALUE123") {
		t.Fatalf("matrix secret recorded: %+v", report)
	}

	// The same spellings aggregate into one shadow route,
	// and padded/format-char identity spellings are one
	// identity. A blank identity is not an identity.
	report = Analyze(hardeningEmptySpec(), []models.Exchange{
		ex(" alice ", " get ", "https://lab/api/admin/users/1", 200),
		ex("al\u200bice", "GE\nT", "https://lab/api/admin/users/2", 200),
		ex("alice", "GET", "https://lab/api/admin/users/3", 200),
		ex("   ", "GET", "https://lab/api/admin/users/4", 200),
		ex("bob\nFAKE", "GET", "https://lab/api/admin/users/5", 200),
	})
	if len(report.Shadow) != 1 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	route := report.Shadow[0]
	if route.Method != "GET" || route.Hits != 5 ||
		route.Template != "/api/admin/users/{id}" {
		t.Fatalf("route = %+v", route)
	}
	if strings.Join(route.Identities, ",") != "alice,bob FAKE" {
		t.Fatalf("identities = %v", route.Identities)
	}
	if strings.ContainsAny(route.Detail(), "\n\r") {
		t.Fatalf("detail injects a line: %q", route.Detail())
	}
}

func TestWave60HostileLabelsSegmentsAndDetail(t *testing.T) {
	secret := "sk-live-secretvalue123456"
	token := strings.Repeat("ab12", 8)
	report := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex(token, "GET", "https://lab/api/reset/"+secret, 200),
		ex("alice@example.test", "GET", "https://lab/api/admin%0aFAKE", 200),
		ex(secret, "GET", "https://lab/api/panel%1b[31mred", 200),
		ex("alice", "GET", "https://lab/api/admin;jsessionid="+secret, 200),
		ex("alice", "GET", "https://lab/api/my%20docs", 200),
		ex("alice", "GET", "https://lab/api/%ff%fe", 200),
		ex("alice", "GET", "https://lab/api/admin%E2%80%AEevil", 200),
	})
	rendered := fmt.Sprintf("%+v", report)
	for _, route := range report.Shadow {
		rendered += route.Detail()
		if strings.ContainsAny(route.Detail(), "\n\r\x1b") {
			t.Fatalf("detail carries control: %q", route.Detail())
		}
		for _, identity := range route.Identities {
			if strings.ContainsAny(identity, "\n\r\x1b@") {
				t.Fatalf("identity not sanitised: %q", identity)
			}
		}
	}
	for _, leaked := range []string{secret, token, "alice@example.test", "FAKE", "\x1b"} {
		if strings.Contains(rendered, leaked) {
			t.Fatalf("report leaks %q: %s", leaked, rendered)
		}
	}
	templates := map[string]bool{}
	for _, route := range report.Shadow {
		templates[route.Template] = true
	}
	// Secret-prefix segment, control/space/invalid-UTF-8/
	// bidi segments fold away; the matrix parameter is
	// stripped, leaving the plain route.
	if !templates["/api/reset/{redacted}"] || !templates["/api/{redacted}"] ||
		!templates["/api/admin"] {
		t.Fatalf("templates = %v", templates)
	}

	// Detail is safe even for a hand-built hostile route.
	detail := ShadowRoute{
		Method: "GET\nFAKE", Template: "/api/x\rFAKE",
		Successes: 1, Verdict: VerdictShadowOpen,
	}.Detail()
	if strings.ContainsAny(detail, "\n\r") {
		t.Fatalf("manual detail injects a line: %q", detail)
	}
}

func TestWave60IDShapesAndRouteWordLookalikes(t *testing.T) {
	values := []string{
		"123-45-6789", "4111-1111-1111-1111", "2026-12-17",
		"aa:bb:cc:dd:ee:ff",
		"urn:uuid:550e8400-e29b-41d4-a716-446655440000",
		"{550e8400-e29b-41d4-a716-446655440000}", "[123456]",
		"0x1234abcd", "+15551234567", "123456.json",
		"usr_123", "id-1234", "id=123456", "~alice123",
		"192.168.1.1", "12:30:45",
	}
	for _, value := range values {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", "GET", "https://lab/api/things/"+value, 200),
		})
		if len(report.Shadow) != 1 {
			t.Fatalf("value %q: shadow = %+v", value, report.Shadow)
		}
		route := report.Shadow[0]
		if route.Template != "/api/things/{id}" || !route.HasObjectID {
			t.Fatalf("value %q: route = %+v", value, route)
		}
		if strings.Contains(route.Template, value) ||
			strings.Contains(route.Detail(), value) {
			t.Fatalf("value %q printed verbatim: %+v", value, route)
		}
	}

	// Route words containing a digit are structure, not
	// object IDs: they stay verbatim and claim no ID.
	for _, word := range []string{
		"version2", "oauth2", "sha256", "base64", "html5video",
		"v2", "utf-8", "step-1", "report.json", "1.2.3", "c++",
		"password-reset-confirmation",
	} {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", "GET", "https://lab/api/things/"+word, 200),
		})
		if len(report.Shadow) != 1 {
			t.Fatalf("word %q: shadow = %+v", word, report.Shadow)
		}
		route := report.Shadow[0]
		if route.Template != "/api/things/"+word || route.HasObjectID {
			t.Fatalf("word %q folded as ID: %+v", word, route)
		}
	}
}

func TestWave60ZombieSpecValuesSanitized(t *testing.T) {
	token := strings.Repeat("ab12", 8)
	long := strings.Repeat("a", 100)
	spec := map[string]any{"paths": map[string]any{
		"/api/documents/{userId}": map[string]any{
			"get": map[string]any{"operationId": "get\nFAKE"},
		},
		"/api/reset/" + token: map[string]any{
			"get": map[string]any{"operationId": token},
		},
		"/api/" + long: map[string]any{
			"get": map[string]any{"operationId": "longOp"},
		},
		"/api/admin": map[string]any{
			"get": map[string]any{"operationId": "adminOp"},
		},
	}}
	report := Analyze(spec, nil)
	if len(report.Zombie) != 4 {
		t.Fatalf("zombie = %+v", report.Zombie)
	}
	rendered := fmt.Sprintf("%+v", report)
	for _, leaked := range []string{token, long, "\n"} {
		if strings.Contains(rendered, leaked) {
			t.Fatalf("zombie report leaks %q: %s", leaked, rendered)
		}
	}
	paths := map[string]bool{}
	for _, zombie := range report.Zombie {
		paths[zombie.Operation.Path] = true
		if zombie.Operation.OperationID == "get FAKE" {
			// Newline collapsed; the label itself is kept.
			continue
		}
		if zombie.Operation.Path == "/api/reset/{redacted}" &&
			zombie.Operation.OperationID != "{redacted}" {
			t.Fatalf("token operationId = %+v", zombie.Operation)
		}
	}
	// Declared parameter placeholders survive sanitising.
	if !paths["/api/documents/{userId}"] || !paths["/api/admin"] ||
		!paths["/api/reset/{redacted}"] || !paths["/api/{redacted}"] {
		t.Fatalf("zombie paths = %v", paths)
	}
}

func TestWave60DeterministicBoundedHugeInputs(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 20000; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", "https://lab/api/admin/users/1", 200))
	}
	exchanges = append(exchanges,
		ex(strings.Repeat("alice", 20000), "GET",
			"https://lab/api/"+strings.Repeat("a", 100000), 200),
		ex("alice", strings.Repeat("G", 100000),
			"https://lab/api"+strings.Repeat("/segment", 5000), 200),
		// Distinct over-long segments stay distinct routes
		// even though both display as {redacted}.
		ex("alice", "GET", "https://lab/api/"+strings.Repeat("b", 100)+"x", 200),
		ex("alice", "GET", "https://lab/api/"+strings.Repeat("b", 100)+"y", 200),
	)
	report := Analyze(hardeningEmptySpec(), exchanges)
	redacted := 0
	for _, route := range report.Shadow {
		if len([]rune(route.Template)) > 520 ||
			len([]rune(route.Detail())) > 720 ||
			len([]rune(route.Method)) > 40 {
			t.Fatalf("unbounded route rendering: method=%d template=%d detail=%d",
				len([]rune(route.Method)), len([]rune(route.Template)),
				len([]rune(route.Detail())))
		}
		for _, identity := range route.Identities {
			if len([]rune(identity)) > 140 {
				t.Fatalf("unbounded identity: %d runes", len([]rune(identity)))
			}
		}
		if route.Template == "/api/{redacted}" {
			redacted++
		}
	}
	if redacted != 3 {
		t.Fatalf("over-long segment routes = %d, want 3 distinct: %+v",
			redacted, report.Shadow)
	}

	reversed := make([]models.Exchange, len(exchanges))
	for i, e := range exchanges {
		reversed[len(exchanges)-1-i] = e
	}
	if got := Analyze(hardeningEmptySpec(), reversed); !reflect.DeepEqual(got, report) {
		t.Fatalf("reversed huge input differs")
	}
}
