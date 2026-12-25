package mutation

// Lane N (2026-12-25) adversarial pins:
//   - ID swaps must never hit credential-named fields
//     (query, form, JSON at any depth, global-ID values,
//     semicolon and double-encoded spellings).
//   - Destructive variants must carry opt-in labelling:
//     round-1 Mutate (DELETE recording, _method/action
//     tunnels, destructive custom-action URL), round-2
//     PlanEntry validation, and shape-plan entries
//     (path tunnel/action never AutoSafe).

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneNCredentialFieldsNeverSwap20261225(t *testing.T) {
	// Query: only id swaps.
	ex := models.Exchange{Method: "GET",
		URL: "https://lab.test/notes?access_token=42&api_key=42&session=42&id=42"}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 1 || !strings.Contains(ms[0].URL, "id=99") ||
		!strings.Contains(ms[0].URL, "access_token=42") {
		t.Fatalf("query credential swap: %+v", ms)
	}
	// Semicolon carrier and double-encoded name.
	ex.URL = "https://lab.test/notes?a=1;access_token=42&id=42"
	if ms := Mutate(ex, "42", "99"); len(ms) != 1 ||
		!strings.Contains(ms[0].URL, "access_token=42") {
		t.Fatalf("semicolon credential swap: %+v", ms)
	}
	ex.URL = "https://lab.test/notes?%2570assword=42&id=42"
	if ms := Mutate(ex, "42", "99"); len(ms) != 1 ||
		strings.Contains(ms[0].Description, "password") {
		t.Fatalf("double-encoded credential swap: %+v", ms)
	}
	// SwapIDs shares the guard.
	if got, changed := SwapIDs(
		"https://lab.test/notes?token=42&id=42", "42", "99"); !changed ||
		got != "https://lab.test/notes?token=42&id=99" {
		t.Fatalf("SwapIDs credential: %q %v", got, changed)
	}

	// JSON: string, number, nested and array-under-key
	// credential values never swap; id still does.
	ex = models.Exchange{Method: "POST", URL: "https://lab.test/notes",
		RequestBody: `{"password":"42","api_key":"42","id":"42",` +
			`"nested":{"access_token":"42"},"otp":42,` +
			`"credentials":{"value":"42"},"passwords":["42"],` +
			`"pass\u0077ord":"42","author_id":"42"}`}
	ms = Mutate(ex, "42", "99")
	if len(ms) != 2 {
		t.Fatalf("json credential swaps = %d, want 2 (id, author_id): %+v", len(ms), ms)
	}
	for _, m := range ms {
		if strings.Contains(m.Body, `"password":"99"`) ||
			strings.Contains(m.Body, `"api_key":"99"`) ||
			strings.Contains(m.Body, `"access_token":"99"`) ||
			strings.Contains(m.Body, `"otp":99`) ||
			strings.Contains(m.Body, `"value":"99"`) {
			t.Fatalf("credential value swapped: %s", m.Body)
		}
	}

	// Form body.
	ex = models.Exchange{Method: "POST", URL: "https://lab.test/notes",
		RequestBody: "password=42&id=42&csrf_token=42"}
	if ms := Mutate(ex, "42", "99"); len(ms) != 1 ||
		!strings.Contains(ms[0].Body, "id=99") ||
		!strings.Contains(ms[0].Body, "password=42") {
		t.Fatalf("form credential swap: %+v", ms)
	}

	// Global ID under a credential key: claimed, not emitted.
	gid := "UHJvZHVjdDo0Mg==" // Product:42
	ex = models.Exchange{Method: "POST", URL: "https://lab.test/graphql",
		RequestBody: `{"variables":{"access_token":"` + gid + `","id":"` + gid + `"}}`}
	ms = Mutate(ex, "42", "99")
	if len(ms) != 1 || ms[0].Kind != KindGlobalID {
		t.Fatalf("global-id credential swap: %+v", ms)
	}
}

func TestLaneNDestructiveLabelling20261225(t *testing.T) {
	destructive := []models.Exchange{
		{Method: "DELETE", URL: "https://lab.test/notes/42"},
		{Method: "PUT", URL: "https://lab.test/notes/42"},
		{Method: "GET", URL: "https://lab.test/notes/42?_method=DELETE"},
		{Method: "GET", URL: "https://lab.test/notes/42?method=DELETE"},
		{Method: "GET", URL: "https://lab.test/notes/42?_method[]=DELETE"},
		{Method: "GET", URL: "https://lab.test/notes/42/delete"},
		{Method: "GET", URL: "https://lab.test/notes?action=delete&id=42"},
		{Method: "GET", URL: "https://lab.test/notes/42/erase"},
	}
	for _, ex := range destructive {
		ms := Mutate(ex, "42", "99")
		if len(ms) == 0 {
			t.Fatalf("%s %s: no mutation", ex.Method, ex.URL)
		}
		for _, m := range ms {
			if m.SafetyClass != SafetyDestructive ||
				!m.RequiresAllowWrites || m.OracleJudge != JudgeWrite ||
				!strings.Contains(m.Description, "destructive") {
				t.Errorf("%s %s unlabelled destructive: %+v",
					ex.Method, ex.URL, m)
			}
		}
	}
	// Plain read stays safe/read, description unchanged.
	ms := Mutate(models.Exchange{Method: "GET",
		URL: "https://lab.test/notes/42"}, "42", "99")
	if len(ms) != 1 || ms[0].SafetyClass != SafetySafe ||
		ms[0].RequiresAllowWrites || ms[0].OracleJudge != JudgeRead {
		t.Fatalf("plain read mislabelled: %+v", ms)
	}
	// Recorded override header labels the swap destructive.
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/notes/42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE"}}}
	if ms := Mutate(ex, "42", "99"); len(ms) != 1 ||
		ms[0].SafetyClass != SafetyDestructive {
		t.Fatalf("override-header swap unlabelled: %+v", ms)
	}

	// Round-2 validation refuses a safe-labelled
	// destructive-action / tunnel entry.
	for _, rawURL := range []string{
		"https://lab.test/notes/42/delete",
		"https://lab.test/notes/42?action=delete",
		"https://lab.test/notes/42?method=DELETE",
		"https://lab.test/notes/42?_method[]=DELETE",
		"https://lab.test/notes/42?x-http-method-override=DELETE",
	} {
		e := PlanEntry{Kind: "x", Method: "GET", URL: rawURL,
			SafetyClass: SafetySafe, OracleJudge: JudgeRead}
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("safe-labelled %s validated clean", rawURL)
		}
		e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
			SafetyDestructive, true, JudgeWrite
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("destructive-labelled %s refused: %v", rawURL, err)
		}
	}
	// Verb swaps over a delete-action URL: no safe entry.
	for _, e := range VerbSwapPlan(models.Exchange{Method: "GET",
		URL: "https://lab.test/notes/42/delete"}) {
		if e.SafetyClass == SafetySafe || !e.RequiresAllowWrites {
			t.Errorf("verb swap over /delete labelled safe: %+v", e)
		}
	}
}

func TestLaneNShapePathTier20261225(t *testing.T) {
	for _, path := range []string{
		"/notes/42?_method=DELETE",
		"/notes/42/delete",
		"/notes/42?action=delete",
	} {
		plan := PlanShapeMutations(RequestShape{
			Method: "POST", Path: path, Allowlisted: true,
			ContentType: "application/json", BodyKind: BodyJSON,
		}, ShapePlanOptions{})
		if len(plan.Entries) == 0 {
			t.Fatalf("%s: no entries", path)
		}
		for _, e := range plan.Entries {
			if e.AutoSafe || e.Safety == ShapeReadOnly ||
				!e.OperatorGate {
				t.Errorf("%s entry auto-safe/read-only: %+v", path, e)
			}
			if err := ValidateShapePlanEntry(e); err != nil {
				t.Errorf("%s entry invalid: %v (%+v)", path, err, e)
			}
		}
	}
	// Hand-built read-only entry over a delete path refused.
	e := ShapePlanEntry{Kind: ShapeKindVerbSwap, OriginalMethod: "POST",
		Method: "GET", Path: "/notes/42/delete", BodyKind: BodyNone,
		BodyAction: BodyActionDrop, Safety: ShapeReadOnly, AutoSafe: true,
		Oracle: shapeOracleFor(ShapeReadOnly)}
	if err := ValidateShapePlanEntry(e); err == nil {
		t.Fatal("read-only shape entry over /delete validated clean")
	}
}
