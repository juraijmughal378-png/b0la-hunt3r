package existoracle

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Bugs found are encoded as
// failing tests, not fixed here:
//  1. Bodies differing only past the 200-char evidence
//     truncation collapse to one distinct body, so a real
//     body split reads as no_split_observed.
//  2. A plain secret value in an error body survives
//     normalisation into the stored evidence body,
//     against the package guardrail.
//  3. Double-slash paths template differently from the
//     same route with single slashes, splitting one
//     template's 403/404 evidence across two analyses.

func hardeningOnly(t *testing.T, got []TemplateAnalysis) TemplateAnalysis {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("want 1 analysis, got %d: %+v", len(got), got)
	}
	return got[0]
}

func TestHardeningStatusBoundaries(t *testing.T) {
	exchanges := []models.Exchange{}
	for _, status := range []int{-1, 0, 100, 199, 200, 201, 204, 299, 300, 301, 400, 401, 402, 405, 409, 422, 429, 500, 503} {
		exchanges = append(exchanges, ex("alice", "GET", "/api/orders/1", status, "err"))
	}
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("non-403/404 statuses produced analyses: %+v", got)
	}
	got := Analyze(append(exchanges,
		ex("alice", "GET", "/api/orders/1", 403, "f"),
		ex("alice", "GET", "/api/orders/2", 404, "n")))
	a := hardeningOnly(t, got)
	if a.ErrorCount != 2 || a.Statuses[403] != 1 || a.Statuses[404] != 1 || len(a.Statuses) != 2 {
		t.Fatalf("counts = %+v", a)
	}
}

func TestHardeningVerdictPrecedenceAndCounts(t *testing.T) {
	// Status split outranks body split; both flags set.
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/o/1", 403, "forbidden-a"),
		ex("bob", "GET", "/api/o/2", 403, "forbidden-b"),
		ex("alice", "GET", "/api/o/3", 404, "not-found"),
	}))
	if a.Verdict != VerdictStatusSplit || !a.StatusSplit || !a.BodySplit || !a.CrossClassSplit {
		t.Fatalf("precedence = %+v", a)
	}
	if a.ErrorCount != 3 || a.Statuses[403] != 2 || a.Statuses[404] != 1 {
		t.Fatalf("counts = %+v", a.Statuses)
	}
	if !reflect.DeepEqual(a.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities first-seen = %v", a.Identities)
	}
	if len(a.Bodies403) != 2 || len(a.Bodies404) != 1 {
		t.Fatalf("bodies = %v / %v", a.Bodies403, a.Bodies404)
	}
	// Empty bodies: one distinct empty body per class,
	// shared across classes, so no cross-class split.
	a = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/o/1", 403, ""),
		ex("alice", "GET", "/api/o/2", 404, ""),
	}))
	if a.CrossClassSplit || a.BodySplit || a.Verdict != VerdictStatusSplit {
		t.Fatalf("empty bodies = %+v", a)
	}
	// One class only, many identical: no split.
	a = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/o/1", 403, "f"),
		ex("alice", "GET", "/api/o/2", 403, "f"),
		ex("alice", "GET", "/api/o/3", 403, "f"),
	}))
	if a.Verdict != VerdictNoSplit || a.CrossClassSplit {
		t.Fatalf("403-only = %+v", a)
	}
}

func TestHardeningTemplateShapes(t *testing.T) {
	cases := map[string]string{
		"/api/wallets/wallet-abcdef-123":                                         "GET /api/wallets/{id}",
		"/api/wallets/a1b2c3d4e5":                                                "GET /api/wallets/{id}",
		"/api/wallets/-123456":                                                   "GET /api/wallets/{id}",
		"/api/users/alice@example.test":                                          "GET /api/users/{redacted}",
		"/api/reset/0123456789abcdef0123456789abcdef":                            "GET /api/reset/{redacted}",
		"/api/orders/550E8400-E29B-41D4-A716-446655440000":                       "GET /api/orders/{id}",
		"/api/orders/%31%32%33":                                                  "GET /api/orders/{id}",
		"/api/orders/00123/":                                                     "GET /api/orders/{id}",
		"https://user:secretpass@api.example.test/api/o/1?token=secretpass#frag": "GET /api/o/{id}",
		"/":       "GET /",
		"":        "GET /",
		"/api/v2": "GET /api/v2",
	}
	for in, want := range cases {
		if got := EndpointTemplate("GET", in); got != want {
			t.Errorf("EndpointTemplate(GET, %q) = %q, want %q", in, got, want)
		}
		if strings.Contains(EndpointTemplate("GET", in), "secretpass") {
			t.Errorf("secret in template for %q", in)
		}
	}
	// Method case groups together.
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "get", "/api/o/1", 403, "f"),
		ex("alice", "GET", "/api/o/2", 404, "n"),
	}))
	if a.Method != "GET" || a.Verdict != VerdictStatusSplit {
		t.Fatalf("method case = %+v", a)
	}
	// Different methods stay separate templates.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/o/1", 404, "n"),
		ex("alice", "DELETE", "/api/o/1", 404, "n"),
	})
	if len(got) != 2 {
		t.Fatalf("method split = %+v", got)
	}
}

func TestHardeningDoubleSlashSameTemplate(t *testing.T) {
	// BUG: //api//orders//1 templates with empty segments,
	// so its 403 never meets the 404 on /api/orders/2 and
	// the status split is missed.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api//orders//1", 403, "f"),
		ex("alice", "GET", "/api/orders/2", 404, "n"),
	})
	a := hardeningOnly(t, got)
	if a.Verdict != VerdictStatusSplit {
		t.Fatalf("double-slash verdict = %+v, want status_split", a)
	}
}

func TestHardeningBodiesDifferingPastTruncation(t *testing.T) {
	// BUG: distinctness is judged after truncation to 200
	// chars, so bodies differing only later collapse.
	prefix := strings.Repeat("x", 250)
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/o/1", 404, prefix+"AAAA"),
		ex("alice", "GET", "/api/o/2", 404, prefix+"BBBB"),
	}))
	if !a.BodySplit || a.Verdict != VerdictBodySplit {
		t.Fatalf("past-truncation bodies = verdict %q bodySplit %v bodies %d, want body_split",
			a.Verdict, a.BodySplit, len(a.Bodies404))
	}
}

func TestHardeningSecretNeverInEvidence(t *testing.T) {
	// BUG: a plain secret value survives normalisation
	// into Bodies404, against the guardrail that no
	// secret lands in a report.
	canary := "canary" + "secretvalue123"
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/o/1", 404, `{"error":"nf","note":"`+canary+`"}`),
		ex("alice", "GET", "/api/o/2", 404, `{"error":"nf","note":"`+canary+`"}`),
	}))
	if strings.Contains(fmt.Sprintf("%+v", a), canary) || strings.Contains(a.Detail(), canary) {
		t.Fatalf("secret in evidence: %+v", a.Bodies404)
	}
}

func TestHardeningTruncationUTF8(t *testing.T) {
	body := strings.Repeat("a", 199) + strings.Repeat("é", 50)
	got := distinctBodies([]string{body})
	if len(got) != 1 || !utf8.ValidString(got[0]) {
		t.Fatalf("truncated evidence not valid UTF-8: %q", got)
	}
}

func TestHardeningDeterministicImmutable(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "GET", "/api/z/1", 403, "f1"),
		ex("alice", "GET", "/api/a/1", 404, "n1"),
		ex("alice", "GET", "/api/z/2", 404, "n2"),
		ex("bob", "GET", "/api/a/2", 404, "n1"),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs", i)
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatal("input mutated")
	}
	if len(first) != 2 || first[0].Template != "GET /api/a/{id}" {
		t.Fatalf("order = %+v", first)
	}
	// Mutating a returned analysis must not poison re-runs.
	first[0].Statuses[404] = 999
	first[0].Bodies404[0] = "mutated"
	again := Analyze(input)
	if again[0].Statuses[404] == 999 || again[0].Bodies404[0] == "mutated" {
		t.Fatal("returned analysis aliases internal state")
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input = %v, want non-nil empty", got)
	}
}

func TestHardeningVolumeAndDetail(t *testing.T) {
	exchanges := make([]models.Exchange, 0, 2000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", fmt.Sprintf("/api/o/%d", i), 404, "nf"),
			ex("bob", "GET", fmt.Sprintf("/api/o/%d", i), 403, "fb"))
	}
	a := hardeningOnly(t, Analyze(exchanges))
	if a.ErrorCount != 2000 || a.Statuses[403] != 1000 || a.Statuses[404] != 1000 {
		t.Fatalf("volume counts = %+v", a.Statuses)
	}
	if !strings.Contains(a.Detail(), "CWE-566") {
		t.Fatalf("detail = %q", a.Detail())
	}
	unknown := TemplateAnalysis{Template: "GET /x/{id}", Verdict: "something_else", ErrorCount: 1}
	if !strings.Contains(unknown.Detail(), "too few") {
		t.Fatalf("unknown verdict detail = %q", unknown.Detail())
	}
}
