package shadow

// Hardening tests, 2026-12-15 daily build. These pin the
// documented contract: verdict boundaries, aggregation,
// ID collapsing, values never recorded, determinism and
// input immutability. Two tests encode behaviour the
// current code does not meet (opaque/separator ID values
// printed verbatim; HasObjectID depending on hit order);
// they fail until fixed and are reported, not weakened.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningEmptySpec() map[string]any {
	return map[string]any{"paths": map[string]any{}}
}

func TestHardeningEmptyAndMalformedInputs(t *testing.T) {
	// Nil spec, nil exchanges: empty report, non-nil slices.
	report := Analyze(nil, nil)
	if report.SpecOperations != 0 || report.ExercisedOps != 0 ||
		report.Exchanges != 0 || report.MatchedExchanges != 0 {
		t.Fatalf("nil/nil counts = %+v", report)
	}
	if report.Shadow == nil || report.Zombie == nil ||
		len(report.Shadow) != 0 || len(report.Zombie) != 0 {
		t.Fatalf("nil/nil slices = %+v", report)
	}

	// Malformed spec shapes declare nothing: every recorded
	// route is shadow, nothing is zombie, no panic.
	malformed := []map[string]any{
		{},
		{"paths": nil},
		{"paths": "not-a-map"},
		{"paths": map[string]any{"/api/x": "not-a-map"}},
		{"paths": map[string]any{"/api/x": map[string]any{"get": "not-a-map"}}},
		{"paths": map[string]any{"/api/x": map[string]any{"trace": map[string]any{}}}},
	}
	for i, spec := range malformed {
		report := Analyze(spec, []models.Exchange{
			ex("alice", "GET", "https://lab/api/x", 200),
		})
		if report.SpecOperations != 0 || len(report.Zombie) != 0 ||
			len(report.Shadow) != 1 || report.MatchedExchanges != 0 {
			t.Fatalf("malformed[%d] = %+v", i, report)
		}
	}

	// Empty recordings against a real spec: all zombie.
	report = Analyze(parseSpec(t, baseSpec), []models.Exchange{})
	if report.ExercisedOps != 0 || len(report.Zombie) != 3 || len(report.Shadow) != 0 {
		t.Fatalf("empty recordings = %+v", report)
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	cases := []struct {
		status  int
		verdict string
	}{
		{0, VerdictShadowInconclusive},
		{100, VerdictShadowInconclusive},
		{199, VerdictShadowInconclusive},
		{200, VerdictShadowOpen},
		{201, VerdictShadowOpen},
		{204, VerdictShadowOpen},
		{299, VerdictShadowOpen},
		{300, VerdictShadowInconclusive},
		{301, VerdictShadowInconclusive},
		{400, VerdictShadowInconclusive},
		{401, VerdictShadowRefused},
		{403, VerdictShadowRefused},
		{404, VerdictShadowRefused},
		{405, VerdictShadowInconclusive},
		{409, VerdictShadowInconclusive},
		{422, VerdictShadowInconclusive},
		{429, VerdictShadowInconclusive},
		{500, VerdictShadowInconclusive},
	}
	for _, tc := range cases {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", "GET", "https://lab/api/undeclared", tc.status),
		})
		if len(report.Shadow) != 1 || report.Shadow[0].Verdict != tc.verdict {
			t.Fatalf("status %d: shadow = %+v, want verdict %s",
				tc.status, report.Shadow, tc.verdict)
		}
		route := report.Shadow[0]
		if route.Hits != 1 || route.Successes+route.Refusals > route.Hits {
			t.Fatalf("status %d: counts = %+v", tc.status, route)
		}
	}
}

func TestHardeningAggregationMixedOutcomes(t *testing.T) {
	report := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("bob", "get", "https://lab/api/admin/users/1", 200),
		ex("alice", "GET", "https://lab/api/admin/users/2", 500),
		ex("bob", "Get", "https://lab/api/admin/users/3", 403),
		ex("carol", "GET", "https://lab/api/admin/users/4", 204),
		ex("alice", "POST", "https://lab/api/admin/users/1", 200),
	})
	if len(report.Shadow) != 2 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	// Open (POST, success only) sorts before refused (GET).
	post, get := report.Shadow[0], report.Shadow[1]
	if post.Method != "POST" || post.Verdict != VerdictShadowOpen ||
		post.Hits != 1 || post.Successes != 1 || post.Refusals != 0 {
		t.Fatalf("post = %+v", post)
	}
	// Method casing merges; one refusal outranks successes.
	if get.Method != "GET" || get.Verdict != VerdictShadowRefused ||
		get.Hits != 4 || get.Successes != 2 || get.Refusals != 1 ||
		!get.HasObjectID || get.Template != "/api/admin/users/{id}" {
		t.Fatalf("get = %+v", get)
	}
	if strings.Join(get.Identities, ",") != "alice,bob,carol" {
		t.Fatalf("identities = %v, want deduplicated sorted", get.Identities)
	}
	// Count invariants.
	shadowHits := 0
	for _, route := range report.Shadow {
		shadowHits += route.Hits
	}
	if report.MatchedExchanges+shadowHits != report.Exchanges {
		t.Fatalf("matched+shadow != exchanges: %+v", report)
	}
	if report.ExercisedOps+len(report.Zombie) != report.SpecOperations {
		t.Fatalf("exercised+zombie != spec ops: %+v", report)
	}
}

func TestHardeningIDShapesCollapse(t *testing.T) {
	report := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice", "GET", "https://lab/api/things/001", 200),
		ex("alice", "GET", "https://lab/api/things/550E8400-E29B-41D4-A716-446655440000", 200),
		ex("alice", "GET", "https://lab/api/things/507F1F77BCF86CD799439011", 200),
		ex("alice", "GET", "https://lab/api/things/%31%32%33", 200),
		ex("alice", "GET", "https://lab/api/orgs/7/things/9", 200),
		ex("alice", "GET", "https://lab/api/orgs/8/things/10", 200),
	})
	if len(report.Shadow) != 2 {
		t.Fatalf("shadow = %+v", report.Shadow)
	}
	byTemplate := map[string]ShadowRoute{}
	for _, route := range report.Shadow {
		byTemplate[route.Template] = route
		// No concrete ID value survives into the template.
		for _, value := range []string{"001", "550E8400", "507F1F77", "123"} {
			if strings.Contains(route.Template, value) {
				t.Fatalf("template %q leaks ID value %q", route.Template, value)
			}
		}
	}
	if route := byTemplate["/api/things/{id}"]; route.Hits != 4 || !route.HasObjectID {
		t.Fatalf("things route = %+v", route)
	}
	if route := byTemplate["/api/orgs/{id}/things/{id}"]; route.Hits != 2 || !route.HasObjectID {
		t.Fatalf("orgs route = %+v", route)
	}

	// Route words are not IDs: version and word segments stay.
	report = Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice", "GET", "https://lab/api/v2/users", 200),
	})
	if len(report.Shadow) != 1 || report.Shadow[0].Template != "/api/v2/users" ||
		report.Shadow[0].HasObjectID {
		t.Fatalf("route words = %+v", report.Shadow)
	}
}

// Documented guardrail: "Values are never recorded — only
// templates, methods, identities and counts." An opaque or
// separator-bearing identifier is still a value; printing
// it verbatim in Template/Detail leaks the very object ID
// the inventory exists to keep out of reports. (Same rule
// chainleak adopted 2026-12-15.)
func TestHardeningOpaqueIDValuesNeverPrinted(t *testing.T) {
	values := []string{
		"wallet-abcdef-123",
		"wallet_abcdef_123",
		"wallet.abcdef.123",
		"a1b2c3d4e5",
		"-123456",
	}
	for _, value := range values {
		report := Analyze(hardeningEmptySpec(), []models.Exchange{
			ex("alice", "GET", "https://lab/api/wallets/"+value, 200),
		})
		if len(report.Shadow) != 1 {
			t.Fatalf("value %q: shadow = %+v", value, report.Shadow)
		}
		route := report.Shadow[0]
		if strings.Contains(route.Template, value) ||
			strings.Contains(route.Detail(), value) {
			t.Fatalf("value %q printed verbatim: template=%q detail=%q",
				value, route.Template, route.Detail())
		}
		if !route.HasObjectID {
			t.Fatalf("value %q: HasObjectID = false, route = %+v", value, route)
		}
	}
}

func TestHardeningSecretsNeverRecorded(t *testing.T) {
	secret := strings.Repeat("s3cr3t", 6)
	token := strings.Repeat("ab12", 8) // 32 hex chars with letters
	exchanges := []models.Exchange{
		ex("alice", "GET", "https://user:"+secret+"@lab/api/reset/"+token+"?token="+secret+"#"+secret, 200),
		ex("alice", "GET", "https://lab/api/users/alice@example.test", 200),
		{
			IdentityLabel: "alice",
			Method:        "GET",
			URL:           "https://lab/api/profile",
			Status:        200,
			RequestBody:   `{"password":"` + secret + `"}`,
			ResponseBody:  `{"session":"` + secret + `"}`,
		},
	}
	report := Analyze(hardeningEmptySpec(), exchanges)
	rendered := fmt.Sprintf("%+v", report)
	for _, route := range report.Shadow {
		rendered += route.Detail()
	}
	for _, leaked := range []string{secret, token, "alice@example.test", "user:"} {
		if strings.Contains(rendered, leaked) {
			t.Fatalf("report leaks %q: %s", leaked, rendered)
		}
	}
	templates := map[string]bool{}
	for _, route := range report.Shadow {
		templates[route.Template] = true
	}
	if !templates["/api/reset/{redacted}"] || !templates["/api/users/{redacted}"] {
		t.Fatalf("templates = %v", templates)
	}
}

func TestHardeningMatchedAndZombieSemantics(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		// Lowercase method matches; query/fragment ignored.
		ex("alice", "get", "https://lab/api/documents/9?x=1#frag", 200),
		// A refusal still exercises the operation: not zombie.
		ex("bob", "PUT", "https://lab/api/documents/9", 403),
		// Trailing slash still matches the declared template.
		ex("alice", "GET", "https://lab/api/orders/3/", 404),
	})
	if report.MatchedExchanges != 3 || len(report.Shadow) != 0 {
		t.Fatalf("matched = %+v", report)
	}
	if report.ExercisedOps != 3 || len(report.Zombie) != 0 {
		t.Fatalf("exercised/zombie = %+v", report)
	}

	// Case-sensitive path and extra segment are shadow;
	// the declared operations they resemble stay zombie.
	report = Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "GET", "https://lab/API/documents/9", 200),
		ex("alice", "GET", "https://lab/api/documents/9/extra", 200),
	})
	if len(report.Shadow) != 2 || report.MatchedExchanges != 0 ||
		len(report.Zombie) != 3 {
		t.Fatalf("case/extra = %+v", report)
	}
	// Zombie order is spec order (path, then method).
	wantZombie := []string{"GET /api/documents/{id}", "PUT /api/documents/{id}", "GET /api/orders/{id}"}
	for i, want := range wantZombie {
		got := report.Zombie[i].Operation.Method + " " + report.Zombie[i].Operation.Path
		if got != want || report.Zombie[i].Verdict != VerdictZombie {
			t.Fatalf("zombie[%d] = %s (%s), want %s", i, got, report.Zombie[i].Verdict, want)
		}
	}
}

func TestHardeningURLShapes(t *testing.T) {
	report := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice", "GET", "https://lab/", 200),
		ex("alice", "GET", "", 200),
		ex("alice", "GET", "https://lab", 200),
		ex("alice", "GET", "https://lab//api//admin/", 200),
		ex("alice", "GET", "https://other.example/api/admin", 200),
		ex("alice", "GET", "/api/relative", 200),
	})
	byTemplate := map[string]ShadowRoute{}
	for _, route := range report.Shadow {
		byTemplate[route.Template] = route
	}
	if route := byTemplate["/"]; route.Hits != 3 {
		t.Fatalf("root route = %+v (all: %+v)", route, report.Shadow)
	}
	// Double/trailing slashes normalise; host is not part
	// of the template, so both hosts aggregate.
	if route := byTemplate["/api/admin"]; route.Hits != 2 {
		t.Fatalf("admin route = %+v (all: %+v)", route, report.Shadow)
	}
	if route := byTemplate["/api/relative"]; route.Hits != 1 {
		t.Fatalf("relative route = %+v", route)
	}
}

// A literal "{id}" segment and a numeric ID collapse to
// the same template; whether the route reports
// HasObjectID must not depend on which hit came first.
func TestHardeningHasObjectIDOrderIndependent(t *testing.T) {
	literalFirst := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice", "GET", "https://lab/api/x/%7Bid%7D", 200),
		ex("alice", "GET", "https://lab/api/x/123", 200),
	})
	numericFirst := Analyze(hardeningEmptySpec(), []models.Exchange{
		ex("alice", "GET", "https://lab/api/x/123", 200),
		ex("alice", "GET", "https://lab/api/x/%7Bid%7D", 200),
	})
	if len(literalFirst.Shadow) != 1 || len(numericFirst.Shadow) != 1 {
		t.Fatalf("literal=%+v numeric=%+v", literalFirst.Shadow, numericFirst.Shadow)
	}
	if !reflect.DeepEqual(literalFirst, numericFirst) {
		t.Fatalf("order-dependent report:\nliteral-first=%+v\nnumeric-first=%+v",
			literalFirst.Shadow, numericFirst.Shadow)
	}
	if !literalFirst.Shadow[0].HasObjectID {
		t.Fatalf("HasObjectID = false despite numeric ID hit: %+v", literalFirst.Shadow[0])
	}
}

func TestHardeningDeterministicAndInputsUnmutated(t *testing.T) {
	spec := parseSpec(t, baseSpec)
	exchanges := []models.Exchange{
		ex("bob", "DELETE", "https://lab/api/legacy/4", 403),
		ex("alice", "GET", "https://lab/api/documents/9", 200),
		ex("carol", "GET", "https://lab/api/admin/users/1", 200),
		ex("alice", "GET", "https://lab/api/admin/users/2", 500),
		ex("bob", "POST", "https://lab/api/import", 500),
	}
	specSnapshot := fmt.Sprintf("%#v", spec)
	exchangesSnapshot := append([]models.Exchange{}, exchanges...)

	baseline := Analyze(spec, exchanges)
	for i := 0; i < 50; i++ {
		if got := Analyze(spec, exchanges); !reflect.DeepEqual(got, baseline) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, baseline)
		}
	}
	reversed := make([]models.Exchange, len(exchanges))
	for i, e := range exchanges {
		reversed[len(exchanges)-1-i] = e
	}
	if got := Analyze(spec, reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, baseline)
	}
	if fmt.Sprintf("%#v", spec) != specSnapshot {
		t.Fatalf("spec mutated")
	}
	if !reflect.DeepEqual(exchanges, exchangesSnapshot) {
		t.Fatalf("exchanges mutated")
	}
	// Mutating a returned report must not poison re-runs.
	baseline.Shadow[0].Identities[0] = "mallory"
	if got := Analyze(spec, exchanges); got.Shadow[0].Identities[0] == "mallory" {
		t.Fatalf("report shares state across runs")
	}
}

func TestHardeningDetailCounts(t *testing.T) {
	open := ShadowRoute{Method: "GET", Template: "/api/admin", Hits: 3, Successes: 3, Verdict: VerdictShadowOpen}
	if detail := open.Detail(); !strings.Contains(detail, "GET /api/admin") ||
		!strings.Contains(detail, "served 3 success(es)") ||
		!strings.Contains(detail, "not declared in the spec") {
		t.Fatalf("open detail = %q", detail)
	}
	refused := ShadowRoute{Method: "DELETE", Template: "/api/legacy/{id}", Hits: 2, Refusals: 2, Verdict: VerdictShadowRefused}
	if detail := refused.Detail(); !strings.Contains(detail, "DELETE /api/legacy/{id}") ||
		!strings.Contains(detail, "refused 2 time(s)") {
		t.Fatalf("refused detail = %q", detail)
	}
	// Unknown/empty verdict renders the inconclusive sentence.
	unknown := ShadowRoute{Method: "GET", Template: "/api/odd"}
	if detail := unknown.Detail(); !strings.Contains(detail, "neither success nor refusal") {
		t.Fatalf("unknown detail = %q", detail)
	}
}

func TestHardeningLargeAggregation(t *testing.T) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", fmt.Sprintf("https://lab/api/admin/users/%d", i), 200))
	}
	report := Analyze(hardeningEmptySpec(), exchanges)
	if len(report.Shadow) != 1 || report.Shadow[0].Hits != 1000 ||
		report.Shadow[0].Successes != 1000 ||
		report.Shadow[0].Template != "/api/admin/users/{id}" {
		t.Fatalf("large = %+v", report.Shadow)
	}
}
