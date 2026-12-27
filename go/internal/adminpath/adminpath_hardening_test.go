package adminpath

// Hardening tests, 2026-12-15. Contract under test is the
// package doc: privileged segments inventoried with
// per-identity/method outcomes, successes never merged
// with refusals, validation failures counted apart, and
// "Values are never recorded — only templates, segments,
// identities, methods and counts."
//
// Known bug encoded as a failing test (reported, not
// fixed here): opaque/separator-bearing identifier values
// in a privileged route print verbatim in Template and
// Detail — isIDShaped collapses only numeric/UUID/ObjectId
// segments and models.FoldPathSegment folds only
// token-shaped ones, so wallet-abcdef-123, a1b2c3d4e5 and
// -123456 survive into the report. Same bug class fixed
// in chainleak/shadow/hpp/raceguard earlier today via
// models.IsOpaqueIDSegment (token check first, so 32-hex
// still folds to {redacted}, not {id}).
//
// Observations deliberately not encoded as failures
// (ambiguous/documented): template case is preserved, so
// /api/Admin/users and /api/admin/users are separate
// routes and a refusal on one does not suppress the
// other; routes are origin-separated since lane AC
// 2026-12-25; near-miss segment spellings
// (administrator, admin-panel, admin.json) are not
// privileged vocabulary; dot segments are not normalised.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningOnly(t *testing.T, routes []Route) Route {
	t.Helper()
	if len(routes) != 1 {
		t.Fatalf("want 1 route, got %d: %+v", len(routes), routes)
	}
	return routes[0]
}

// Every documented privileged segment is inventoried, in
// any path position and any casing; the first privileged
// segment in the path is the one recorded.
func TestHardeningAllPrivilegedSegments(t *testing.T) {
	segments := []string{
		"admin", "internal", "manage", "management", "support",
		"ops", "console", "backoffice", "superuser", "root",
	}
	exchanges := []models.Exchange{}
	for _, seg := range segments {
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/"+seg+"/thing", 200))
	}
	routes := Analyze(exchanges)
	if len(routes) != len(segments) {
		t.Fatalf("routes = %d, want %d: %+v", len(routes), len(segments), routes)
	}
	seen := map[string]bool{}
	for _, r := range routes {
		seen[r.Segment] = true
		if r.Verdict != VerdictOpen || r.Hits != 1 || r.Successes != 1 {
			t.Errorf("route %+v, want open 1/1", r)
		}
	}
	for _, seg := range segments {
		if !seen[seg] {
			t.Errorf("segment %s missing", seg)
		}
	}
	// Casing variants and first-segment-wins.
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/API/ADMIN/users", 200),
	}))
	if r.Segment != "admin" {
		t.Fatalf("segment = %q, want admin", r.Segment)
	}
	r = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/internal/admin/users", 200),
	}))
	if r.Segment != "internal" {
		t.Fatalf("segment = %q, want first privileged segment internal", r.Segment)
	}
	// Privileged segment as the whole path / last segment.
	for _, u := range []string{"http://lab/admin", "http://lab/api/admin", "http://lab/admin/"} {
		r = hardeningOnly(t, Analyze([]models.Exchange{ex("alice", "GET", u, 200)}))
		if r.Segment != "admin" {
			t.Errorf("%s segment = %q", u, r.Segment)
		}
	}
}

// Near-miss spellings and privileged words outside the
// path (query, fragment, host, body) never inventory.
func TestHardeningNearMissesAndNonPathWords(t *testing.T) {
	quiet := []models.Exchange{
		ex("alice", "GET", "http://lab/api/administrator/users", 200),
		ex("alice", "GET", "http://lab/api/admins/users", 200),
		ex("alice", "GET", "http://lab/api/admin-panel/users", 200),
		ex("alice", "GET", "http://lab/api/admin.json/users", 200),
		ex("alice", "GET", "http://lab/api/internalize/metrics", 200),
		ex("alice", "GET", "http://lab/api/support-team/tickets", 200),
		ex("alice", "GET", "http://lab/api/users?next=/admin/users", 200),
		ex("alice", "GET", "http://lab/api/users#/admin/users", 200),
		ex("alice", "GET", "http://admin.lab/api/users", 200),
		ex("alice", "GET", "http://lab/api/users/admin2", 200),
		ex("alice", "GET", "http://lab/api/users/2admin", 200),
	}
	if routes := Analyze(quiet); len(routes) != 0 {
		t.Fatalf("near misses inventoried: %+v", routes)
	}
	// Percent-encoded spelling decodes to the segment.
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/%61dmin/users", 200),
	}))
	if r.Segment != "admin" || r.Template != "/api/admin/users" {
		t.Fatalf("encoded segment route = %+v", r)
	}
}

// Status boundaries are exact: success 200-299, refusal
// exactly 401/403/404, validation exactly 400/409/422,
// everything else hits-only.
func TestHardeningStatusBoundaries(t *testing.T) {
	cases := []struct {
		status                    int
		success, refusal, invalid int
		verdict                   string
	}{
		{-1, 0, 0, 0, VerdictInconclusive},
		{0, 0, 0, 0, VerdictInconclusive},
		{100, 0, 0, 0, VerdictInconclusive},
		{199, 0, 0, 0, VerdictInconclusive},
		{200, 1, 0, 0, VerdictOpen},
		{201, 1, 0, 0, VerdictOpen},
		{204, 1, 0, 0, VerdictOpen},
		{299, 1, 0, 0, VerdictOpen},
		{300, 0, 0, 0, VerdictInconclusive},
		{301, 0, 0, 0, VerdictInconclusive},
		{302, 0, 0, 0, VerdictInconclusive},
		{400, 0, 0, 1, VerdictInconclusive},
		{401, 0, 1, 0, VerdictRefused},
		{403, 0, 1, 0, VerdictRefused},
		{404, 0, 1, 0, VerdictRefused},
		{405, 0, 0, 0, VerdictInconclusive},
		{409, 0, 0, 1, VerdictInconclusive},
		{422, 0, 0, 1, VerdictInconclusive},
		{429, 0, 0, 0, VerdictInconclusive},
		{500, 0, 0, 0, VerdictInconclusive},
		{503, 0, 0, 0, VerdictInconclusive},
	}
	for _, tc := range cases {
		r := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/admin/users", tc.status),
		}))
		if r.Hits != 1 || r.Successes != tc.success || r.Refusals != tc.refusal ||
			r.ValidationFailures != tc.invalid || r.Verdict != tc.verdict {
			t.Errorf("status %d: %+v, want s/r/v=%d/%d/%d %s",
				tc.status, r, tc.success, tc.refusal, tc.invalid, tc.verdict)
		}
	}
}

// One refusal anywhere outranks any number of successes,
// in either order; validation failures never suppress
// the open verdict and never count as refusals.
func TestHardeningVerdictPrecedence(t *testing.T) {
	for _, exchanges := range [][]models.Exchange{
		{ex("alice", "GET", "http://lab/admin/users", 200),
			ex("bob", "GET", "http://lab/admin/users", 403)},
		{ex("bob", "GET", "http://lab/admin/users", 403),
			ex("alice", "GET", "http://lab/admin/users", 200),
			ex("alice", "GET", "http://lab/admin/users", 200)},
	} {
		r := hardeningOnly(t, Analyze(exchanges))
		if r.Verdict != VerdictRefused {
			t.Errorf("verdict = %s, want refused: %+v", r.Verdict, r)
		}
	}
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/admin/invites", 422),
		ex("alice", "POST", "http://lab/admin/invites", 201),
		ex("alice", "POST", "http://lab/admin/invites", 400),
	}))
	if r.Verdict != VerdictOpen || r.ValidationFailures != 2 || r.Refusals != 0 {
		t.Fatalf("validation+success = %+v, want open", r)
	}
	// Refusal + validation, no success: refused.
	r = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/admin/invites", 422),
		ex("alice", "POST", "http://lab/admin/invites", 404),
	}))
	if r.Verdict != VerdictRefused || r.ValidationFailures != 1 || r.Refusals != 1 {
		t.Fatalf("validation+refusal = %+v, want refused", r)
	}
}

// Write successes are exactly POST/PUT/PATCH/DELETE 2xx,
// method case normalised; refused/failed writes and
// read-method successes never count.
func TestHardeningWriteSuccesses(t *testing.T) {
	exchanges := []models.Exchange{}
	for _, m := range []string{"POST", "put", "Patch", "DELETE"} {
		exchanges = append(exchanges, ex("alice", m, "http://lab/admin/thing", 200))
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		exchanges = append(exchanges, ex("alice", m, "http://lab/admin/thing", 200))
	}
	exchanges = append(exchanges,
		ex("alice", "DELETE", "http://lab/admin/thing", 403),
		ex("alice", "POST", "http://lab/admin/thing", 422),
		ex("alice", "PUT", "http://lab/admin/thing", 500),
	)
	r := hardeningOnly(t, Analyze(exchanges))
	if r.WriteSuccesses != 4 || r.Successes != 7 || r.Hits != 10 {
		t.Fatalf("counts = %+v, want writes 4 successes 7 hits 10", r)
	}
	if got := strings.Join(r.Methods, ","); got != "DELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT" {
		t.Fatalf("methods = %s", got)
	}
	// Review 2026-12-27: write successes are not
	// masked by a refusal on another leg.
	if r.Verdict != VerdictOpen {
		t.Fatalf("verdict = %s, want open (write successes beside one 403)", r.Verdict)
	}
}

// ID-shaped segments collapse: numeric (incl. leading
// zeros and percent-encoded digits), UUID and ObjectId
// in any casing, several IDs in one path. Route words
// stay verbatim.
func TestHardeningIDCollapsing(t *testing.T) {
	cases := []struct{ url, template string }{
		{"http://lab/admin/users/42", "/admin/users/{id}"},
		{"http://lab/admin/users/0042", "/admin/users/{id}"},
		{"http://lab/admin/users/%34%32", "/admin/users/{id}"},
		{"http://lab/admin/users/550e8400-e29b-41d4-a716-446655440000", "/admin/users/{id}"},
		{"http://lab/admin/users/550E8400-E29B-41D4-A716-446655440000", "/admin/users/{id}"},
		{"http://lab/admin/users/507f1f77bcf86cd799439011", "/admin/users/{id}"},
		{"http://lab/admin/users/507F1F77BCF86CD799439011", "/admin/users/{id}"},
		{"http://lab/admin/orgs/7/users/42", "/admin/orgs/{id}/users/{id}"},
		{"http://lab/api/v2/admin/users", "/api/v2/admin/users"},
		{"http://lab/admin/users/all", "/admin/users/all"},
	}
	for _, tc := range cases {
		r := hardeningOnly(t, Analyze([]models.Exchange{ex("alice", "GET", tc.url, 200)}))
		if r.Template != tc.template {
			t.Errorf("%s template = %q, want %q", tc.url, r.Template, tc.template)
		}
	}
	// Concrete IDs aggregate into one route.
	r := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/admin/users/1", 200),
		ex("bob", "GET", "http://lab/admin/users/2", 200),
		ex("bob", "DELETE", "http://lab/admin/users/3", 403),
	}))
	if r.Hits != 3 || r.Successes != 2 || r.Refusals != 1 {
		t.Fatalf("aggregated = %+v", r)
	}
	if got := strings.Join(r.Identities, ","); got != "alice,bob" {
		t.Fatalf("identities = %s", got)
	}
}

// BUG (reported, not fixed): opaque/separator-bearing ID
// values print verbatim in Template and Detail, against
// the "values are never recorded" guardrail.
func TestHardeningOpaqueIDValuesNeverPrinted(t *testing.T) {
	for _, id := range []string{
		"wallet-abcdef-123", "wallet_abcdef_123",
		"wallet.abcdef.123", "a1b2c3d4e5", "-123456",
	} {
		r := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/admin/wallets/"+id, 200),
		}))
		if strings.Contains(r.Template, id) || strings.Contains(r.Detail(), id) {
			t.Errorf("id %q leaked: template %q detail %q", id, r.Template, r.Detail())
		}
		if r.Template != "/admin/wallets/{id}" {
			t.Errorf("id %q template = %q, want /admin/wallets/{id}", id, r.Template)
		}
	}
}

// Secrets outside the path never reach Template/Detail;
// token-shaped and email-shaped segments fold to
// {redacted}.
func TestHardeningSecretsNeverRecorded(t *testing.T) {
	secret := "s3cr3t-value-1234567890"
	r := hardeningOnly(t, Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "http://user:" + secret + "@lab/admin/users?token=" + secret + "#" + secret,
			RequestBody:  `{"password":"` + secret + `"}`,
			ResponseBody: `{"token":"` + secret + `"}`},
	}))
	if strings.Contains(r.Template, secret) || strings.Contains(r.Detail(), secret) ||
		strings.Contains(fmt.Sprintf("%+v", r), secret) {
		t.Fatalf("secret leaked: %+v detail %q", r, r.Detail())
	}
	if r.Template != "/admin/users" {
		t.Fatalf("template = %q", r.Template)
	}
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/admin/reset/0123456789abcdef0123456789abcdef", 200),
		ex("alice", "GET", "http://lab/admin/users/alice@example.test", 200),
	})
	templates := map[string]bool{}
	for _, route := range routes {
		templates[route.Template] = true
		if strings.Contains(route.Template, "0123456789abcdef") ||
			strings.Contains(route.Template, "alice@example") {
			t.Errorf("value leaked in template %q", route.Template)
		}
	}
	if !templates["/admin/reset/{redacted}"] || !templates["/admin/users/{redacted}"] {
		t.Fatalf("templates = %v, want both {redacted}", templates)
	}
}

// URL shapes: relative paths, trailing/double slashes and
// query strings normalise to one template; unparseable
// and empty URLs inventory nothing and never panic.
func TestHardeningURLShapes(t *testing.T) {
	// Absolute spellings normalise to one route; the
	// relative spelling has no known origin and stays a
	// separate record (lane AC 2026-12-25 origin rule).
	routes := Analyze([]models.Exchange{
		ex("alice", "GET", "/admin/users", 200),
		ex("alice", "GET", "http://lab/admin/users/", 200),
		ex("alice", "GET", "http://lab//admin//users", 200),
		ex("alice", "GET", "http://lab/admin/users?page=2", 200),
	})
	if len(routes) != 2 {
		t.Fatalf("normalised routes = %+v, want relative + absolute", routes)
	}
	totalHits := 0
	for _, r := range routes {
		if r.Template != "/admin/users" {
			t.Fatalf("normalised = %+v", r)
		}
		totalHits += r.Hits
	}
	if totalHits != 4 {
		t.Fatalf("normalised total hits = %d, want 4", totalHits)
	}
	for _, u := range []string{"", "://bad url", "http://lab", "http://lab/", "not a url"} {
		if routes := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(routes) != 0 {
			t.Errorf("url %q inventoried %+v", u, routes)
		}
	}
}

// Empty input yields a non-nil empty slice; non-privileged
// traffic yields nothing; Detail renders every verdict
// and falls back for unknown verdicts.
func TestHardeningEmptyAndDetail(t *testing.T) {
	if routes := Analyze(nil); routes == nil || len(routes) != 0 {
		t.Fatalf("nil input = %#v, want non-nil empty", routes)
	}
	if routes := Analyze([]models.Exchange{}); routes == nil || len(routes) != 0 {
		t.Fatalf("empty input = %#v", routes)
	}
	unknown := Route{Template: "/admin/x", Segment: "admin", Verdict: "bogus"}
	if !strings.Contains(unknown.Detail(), "neither success nor refusal") {
		t.Fatalf("unknown verdict detail = %q", unknown.Detail())
	}
	zero := Route{}
	if zero.Detail() == "" {
		t.Fatal("zero route detail empty")
	}
	open := hardeningOnly(t, Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/admin/users", 200),
		ex("alice", "GET", "http://lab/admin/users", 200),
	}))
	if !strings.Contains(open.Detail(), "served 2 success(es) to alice, bob") ||
		!strings.Contains(open.Detail(), "low-privilege probe must confirm") {
		t.Fatalf("open detail = %q", open.Detail())
	}
}

// Deterministic severity+template order regardless of
// input order, identities/methods sorted and deduplicated,
// inputs unmutated, returned slices isolated between runs.
func TestHardeningDeterministicImmutable(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "DELETE", "http://lab/admin/zzz", 403),
		ex("alice", "get", "http://lab/admin/mmm", 200),
		ex("alice", "GET", "http://lab/admin/mmm", 200),
		ex("bob", "GET", "http://lab/admin/aaa", 500),
		ex("alice", "GET", "http://lab/internal/metrics", 200),
		ex("alice", "GET", "http://lab/api/users", 200),
	}
	snapshot := append([]models.Exchange{}, exchanges...)
	baseline := Analyze(exchanges)
	if len(baseline) != 4 {
		t.Fatalf("routes = %+v", baseline)
	}
	wantOrder := []string{"/admin/mmm", "/internal/metrics", "/admin/aaa", "/admin/zzz"}
	for i, tmpl := range wantOrder {
		if baseline[i].Template != tmpl {
			t.Fatalf("order[%d] = %s, want %s (all %+v)", i, baseline[i].Template, tmpl, baseline)
		}
	}
	for run := 0; run < 50; run++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, baseline) {
			t.Fatalf("run %d differs: %+v vs %+v", run, got, baseline)
		}
	}
	reversed := []models.Exchange{}
	for i := len(exchanges) - 1; i >= 0; i-- {
		reversed = append(reversed, exchanges[i])
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed differs: %+v vs %+v", got, baseline)
	}
	if !reflect.DeepEqual(exchanges, snapshot) {
		t.Fatal("input mutated")
	}
	baseline[0].Identities[0] = "MUTATED"
	baseline[0].Methods[0] = "MUTATED"
	fresh := Analyze(exchanges)
	if fresh[0].Identities[0] == "MUTATED" || fresh[0].Methods[0] == "MUTATED" {
		t.Fatal("returned slices alias across runs")
	}
}

// Concurrent Analyze on shared input is race-clean and
// identical; large volume aggregates exactly.
func TestHardeningConcurrentAndVolume(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", fmt.Sprintf("http://lab/admin/users/%d", i), 200))
	}
	baseline := Analyze(exchanges)
	r := hardeningOnly(t, baseline)
	if r.Hits != 1000 || r.Successes != 1000 || r.Verdict != VerdictOpen {
		t.Fatalf("volume route = %+v", r)
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if got := Analyze(exchanges); !reflect.DeepEqual(got, baseline) {
					t.Errorf("concurrent result differs")
					return
				}
			}
		}()
	}
	wg.Wait()
}
