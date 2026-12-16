package pathnorm

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want exactly 1 entry, got %+v", entries)
	}
	return entries[0]
}

func hasShape(e Entry, shape string) bool {
	for _, s := range e.Shapes {
		if s == shape {
			return true
		}
	}
	return false
}

// Each intrinsic shape, served, lands in one
// variant-served entry on the canonical template,
// loud exactly for the loud shapes.
func TestIntrinsicShapesServed(t *testing.T) {
	cases := []struct {
		url      string
		shape    string
		template string
		loud     bool
	}{
		{"https://api.example.test//admin", ShapeDoubleSlash, "/admin", false},
		{"https://api.example.test/./admin", ShapeDotSegment, "/admin", false},
		{"https://api.example.test/api/../admin", ShapeDotDotSegment, "/admin", true},
		{"https://api.example.test/api/..", ShapeDotDotSegment, "/", true},
		{"https://api.example.test/admin%2fusers", ShapeEncodedSlash, "/admin/users", true},
		{"https://api.example.test/admin%2Fusers", ShapeEncodedSlash, "/admin/users", true},
		{"https://api.example.test/admin%5cusers", ShapeEncodedBackslash, "/admin/users", false},
		{`https://api.example.test\admin`, ShapeRawBackslash, "/admin", false},
		{`https://api.example.test/api\..\admin`, ShapeDotDotSegment, "/admin", true},
		{"https://api.example.test/%2e%2e/admin", ShapeEncodedDot, "/admin", true}, // encoded dotdot is loud (wave 10)
		{"https://api.example.test/admin%252fusers", ShapeDoubleEncoded, "/admin/users", true},
		{"https://api.example.test/admin;jsessionid=abc123", ShapeMatrixParam, "/admin", false},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", tc.url, 200)}))
		if e.Verdict != VerdictVariantServed {
			t.Errorf("%s: verdict=%s", tc.url, e.Verdict)
		}
		if !hasShape(e, tc.shape) {
			t.Errorf("%s: shapes=%v, want %s", tc.url, e.Shapes, tc.shape)
		}
		if e.Template != tc.template {
			t.Errorf("%s: template=%q, want %q", tc.url, e.Template, tc.template)
		}
		if e.Loud != tc.loud {
			t.Errorf("%s: loud=%v, want %v (shapes %v)", tc.url, e.Loud, tc.loud, e.Shapes)
		}
		if e.Hits != 1 || e.VariantHits != 1 || e.CanonicalRefused != 0 {
			t.Errorf("%s: counts wrong: %+v", tc.url, e)
		}
		if !strings.Contains(e.Detail(), tc.shape) {
			t.Errorf("%s: detail should name the shape: %s", tc.url, e.Detail())
		}
	}
}

func TestCanonicalPath(t *testing.T) {
	cases := map[string]string{
		"/admin":                    "/admin",
		"/":                         "/",
		"//admin":                   "/admin",
		"/./admin":                  "/admin",
		"/a/b/../../c":              "/c",
		"/a/b/../../../c":           "/c", // never above root
		"/api/../admin":             "/admin",
		"/admin/":                   "/admin",
		"/admin//":                  "/admin",
		"/admin;jsessionid=xyz":     "/admin",
		"/a;x/b;y=1":                "/a/b",
		"/;jsessionid=xyz":          "/",
		"/admin%2fusers":            "/admin/users",
		"/admin%252fusers":          "/admin/users", // double encoding unwraps
		"/admin%25252fusers":        "/admin/users", // triple, within 3 passes
		"/admin%2525252fusers":      "/admin%2fusers",
		"/%2e%2e/admin":             "/admin",
		"/%2E/admin":                "/admin",
		`/api\..\admin`:             "/admin",
		"/admin%5cusers":            "/admin/users",
		"/Admin/Users":              "/Admin/Users", // case preserved
		"admin/users":               "/admin/users", // relative rooted
		"./admin":                   "/admin",
		"../admin":                  "/admin",
		"/admin%zz":                 "/admin%zz", // invalid escape kept
		"/admin%2":                  "/admin%2",  // incomplete escape kept
		"/admin%":                   "/admin%",
		"/users/123":                "/users/123",
		"/a/./b/./c":                "/a/b/c",
		"/a/..;x/b":                 "/b", // matrix stripped, then ..
		"/search/%41dmin":           "/search/Admin",
		"/admin%3bjsessionid%3dxyz": "/admin", // decoded matrix stripped
	}
	for raw, want := range cases {
		if got := canonicalPath(raw); got != want {
			t.Errorf("canonicalPath(%q)=%q, want %q", raw, got, want)
		}
	}
}

func TestRawPath(t *testing.T) {
	cases := []struct {
		url  string
		want string
		ok   bool
	}{
		{"https://api.example.test//admin?x=1#frag", "//admin", true},
		{"https://user:pass@api.example.test:8443/admin", "/admin", true},
		{"https://api.example.test", "/", true},
		{"https://api.example.test?x=1", "/", true},
		{"//cdn.example.test/admin", "/admin", true},
		{"//cdn.example.test", "/", true},
		{"/admin?next=/../etc", "/admin", true},
		{"/admin#/../etc", "/admin", true},
		{"admin/users", "admin/users", true},
		{"./admin", "./admin", true},
		{"  /admin  ", "/admin", true},
		{"", "", false},
		{"   ", "", false},
		{"?x=1", "", false},
		{"#frag", "", false},
	}
	for _, tc := range cases {
		got, ok := rawPath(tc.url)
		if got != tc.want || ok != tc.ok {
			t.Errorf("rawPath(%q)=(%q,%v), want (%q,%v)", tc.url, got, ok, tc.want, tc.ok)
		}
	}
}

// The strongest telltale: canonical refused for an
// identity, variant served for the same identity.
func TestVariantServedCanonicalRefusedSameIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin", 403),
		ex("alice", "GET", "https://api.example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud {
		t.Fatalf("want loud canonical-refused verdict: %+v", e)
	}
	if e.CanonicalRefused != 1 || e.Hits != 1 || e.VariantHits != 1 {
		t.Fatalf("counts wrong: %+v", e)
	}
	if !strings.Contains(e.Detail(), "same identity") {
		t.Fatalf("detail: %s", e.Detail())
	}
}

// A canonical refusal for a different identity is
// context, not evidence: quiet variant-served, with
// the refusal count still reported.
func TestCanonicalRefusedDifferentIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "GET", "https://api.example.test/admin", 401),
		ex("alice", "GET", "https://api.example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServed || e.Loud {
		t.Fatalf("different identity must not promote: %+v", e)
	}
	if e.CanonicalRefused != 1 {
		t.Fatalf("refusal count should still show: %+v", e)
	}
	if !strings.Contains(e.Detail(), "other identities") {
		t.Fatalf("detail: %s", e.Detail())
	}
}

// Empty identity labels never count as the same
// identity: two unlabelled recordings prove nothing
// about one account.
func TestEmptyIdentityNotEvidence(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("", "GET", "https://api.example.test/admin", 403),
		ex("", "GET", "https://api.example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServed {
		t.Fatalf("empty identity promoted: %+v", e)
	}
}

// Only 401/403 canonical refusals are evidence; a
// canonical 404 or 500 beside a served variant is
// not a guard saying no.
func TestCanonicalRefusalStatuses(t *testing.T) {
	for _, status := range []int{400, 404, 429, 500, 200} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/admin", status),
			ex("alice", "GET", "https://api.example.test//admin", 200),
		}))
		if e.Verdict != VerdictVariantServed || e.CanonicalRefused != 0 {
			t.Errorf("canonical status %d: %+v", status, e)
		}
	}
	// A refused variant spelling is not a canonical
	// refusal either.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/./admin", 403),
		ex("alice", "GET", "https://api.example.test//admin", 200),
	}))
	if e.Verdict != VerdictVariantServed || e.CanonicalRefused != 0 {
		t.Fatalf("variant refusal counted as canonical: %+v", e)
	}
	if e.VariantHits != 2 || e.Hits != 1 {
		t.Fatalf("counts wrong: %+v", e)
	}
}

// Method must match: a POST canonical refusal says
// nothing about a GET variant.
func TestMethodMustMatch(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/admin", 403),
		ex("alice", "GET", "https://api.example.test//admin", 200),
	})
	e := only(t, entries)
	if e.Verdict != VerdictVariantServed || e.CanonicalRefused != 0 {
		t.Fatalf("cross-method evidence: %+v", e)
	}
}

// Trailing slash is a shape only against a recorded
// canonical twin.
func TestTrailingSlashTwin(t *testing.T) {
	// No twin: no entry at all.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin/", 200),
	}); len(entries) != 0 {
		t.Fatalf("trailing slash without twin flagged: %+v", entries)
	}
	// Twin recorded (served): quiet variant-served.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin", 200),
		ex("alice", "GET", "https://api.example.test/admin/", 200),
	}))
	if e.Verdict != VerdictVariantServed || e.Loud || !hasShape(e, ShapeTrailingSlash) {
		t.Fatalf("trailing-slash twin: %+v", e)
	}
	// Twin refused for the same identity: the
	// telltale.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin", 403),
		ex("alice", "GET", "https://api.example.test/admin/", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud {
		t.Fatalf("trailing-slash bypass telltale: %+v", e)
	}
	// Twin under a different method does not grant
	// the shape.
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/admin", 200),
		ex("alice", "GET", "https://api.example.test/admin/", 200),
	}); len(entries) != 0 {
		t.Fatalf("cross-method twin granted shape: %+v", entries)
	}
	// Root slash is canonical, never a variant.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/", 200),
		ex("alice", "GET", "https://api.example.test", 200),
	}); len(entries) != 0 {
		t.Fatalf("root flagged: %+v", entries)
	}
}

// Case variant: only with a differently-cased twin,
// carried by the non-lowercase spelling, templates
// never case-folded.
func TestCaseVariantTwin(t *testing.T) {
	// No twin: /Admin alone is just a route.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/Admin", 200),
	}); len(entries) != 0 {
		t.Fatalf("lone /Admin flagged: %+v", entries)
	}
	// Twin served: /Admin is the variant, quiet,
	// template keeps its case; /admin emits nothing.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin", 200),
		ex("alice", "GET", "https://api.example.test/Admin", 200),
	}))
	if e.Template != "/Admin" || !hasShape(e, ShapeCaseVariant) || e.Loud {
		t.Fatalf("case variant: %+v", e)
	}
	// Twin refused for the same identity, variant
	// served: the telltale, judged against the twin.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin", 403),
		ex("alice", "GET", "https://api.example.test/Admin", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud || e.CanonicalRefused != 1 {
		t.Fatalf("case bypass telltale: %+v", e)
	}
	// Same spelling refused and served is not a
	// disagreement, even with a twin present.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin", 200),
		ex("alice", "GET", "https://api.example.test/Admin", 403),
		ex("alice", "GET", "https://api.example.test/Admin", 200),
	}))
	if e.Verdict != VerdictVariantServed || e.CanonicalRefused != 0 {
		t.Fatalf("same-spelling refusal counted: %+v", e)
	}
	// Neither spelling lowercase: both are variants
	// of each other.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/Admin", 200),
		ex("alice", "GET", "https://api.example.test/ADMIN", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("both non-lowercase spellings should flag: %+v", entries)
	}
	for _, en := range entries {
		if !hasShape(en, ShapeCaseVariant) {
			t.Fatalf("missing case_variant: %+v", en)
		}
	}
}

// Variant seen only refused: quiet refused entry,
// even for a loud shape — the edge denying is the
// behaviour being recorded.
func TestVariantRefusedOnly(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/api/../admin", 403),
		ex("bob", "GET", "https://api.example.test/api/../admin", 404),
	}))
	if e.Verdict != VerdictVariantRefused || e.Loud {
		t.Fatalf("refused-only: %+v", e)
	}
	if e.Hits != 2 || e.VariantHits != 2 {
		t.Fatalf("counts: %+v", e)
	}
	if len(e.Identities) != 2 || len(e.Statuses) != 2 {
		t.Fatalf("identities/statuses merged wrong: %+v", e)
	}
	if !strings.Contains(e.Detail(), "only refused") {
		t.Fatalf("detail: %s", e.Detail())
	}
	// Redirected or errored variants emit nothing.
	for _, status := range []int{301, 302, 500, 503} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test//admin", status),
		}); len(entries) != 0 {
			t.Errorf("status %d variant flagged: %+v", status, entries)
		}
	}
}

// A normal canonical recording emits nothing, and
// query/fragment spellings never leak into shapes.
func TestNormalPathNoEntry(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin/users?next=//evil/../x", 200),
		ex("alice", "GET", "https://api.example.test/admin#//frag", 200),
		ex("alice", "POST", "https://api.example.test/admin", 403),
	})
	if len(entries) != 0 {
		t.Fatalf("canonical recordings flagged: %+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty input: %+v", entries)
	}
}

// Relative recordings are inventoried too, and a
// relative canonical twin grants trailing_slash.
func TestRelativeURLs(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "./admin", 200),
	}))
	if e.Template != "/admin" || !hasShape(e, ShapeDotSegment) {
		t.Fatalf("relative dot segment: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "admin", 403),
		ex("alice", "GET", "admin/", 200),
	}))
	if e.Verdict != VerdictVariantServedCanonicalRefused || !hasShape(e, ShapeTrailingSlash) {
		t.Fatalf("relative trailing twin: %+v", e)
	}
	// Empty method or empty URL recordings are skipped.
	if entries := Analyze([]models.Exchange{
		ex("alice", "", "https://api.example.test//admin", 200),
		ex("alice", "GET", "", 200),
	}); len(entries) != 0 {
		t.Fatalf("unusable recordings flagged: %+v", entries)
	}
}

// ID-shaped segments fold to {id} so one entry covers
// the route family; token-shaped segments and matrix
// values never reach the template or the detail.
func TestTemplateFoldingAndValueFree(t *testing.T) {
	token := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test//users/123", 200),
		ex("bob", "GET", "https://api.example.test//users/456", 200),
		ex("alice", "GET", "https://api.example.test//users/550e8400-e29b-41d4-a716-446655440000", 200),
		ex("alice", "GET", "https://api.example.test//users/507f1f77bcf86cd799439011", 200),
		ex("alice", "GET", "https://api.example.test//reset/"+token, 200),
		ex("alice", "GET", "https://api.example.test/admin;jsessionid="+token, 200),
	})
	byTemplate := map[string]Entry{}
	for _, e := range entries {
		byTemplate[e.Template] = e
		if strings.Contains(e.Template, token) || strings.Contains(e.Detail(), token) {
			t.Fatalf("token leaked: %+v detail %s", e, e.Detail())
		}
	}
	users, ok := byTemplate["/users/{id}"]
	if !ok || users.Hits != 4 {
		t.Fatalf("ID folding: %+v", entries)
	}
	if _, ok := byTemplate["/reset/{redacted}"]; !ok {
		t.Fatalf("token segment not folded: %+v", entries)
	}
	if _, ok := byTemplate["/admin"]; !ok {
		t.Fatalf("matrix value not stripped: %+v", entries)
	}
}

// Multiple served shapes merge into one entry with
// sorted shapes/identities/statuses; loud follows
// any loud shape. Shapes from refused variants do
// not claim to have been served.
func TestMergingAndSorting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", "https://api.example.test//admin", 200),
		ex("alice", "GET", "https://api.example.test/./admin", 201),
		ex("alice", "GET", "https://api.example.test//admin", 200),
		ex("alice", "GET", "https://api.example.test/api/../admin", 403), // refused: shape not merged
		ex("alice", "GET", "https://api.example.test/api/../settings", 200),
		ex("alice", "POST", "https://api.example.test//admin", 200),
	})
	if len(entries) != 3 {
		t.Fatalf("entries: %+v", entries)
	}
	// Loud first (/settings dotdot), then template,
	// then method.
	if entries[0].Template != "/settings" || !entries[0].Loud {
		t.Fatalf("loud must sort first: %+v", entries)
	}
	if entries[1].Template != "/admin" || entries[1].Method != "GET" ||
		entries[2].Template != "/admin" || entries[2].Method != "POST" {
		t.Fatalf("template/method order: %+v", entries)
	}
	admin := entries[1]
	if admin.Hits != 3 || admin.VariantHits != 4 {
		t.Fatalf("counts: %+v", admin)
	}
	if hasShape(admin, ShapeDotDotSegment) {
		t.Fatalf("refused shape merged into served entry: %+v", admin)
	}
	if len(admin.Shapes) != 2 || admin.Shapes[0] != ShapeDotSegment || admin.Shapes[1] != ShapeDoubleSlash {
		t.Fatalf("shapes not merged/sorted: %v", admin.Shapes)
	}
	if len(admin.Identities) != 2 || admin.Identities[0] != "alice" {
		t.Fatalf("identities: %v", admin.Identities)
	}
	if len(admin.Statuses) != 2 || admin.Statuses[0] != 200 || admin.Statuses[1] != 201 {
		t.Fatalf("statuses: %v", admin.Statuses)
	}
	if admin.Loud {
		t.Fatalf("quiet shapes made loud: %+v", admin)
	}
}

// A loud shape among quiet served shapes makes the
// entry loud; method case is normalised.
func TestLoudAmongQuietAndMethodCase(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "get", "https://api.example.test//admin", 200),
		ex("alice", "GET", "https://api.example.test/api%2f..%2fadmin", 200),
	})
	e := only(t, entries)
	if e.Method != "GET" || !e.Loud || e.Hits != 2 {
		t.Fatalf("merged loud entry: %+v", e)
	}
	if !hasShape(e, ShapeDoubleSlash) || !hasShape(e, ShapeEncodedSlash) {
		t.Fatalf("shapes: %v", e.Shapes)
	}
}

// Double-encoded shapes require hex after %25; a
// bare encoded percent is not double encoding.
func TestDoubleEncodedNeedsHex(t *testing.T) {
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/discount%25off", 200),
	}); len(entries) != 0 {
		t.Fatalf("bare %%25 flagged: %+v", entries)
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/admin%252e%252e/users", 200),
	}))
	if !hasShape(e, ShapeDoubleEncoded) || !e.Loud {
		t.Fatalf("double-encoded dots: %+v", e)
	}
}

// Detail for an unknown verdict (defensive; Analyze
// never emits one) still renders counts only.
func TestDetailUnknownVerdict(t *testing.T) {
	e := Entry{Verdict: "nope", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "alice") {
		t.Fatalf("detail: %s", e.Detail())
	}
}

// Inputs are never mutated.
func TestInputNotMutated(t *testing.T) {
	in := []models.Exchange{
		ex("alice", "GET", "https://api.example.test//admin", 200),
		ex("alice", "GET", "https://api.example.test/admin", 403),
	}
	_ = Analyze(in)
	if in[0].URL != "https://api.example.test//admin" || in[1].Status != 403 {
		t.Fatalf("input mutated: %+v", in)
	}
}
