package debugpath

// Hardening tests (2026-12-15 sweep): adversarial spellings
// of debug paths (percent-encoded, dot segments, matrix
// params, case), identity/method normalising, template and
// host grouping, value leakage, determinism, immutability.
// Expectations encode correct behaviour; failures are bugs
// for the parent session to fix in production code.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningNoLeak(t *testing.T, entries []Entry, secrets ...string) {
	t.Helper()
	for _, e := range entries {
		blob := fmt.Sprintf("%+v|%s", e, e.Detail())
		for _, secret := range secrets {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leaked in %s", secret, blob)
			}
		}
		if strings.ContainsAny(e.Detail(), "\r\n") {
			t.Fatalf("detail carries a raw newline (log injection): %q", e.Detail())
		}
	}
}

// Identity labels are labels, not values: surrounding
// whitespace must not split one identity into several, an
// empty label is no identity at all, and control characters
// must never reach Detail (log injection).
func TestHardeningIdentityNormalising(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", "GET", "https://api.example.test/actuator", 200),
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("", "GET", "https://api.example.test/actuator", 200),
		ex("   ", "GET", "https://api.example.test/actuator", 403),
		ex("alice\nFAKE-LINE", "GET", "https://api.example.test/actuator", 200),
		ex("\tbob\r", "GET", "https://api.example.test/actuator", 200),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %q, want [alice bob]", e.Identities)
	}
	if e.Hits != 6 {
		t.Fatalf("hits = %d, want 6 (hits count even when the label is empty)", e.Hits)
	}
	hardeningNoLeak(t, []Entry{e}, "FAKE-LINE")

	// Labels stay case-sensitive: Alice and alice are two
	// recorded identities, not one.
	e = only(t, Analyze([]models.Exchange{
		ex("Alice", "GET", "https://api.example.test/actuator", 200),
		ex("alice", "GET", "https://api.example.test/actuator", 200),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"Alice", "alice"}) {
		t.Fatalf("identities = %q, want case-distinct [Alice alice]", e.Identities)
	}
}

// Methods normalise to one upper-case token. A blank method
// is a malformed recording, not a row; control characters
// or extra tokens must not fabricate a distinct method or
// inject into Detail.
func TestHardeningMethodNormalising(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "get", "https://api.example.test/actuator", 200),
		ex("alice", " GET ", "https://api.example.test/actuator", 200),
		ex("alice", "GET\nFAKE-LINE", "https://api.example.test/actuator", 403),
		ex("alice", "", "https://api.example.test/metrics", 200),
		ex("alice", "   ", "https://api.example.test/metrics", 200),
		ex("alice", "M-SEARCH", "https://api.example.test/metrics", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want GET /actuator and M-SEARCH /metrics only", entries)
	}
	byMethod := map[string]Entry{}
	for _, e := range entries {
		byMethod[e.Method] = e
	}
	if got := byMethod["GET"]; got.Hits != 3 || got.Endpoint != "https://api.example.test/actuator" {
		t.Fatalf("GET entry = %+v, want 3 grouped hits on /actuator", got)
	}
	if got := byMethod["M-SEARCH"]; got.Hits != 1 {
		t.Fatalf("M-SEARCH entry = %+v, want the hyphenated method kept", got)
	}
	hardeningNoLeak(t, entries, "FAKE-LINE")
}

// One debug endpoint spelled many ways is one inventory
// row: percent-encoding, case, dot segments, doubled and
// trailing slashes must group, not split (a split row
// understates hits and can hide the served verdict in a
// duplicate).
func TestHardeningSpellingGrouping(t *testing.T) {
	paths := []string{
		"/actuator",
		"/%61ctuator",        // percent-encoded 'a'
		"/ACTUATOR",          // case
		"/Actuator",          // case
		"/api/../actuator",   // dot segment
		"/./actuator",        // dot segment
		"//actuator",         // doubled slash
		"/actuator/",         // trailing slash
		"/x/%2e%2e/actuator", // encoded dot segment
	}
	var input []models.Exchange
	for _, p := range paths {
		input = append(input, ex("alice", "GET", "https://api.example.test"+p, 403))
	}
	// The served hit arrives under yet another spelling; the
	// single grouped row must carry the loud verdict.
	input = append(input, ex("bob", "GET", "https://api.example.test/%41CTUATOR", 200))
	e := only(t, Analyze(input))
	if e.Endpoint != "https://api.example.test/actuator" || e.Kind != KindActuator {
		t.Fatalf("entry = %+v, want canonical /actuator", e)
	}
	if e.Hits != len(paths)+1 || e.Verdict != VerdictServed {
		t.Fatalf("entry = %+v, want %d hits and served", e, len(paths)+1)
	}

	// Same for a nested endpoint: encoding/case/dot forms of
	// the tail group with the plain form.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator/env", 200),
		ex("alice", "GET", "https://api.example.test/actuator/./env", 200),
		ex("alice", "GET", "https://api.example.test/ACTUATOR/ENV", 200),
		ex("alice", "GET", "https://api.example.test/actuator/%65nv", 200),
	}))
	if e.Hits != 4 {
		t.Fatalf("entry = %+v, want 4 grouped hits", e)
	}
}

// Encoded or backslash separators still separate segments
// on common server stacks (proxies and frameworks decode
// %2f / treat \ as / before routing), so a debug segment
// hiding behind one is still a debug surface.
func TestHardeningEncodedSeparators(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/api%2factuator", 200),
		ex("alice", "GET", `https://api.example.test/api\actuator`, 200),
		ex("alice", "GET", "https://api.example.test/api%5cactuator", 403),
		ex("alice", "GET", "https://api.example.test/api/actuator", 200),
	}))
	if e.Kind != KindActuator || e.Hits != 4 ||
		e.Endpoint != "https://api.example.test/api/actuator" {
		t.Fatalf("entry = %+v, want one grouped /api/actuator row", e)
	}
}

// Matrix parameters (;jsessionid=…) are stripped by Java
// stacks before routing: they must neither hide the debug
// segment nor leak the session value into the template.
func TestHardeningMatrixParams(t *testing.T) {
	const secret = "session-secret-4242"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator;jsessionid="+secret, 200),
		ex("alice", "GET", "https://api.example.test/actuator/env;jsessionid="+secret, 200),
		ex("alice", "GET", "https://api.example.test/actuator", 403),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want /actuator and /actuator/env", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Endpoint, ";") {
			t.Fatalf("matrix param survived into template: %+v", e)
		}
	}
	hardeningNoLeak(t, entries, secret, "jsessionid")
}

// The Swagger UI surface is spelled swagger-ui in the wild
// (swagger-ui.html, /swagger-ui/index.html); it is the same
// API-documentation disclosure as /swagger.
func TestHardeningSwaggerUISpelling(t *testing.T) {
	for _, p := range []string{"/swagger-ui.html", "/swagger-ui/index.html", "/swagger-ui"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+p, 200),
		}))
		if e.Kind != KindSwagger {
			t.Fatalf("path %s kind = %s, want %s", p, e.Kind, KindSwagger)
		}
	}
}

// Near misses stay ordinary traffic even under adversarial
// spelling: double-encoding is not decoded twice, and a
// debug word as a mere substring or suffix never matches.
func TestHardeningNearMissesStayIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/%252eenv", 200), // double-encoded .env
		ex("alice", "GET", "https://api.example.test/actuatorx", 200),
		ex("alice", "GET", "https://api.example.test/x.actuator", 200),
		ex("alice", "GET", "https://api.example.test/environment", 200),
		ex("alice", "GET", "https://api.example.test/.envrc", 200),
		ex("alice", "GET", "https://api.example.test/backups", 200),
		ex("alice", "GET", "https://api.example.test/metric", 200),
		ex("alice", "GET", "https://api.example.test/api%252factuator", 200), // double-encoded slash
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}

// Host spellings of one endpoint group: default ports and
// a trailing root dot name the same host; a non-default
// port is a different endpoint and stays distinct.
func TestHardeningHostGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 403),
		ex("alice", "GET", "https://api.example.test:443/actuator", 403),
		ex("alice", "GET", "https://api.example.test./actuator", 200),
		ex("alice", "GET", "https://API.EXAMPLE.TEST/actuator", 403),
	}))
	if e.Hits != 4 || e.Endpoint != "https://api.example.test/actuator" ||
		e.Verdict != VerdictServed {
		t.Fatalf("entry = %+v, want one grouped https row", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://api.example.test/actuator", 200),
		ex("alice", "GET", "http://api.example.test:80/actuator", 200),
	}))
	if e.Hits != 2 || e.Endpoint != "http://api.example.test/actuator" {
		t.Fatalf("entry = %+v, want one grouped http row", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator", 200),
		ex("alice", "GET", "https://api.example.test:8443/actuator", 200),
		ex("alice", "GET", "http://api.example.test:443/actuator", 200),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v, want non-default ports kept distinct", entries)
	}
}

// ID-shaped tail segments fold to {id} in every spelling —
// numeric, negative, UUID (any case) and 24-hex ObjectId —
// so values never print and spellings group.
func TestHardeningIDFolding(t *testing.T) {
	const objectID = "507f1f77bcf86cd799439011"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/actuator/42", 200),
		ex("alice", "GET", "https://api.example.test/actuator/-42", 200),
		ex("alice", "GET", "https://api.example.test/actuator/"+objectID, 200),
		ex("alice", "GET", "https://api.example.test/actuator/550E8400-E29B-41D4-A716-446655440000", 200),
	}))
	if e.Endpoint != "https://api.example.test/actuator/{id}" || e.Hits != 4 {
		t.Fatalf("entry = %+v, want one /actuator/{id} row with 4 hits", e)
	}
	hardeningNoLeak(t, []Entry{e}, objectID, "-42")
}

// Token-shaped tail segments (JWT, email, long hex, a
// dotted .env suffix carrying a token) never print.
func TestHardeningTokenSegmentsNeverPrinted(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
	const hexToken = "0123456789abcdef0123456789abcdef"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/console/"+jwt, 200),
		ex("alice", "GET", "https://api.example.test/console/alice@example.test", 200),
		ex("alice", "GET", "https://api.example.test/.env."+hexToken, 200),
		ex("alice", "GET", "https://api.example.test/debug/"+hexToken, 200),
	})
	if len(entries) == 0 {
		t.Fatal("want entries for the debug surfaces")
	}
	hardeningNoLeak(t, entries, jwt, "alice@example.test", hexToken)
}

// Recordings padded with whitespace, or carrying the tabs
// and newlines browsers strip from URLs (WHATWG), still
// name the same endpoint.
func TestHardeningURLWhitespace(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/swagger", 403),
		ex("alice", "GET", " https://api.example.test/swagger ", 200),
		ex("alice", "GET", "https://api.example.test/swag\tger", 403),
		ex("alice", "GET", "https://api.example.test/swag\nger", 403),
	}))
	if e.Hits != 4 || e.Verdict != VerdictServed {
		t.Fatalf("entry = %+v, want 4 grouped hits, served", e)
	}
}

// Verdict boundaries outside the ordinary ranges stay
// inconclusive; only a real 2xx serves.
func TestHardeningStatusBoundaries(t *testing.T) {
	for _, status := range []int{-1, 99, 199, 300, 418, 999} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/actuator", status),
		}))
		if e.Verdict != VerdictInconclusive {
			t.Fatalf("status %d verdict = %s, want inconclusive", status, e.Verdict)
		}
	}
}

// Output is a pure function of the recording set: input
// order never changes rows, kinds or ordering — including
// when dot segments make two spellings canonicalise to one
// endpoint whose first debug segment differs by spelling.
func TestHardeningDeterministic(t *testing.T) {
	base := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/debug/../actuator", 200),
		ex("alice", "GET", "https://api.example.test/actuator", 403),
		ex("alice", "POST", "https://api.example.test/.env", 200),
		ex("bob", "GET", "https://api.example.test/swagger", 404),
		ex("alice", "GET", "https://api.example.test/metrics", 403),
		ex("carol", "GET", "https://api.example.test/actuator/env", 200),
	}
	want := Analyze(base)
	if len(want) != 5 {
		t.Fatalf("entries = %+v, want 5 (dot-segment spelling grouped)", want)
	}
	for _, e := range want {
		if e.Endpoint == "https://api.example.test/actuator" && e.Kind != KindActuator {
			t.Fatalf("canonical /actuator kind = %s, want actuator regardless of order", e.Kind)
		}
	}
	for shift := 1; shift < len(base); shift++ {
		rotated := append(append([]models.Exchange{}, base[shift:]...), base[:shift]...)
		if got := Analyze(rotated); !reflect.DeepEqual(got, want) {
			t.Fatalf("rotation %d changed output:\n got %+v\nwant %+v", shift, got, want)
		}
	}
	reversed := make([]models.Exchange, len(base))
	for i, x := range base {
		reversed[len(base)-1-i] = x
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("reversed input changed output:\n got %+v\nwant %+v", got, want)
	}
	if got := Analyze(base); !reflect.DeepEqual(got, want) {
		t.Fatalf("repeat call changed output:\n got %+v\nwant %+v", got, want)
	}
}

// Inputs are never mutated, returned slices are not shared
// with later calls, and concurrent calls agree.
func TestHardeningImmutableAndConcurrent(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "get", "https://api.example.test/actuator?token=aaa", 403),
		ex("alice", "GET", "https://api.example.test/.env", 200),
		ex("alice", "GET", "https://api.example.test/api/users", 200),
	}
	original := append([]models.Exchange(nil), input...)
	first := Analyze(input)
	if !reflect.DeepEqual(input, original) {
		t.Fatalf("input mutated: %+v", input)
	}
	for i := range first {
		if len(first[i].Identities) > 0 {
			first[i].Identities[0] = "tampered"
		}
		if len(first[i].Statuses) > 0 {
			first[i].Statuses[0] = -1
		}
	}
	second := Analyze(input)
	for _, e := range second {
		for _, id := range e.Identities {
			if id == "tampered" {
				t.Fatalf("returned slice shared across calls: %+v", second)
			}
		}
		for _, s := range e.Statuses {
			if s == -1 {
				t.Fatalf("returned statuses shared across calls: %+v", second)
			}
		}
	}

	var wg sync.WaitGroup
	results := make([][]Entry, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = Analyze(input)
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(results); i++ {
		if !reflect.DeepEqual(results[i], results[0]) {
			t.Fatalf("concurrent call %d disagrees:\n got %+v\nwant %+v", i, results[i], results[0])
		}
	}
}

// Volume: many spellings of few endpoints stay few rows,
// with every hit accounted for.
func TestHardeningVolume(t *testing.T) {
	var input []models.Exchange
	for i := 0; i < 2000; i++ {
		input = append(input,
			ex(fmt.Sprintf("user%d", i%7), "GET",
				fmt.Sprintf("https://api.example.test/actuator/%d", i), 403),
			ex("alice", "GET", "https://api.example.test/api/users", 200),
		)
	}
	input = append(input, ex("alice", "GET", "https://api.example.test/actuator/1", 200))
	e := only(t, Analyze(input))
	if e.Hits != 2001 || e.Verdict != VerdictServed || len(e.Identities) != 8 {
		t.Fatalf("entry = %+v, want 2001 hits, served, 8 identities", e)
	}
}
