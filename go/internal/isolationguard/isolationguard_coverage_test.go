package isolationguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// covPage builds an https HTML exchange at a chosen method
// and URL with the given response headers.
func covPage(method, rawURL string, resp ...models.HeaderRecord) models.Exchange {
	ex := page(resp...)
	ex.Method = method
	ex.URL = rawURL
	return ex
}

func TestCoverageSortOrderLoudMethodTemplateVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Quiet entry sorts last even though its method and
		// template would win every later tie-break.
		covPage("GET", "https://app.example.test/aaa",
			hv("cross-origin-opener-policy", "same-origin")),
		covPage("POST", "https://app.example.test/bbb",
			hv("cross-origin-opener-policy", "unsafe-none")),
		covPage("GET", "https://app.example.test/zzz",
			hv("cross-origin-opener-policy", "unsafe-none")),
		// Two loud verdicts co-fire on one response: same
		// method and template, so verdict breaks the tie.
		covPage("GET", "https://app.example.test/aaa",
			hv("cross-origin-opener-policy", "unsafe-none"),
			hv("cross-origin-embedder-policy", "require-corp")),
	})
	type key struct {
		loud     bool
		method   string
		template string
		verdict  string
	}
	want := []key{
		{true, "GET", "/aaa", VerdictCOEPWithoutCOOP},
		{true, "GET", "/aaa", VerdictCOOPUnsafeNone},
		{true, "GET", "/zzz", VerdictCOOPUnsafeNone},
		{true, "POST", "/bbb", VerdictCOOPUnsafeNone},
		{false, "GET", "/aaa", VerdictIsolated},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		got := key{entries[i].Loud, entries[i].Method,
			entries[i].Template, entries[i].Verdict}
		if got != w {
			t.Fatalf("entries[%d] = %+v, want %+v (all: %+v)",
				i, got, w, entries)
		}
	}
}

func TestCoverageBodySniffBoundedScan(t *testing.T) {
	// No content-type captured: the body sniff decides, but
	// only within the bounded scan window.
	sniff := func(body string) []Entry {
		ex := page()
		ex.ResponseHeaders = []models.HeaderRecord{}
		ex.ResponseBody = body
		return Analyze([]models.Exchange{ex})
	}
	// Marker inside the window, trailing bulk beyond it.
	entries := sniff("<HTML>" + strings.Repeat("x", maxBodyScan))
	if len(entries) != 1 || entries[0].Verdict != VerdictCOOPMissing {
		t.Fatalf("in-window entries = %+v", entries)
	}
	// Marker only after the window: not sniffed as HTML.
	entries = sniff(strings.Repeat("x", maxBodyScan) + "<html>")
	if len(entries) != 0 {
		t.Fatalf("past-window entries = %+v", entries)
	}
	// Non-HTML body without a content-type: no verdict.
	if entries := sniff(`{"ok":true}`); len(entries) != 0 {
		t.Fatalf("json-body entries = %+v", entries)
	}
	// Empty body, no content-type: nothing to judge as HTML.
	if entries := sniff(""); len(entries) != 0 {
		t.Fatalf("empty-body entries = %+v", entries)
	}
	// Unparseable URL is never https HTML, even with an
	// HTML content-type and body.
	ex := page()
	ex.URL = "https://app.example.test/%zz"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("bad-url entries = %+v", entries)
	}
	// Upper-case scheme still counts as https.
	ex = page()
	ex.URL = "HTTPS://app.example.test/dashboard"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
		entries[0].Verdict != VerdictCOOPMissing {
		t.Fatalf("upper-scheme entries = %+v", entries)
	}
}

func TestCoveragePermissionsMalformedDirectives(t *testing.T) {
	cases := []struct {
		value string
		want  []string
	}{
		// Directives without '=' are skipped, not fatal.
		{"camera, microphone=*, bogus", []string{"microphone"}},
		// Case and spacing around name/allowlist are tolerated.
		{"CAMERA = ( self * )", []string{"camera"}},
		// Empty allowlist and scoped grants stay quiet.
		{"serial=(*), bluetooth=(self), usb=", []string{"serial"}},
		// A feature granted twice is reported once.
		{"camera=*, camera=(*)", []string{"camera"}},
		// Every sensitive feature, sorted in the result.
		{"usb=*, camera=*, bluetooth=*, serial=*, payment=*, " +
			"geolocation=*, microphone=*",
			[]string{"bluetooth", "camera", "geolocation",
				"microphone", "payment", "serial", "usb"}},
		{"", []string{}},
		{"fullscreen=*, autoplay=*", []string{}},
	}
	for _, tc := range cases {
		if got := wildcardFeatures(tc.value); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("wildcardFeatures(%q) = %v, want %v",
				tc.value, got, tc.want)
		}
	}
	// Commas inside parentheses do not split directives; a
	// stray close paren does not push depth negative and
	// swallow the following directive.
	if got, want := splitDirectives("a=(x,y),b=*"),
		[]string{"a=(x,y)", "b=*"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("splitDirectives = %q, want %q", got, want)
	}
	if got, want := splitDirectives("camera=*),microphone=*"),
		[]string{"camera=*)", "microphone=*"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("splitDirectives stray paren = %q, want %q", got, want)
	}
	// The malformed-directive path also holds end to end:
	// only the well-formed wildcard grant is reported.
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("permissions-policy", "camera, microphone=*")),
	})
	e, ok := verdicts(entries)[VerdictPermissionsWildcard]
	if !ok || !reflect.DeepEqual(e.Features, []string{"microphone"}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageTemplateMatrixParamsAndIDs(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test/users/42;jsessionid=abc/profile": "/users/{id}/profile",
		"https://app.example.test/;jsessionid=abc/dashboard":       "/dashboard",
		"https://app.example.test/;onlymatrix":                     "/",
		"https://app.example.test":                                 "/",
		"https://app.example.test/":                                "/",
		"https://app.example.test//users//42//":                    "/users/{id}",
		// UUID-shaped segment.
		"https://app.example.test/orders/550e8400-e29b-41d4-a716-446655440000": "/orders/{id}",
		// 24-hex (ObjectID-shaped) segments, either case.
		"https://app.example.test/orders/507f1f77bcf86cd799439011": "/orders/{id}",
		"https://app.example.test/orders/507F1F77BCF86CD799439011": "/orders/{id}",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	// Near-miss ID shapes are not IDs.
	for _, seg := range []string{
		"", "12a", "dashboard",
		"507f1f77bcf86cd79943901g",            // 24 chars, one non-hex
		"550e8400e29b-41d4-a716-446655440000", // 36 chars, dash misplaced
		"550e8400-e29b-41d4-a716-44665544000", // 35 chars
	} {
		if isIDShaped(seg) {
			t.Fatalf("isIDShaped(%q) = true, want false", seg)
		}
	}
	for _, seg := range []string{
		"0", "0042",
		"550e8400-e29b-41d4-a716-446655440000",
		"abcdefabcdefabcdefabcdef",
	} {
		if !isIDShaped(seg) {
			t.Fatalf("isIDShaped(%q) = false, want true", seg)
		}
	}
	// Distinct UUIDs on the same route aggregate together.
	entries := Analyze([]models.Exchange{
		covPage("GET",
			"https://app.example.test/orders/550e8400-e29b-41d4-a716-446655440000",
			hv("cross-origin-opener-policy", "unsafe-none")),
		covPage("GET",
			"https://app.example.test/orders/550e8400-e29b-41d4-a716-446655440001",
			hv("cross-origin-opener-policy", "unsafe-none")),
	})
	if len(entries) != 1 || entries[0].Template != "/orders/{id}" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageStatusBoundariesAndEmptyInput(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("Analyze(empty) = %+v", entries)
	}
	mk := func(status int, method, identity string) models.Exchange {
		ex := page(hv("cross-origin-opener-policy", "unsafe-none"))
		ex.Status = status
		ex.Method = method
		ex.IdentityLabel = identity
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk(199, "GET", "alice"), // below 2xx: skipped
		mk(300, "GET", "alice"), // above 2xx: skipped
		mk(299, " get ", "bob"), // method normalised, aggregates
		mk(200, "GET", "alice"),
		mk(200, "GET", "alice"), // duplicate identity/status deduped
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 3 ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 299}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestCoverageFirstTokenAndUnknownValues(t *testing.T) {
	headers := []models.HeaderRecord{
		hv("cross-origin-opener-policy", " Same-Origin , unsafe-none"),
		hp("cross-origin-embedder-policy"),
	}
	if tok, ok := firstToken(headers, "cross-origin-opener-policy"); !ok ||
		tok != "same-origin" {
		t.Fatalf("firstToken = %q, %v", tok, ok)
	}
	// Present but value not recorded: unknown, not guessed.
	if tok, ok := firstToken(headers, "cross-origin-embedder-policy"); ok ||
		tok != "" {
		t.Fatalf("firstToken unknown = %q, %v", tok, ok)
	}
	if _, ok := firstToken(headers, "cross-origin-resource-policy"); ok {
		t.Fatal("firstToken absent header reported known")
	}
	// A value that is only parameters has an empty first token.
	if tok, ok := firstToken(
		[]models.HeaderRecord{hv("x-policy", "; report-to=\"coop\"")},
		"x-policy"); !ok || tok != "" {
		t.Fatalf("firstToken params-only = %q, %v", tok, ok)
	}

	// First token wins end to end, in both directions.
	entries := Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "unsafe-none, same-origin")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCOOPUnsafeNone {
		t.Fatalf("entries = %+v", entries)
	}
	// An unrecognised COOP value is present-but-not-isolating:
	// neither missing, unsafe, isolated, nor COEP-without-COOP
	// may be claimed from it.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-site"),
			hv("cross-origin-embedder-policy", "require-corp")),
	})
	if len(entries) != 0 {
		t.Fatalf("unknown-coop entries = %+v", entries)
	}
	// CORP value forms: parameters after ';' are ignored,
	// and a safe first token suppresses the verdict even if
	// cross-origin appears later in the value.
	corp := func(value string) []Entry {
		ex := page(hv("cross-origin-opener-policy", "same-origin"),
			hv("cross-origin-resource-policy", value))
		ex.RequestHeaders = []models.HeaderRecord{hp("cookie")}
		return Analyze([]models.Exchange{ex})
	}
	if _, ok := verdicts(corp("Cross-Origin; foo=bar"))[VerdictCORPCrossOriginAuth]; !ok {
		t.Fatal("CORP cross-origin with parameters not flagged")
	}
	if _, ok := verdicts(corp("same-origin, cross-origin"))[VerdictCORPCrossOriginAuth]; ok {
		t.Fatal("CORP safe first token flagged")
	}
	// CORP present with unrecorded value: never guessed, even
	// on an authenticated request.
	ex := page(hv("cross-origin-opener-policy", "same-origin"),
		hp("cross-origin-resource-policy"))
	ex.RequestHeaders = []models.HeaderRecord{hp("authorization")}
	if _, ok := verdicts(Analyze([]models.Exchange{ex}))[VerdictCORPCrossOriginAuth]; ok {
		t.Fatal("CORP unknown value flagged")
	}
}

func TestCoveragePresenceOnlyAndFeatureAggregation(t *testing.T) {
	// COEP is judged on presence alone: an unrecorded value
	// with no COOP still means isolation is not achieved.
	entries := Analyze([]models.Exchange{
		page(hp("cross-origin-embedder-policy")),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictCOEPWithoutCOOP]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictCOOPMissing]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
	// Permissions-Policy present with unrecorded value still
	// suppresses the legacy verdict, without inventing a
	// wildcard grant.
	entries = Analyze([]models.Exchange{
		page(hv("cross-origin-opener-policy", "same-origin"),
			hv("feature-policy", "camera 'none'"),
			hp("permissions-policy")),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictFeaturePolicyLegacy]; ok {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictPermissionsWildcard]; ok {
		t.Fatalf("entries = %+v", entries)
	}
	// Wildcard features aggregate across exchanges, sorted
	// and deduplicated, with identities merged.
	alice := page(hv("cross-origin-opener-policy", "same-origin"),
		hv("permissions-policy", "microphone=*, camera=*"))
	bob := page(hv("cross-origin-opener-policy", "same-origin"),
		hv("permissions-policy", "camera=(*), geolocation=*"))
	bob.IdentityLabel = "bob"
	entries = Analyze([]models.Exchange{alice, bob})
	e, ok := verdicts(entries)[VerdictPermissionsWildcard]
	if !ok ||
		!reflect.DeepEqual(e.Features,
			[]string{"camera", "geolocation", "microphone"}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageDetailVariantsContent(t *testing.T) {
	base := Entry{Template: "/dashboard", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 204}, Features: []string{"camera", "usb"}}
	phrases := map[string]string{
		VerdictCOOPUnsafeNone:      "unsafe-none",
		VerdictCOOPMissing:         "no Cross-Origin-Opener-Policy",
		VerdictCOEPWithoutCOOP:     "never achieved",
		VerdictCORPCrossOriginAuth: "authenticated response",
		VerdictPermissionsWildcard: "camera, usb: *",
		VerdictFeaturePolicyLegacy: "legacy Feature-Policy",
		VerdictIsolated:            "the good shape",
	}
	for verdict, phrase := range phrases {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, want := range []string{
			"GET /dashboard", phrase, "3 hit(s)",
			"alice, bob", "[200 204]",
		} {
			if !strings.Contains(d, want) {
				t.Fatalf("%s detail %q missing %q", verdict, d, want)
			}
		}
	}
	// An unrecognised verdict renders neutral, never the
	// isolated/good-shape claim (wave-10 review).
	e := base
	e.Verdict = "isolationguard_something_new"
	if d := e.Detail(); strings.Contains(d, "the good shape") ||
		!strings.Contains(d, "no claim made") {
		t.Fatalf("unknown-verdict detail = %q", d)
	}
	// Zero-value entry still renders a sentence.
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}
