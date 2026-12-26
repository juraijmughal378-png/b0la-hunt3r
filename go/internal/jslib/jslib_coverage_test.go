package jslib

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The scan cap must not hide a library that appears early in a
// huge page, and a library that only appears past the cap is
// (by design) not inventoried.
func TestCoverageBodyScanCap(t *testing.T) {
	early := script("https://cdn.example.test/jquery-3.4.1.min.js") +
		strings.Repeat("x", maxBodyScan)
	entries := Analyze([]models.Exchange{page(early)})
	if len(entries) != 1 || entries[0].Verdict != VerdictOutdatedVulnerable {
		t.Fatalf("library before cap: entries = %+v", entries)
	}

	late := strings.Repeat("x", maxBodyScan) +
		script("https://cdn.example.test/jquery-3.4.1.min.js")
	if entries := Analyze([]models.Exchange{page(late)}); len(entries) != 0 {
		t.Fatalf("library past cap should not be scanned: entries = %+v", entries)
	}
}

// Full ordering contract: loud before quiet, then method, then
// template, then verdict alphabetically. Input is deliberately
// shuffled so every comparator branch decides some pair.
func TestCoverageSortOrder(t *testing.T) {
	mk := func(method, path, src string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: method, Status: 200,
			URL: "https://app.example.test" + path, ResponseBody: script(src)}
	}
	entries := Analyze([]models.Exchange{
		mk("GET", "/aaa", "https://cdn.example.test/react-18.3.1.min.js"),  // quiet versioned
		mk("POST", "/aaa", "https://cdn.example.test/jquery-3.4.1.min.js"), // loud, POST
		mk("GET", "/aaa", "https://cdn.example.test/moment-2.29.4.min.js"), // quiet deprecated
		mk("GET", "/zzz", "https://cdn.example.test/jquery-3.4.1.min.js"),  // loud, /zzz
		mk("GET", "/aaa", "https://cdn.example.test/jquery-3.4.1.min.js"),  // loud outdated
		mk("GET", "/aaa", "https://cdn.example.test/angular-1.8.2.min.js"), // loud eol
	})
	type key struct{ method, template, verdict string }
	want := []key{
		{"GET", "/aaa", VerdictEOL},                // loud; eol < outdated
		{"GET", "/aaa", VerdictOutdatedVulnerable}, // loud
		{"GET", "/zzz", VerdictOutdatedVulnerable}, // loud; template after /aaa
		{"POST", "/aaa", VerdictOutdatedVulnerable},
		{"GET", "/aaa", VerdictDeprecated}, // quiet; deprecated < versioned
		{"GET", "/aaa", VerdictVersioned},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		got := key{entries[i].Method, entries[i].Template, entries[i].Verdict}
		if got != w {
			t.Fatalf("entries[%d] = %+v, want %+v (all: %+v)", i, got, w, entries)
		}
	}
	for i, e := range entries {
		if wantLoud := i < 4; e.Loud != wantLoud {
			t.Fatalf("entries[%d].Loud = %v, want %v", i, e.Loud, wantLoud)
		}
	}
}

// Matrix parameters are dropped, a segment that is only a matrix
// parameter disappears entirely, and UUID / 24-hex segments fold
// to {id} so per-object pages group together.
func TestCoverageTemplateMatrixAndIDs(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"https://app.example.test/users;jsessionid=abc123/42", "/users/{id}"},
		{"https://app.example.test/users/;jsessionid=abc123", "/users"},
		{"https://app.example.test/;jsessionid=abc123", "/"},
		{"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/profile", "/users/{id}/profile"},
		{"https://app.example.test/items/0123456789abcdef01234567", "/items/{id}"},
		{"https://app.example.test/items/0123456789ABCDEF01234567", "/items/{id}"},
		{"https://app.example.test/items/abcdefabcdefabcdefabcdef/edit", "/items/{id}/edit"},
		{"https://app.example.test/dashboard?tab=1#top", "/dashboard"},
		{"https://app.example.test//dashboard//settings/", "/dashboard/settings"},
		{"https://app.example.test", "/"},
		{"https://app.example.test/", "/"},
		{"", "/"},
	}
	for _, c := range cases {
		if got := templateOf(c.raw); got != c.want {
			t.Errorf("templateOf(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestCoverageIsIDShapedBoundaries(t *testing.T) {
	cases := []struct {
		seg  string
		want bool
	}{
		{"42", true},
		{"007", true},
		{"", false},
		{"42a", false},
		{"user-42", false},
		{"550e8400-e29b-41d4-a716-446655440000", true},
		// 36 chars but hyphens in the wrong places.
		{"550e84000e29b-41d-4a71-6-4466554400000", false},
		{"0123456789abcdef01234567", true},   // 24 hex, lower
		{"0123456789ABCDEF01234567", true},   // 24 hex, upper
		{"0123456789abcdef0123456g", false},  // 24 chars, one non-hex
		{"0123456789abcdef0123456", false},   // 23 hex: too short
		{"0123456789abcdef012345678", false}, // 25 hex: too long
	}
	for _, c := range cases {
		if got := isIDShaped(c.seg); got != c.want {
			t.Errorf("isIDShaped(%q) = %v, want %v", c.seg, got, c.want)
		}
	}
}

// Status window boundaries, HTML spelling variants, and shapes
// that must not produce a signal.
func TestCoverageAnalyzeEdgeInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v, want empty non-nil", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("Analyze(empty) = %+v", entries)
	}

	body := script("https://cdn.example.test/jquery-3.4.1.min.js")
	for _, status := range []int{0, 100, 199, 300, 404} {
		ex := page(body)
		ex.Status = status
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Errorf("status %d: entries = %+v, want none", status, entries)
		}
	}
	for _, status := range []int{200, 201, 299} {
		ex := page(body)
		ex.Status = status
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || !reflect.DeepEqual(entries[0].Statuses, []int{status}) {
			t.Errorf("status %d: entries = %+v", status, entries)
		}
	}

	// Case-insensitive tag/attribute, single quotes, spaces
	// around '=', extra attributes, upper-case src: all still
	// the same library.
	variants := []string{
		`<SCRIPT SRC='https://cdn.example.test/JQUERY-3.4.1.MIN.JS'></SCRIPT>`,
		`<script async defer src = "https://cdn.example.test/jquery-3.4.1.min.js"></script>`,
		"<script\n  type=\"text/javascript\"\n  src=\"https://cdn.example.test/jquery-3.4.1.min.js\"></script>",
	}
	for _, v := range variants {
		entries := Analyze([]models.Exchange{page(v)})
		if len(entries) != 1 || entries[0].Libraries[0] != "jquery@3.4.1" {
			t.Errorf("variant %q: entries = %+v", v, entries)
		}
	}

	// Wave 12 pin correction: an unquoted src is loaded by
	// browsers and now inventories (was: want none).
	if entries := Analyze([]models.Exchange{page(
		`<script src=https://cdn.example.test/jquery-3.4.1.min.js></script>`)}); len(entries) != 1 || !entries[0].Loud {
		t.Errorf("unquoted src entries = %+v, want loud", entries)
	}
	// No usable versioned src: nothing inventoried.
	for _, b := range []string{
		`<script>var x = "jquery-3.4.1";</script>`,                 // inline only
		`<script src=""></script>`,                                 // empty src
		script("https://cdn.example.test/jquery-3.4.min.js"),       // two-part version
		script("https://cdn.example.test/jquery.min.js"),           // unversioned
		script("https://cdn.example.test/angular-17.0.0.min.js"),   // modern Angular, not AngularJS
		script("https://cdn.example.test/unknownlib-1.0.0.min.js"), // not in table
		``, // empty body
		`<p>no scripts at all</p>`,
	} {
		if entries := Analyze([]models.Exchange{page(b)}); len(entries) != 0 {
			t.Errorf("body %q: entries = %+v, want none", b, entries)
		}
	}
}

// Aggregation: method is normalised before grouping, identities
// and statuses are de-duplicated and sorted, repeated identical
// scripts count as hits but one library, and one src yields at
// most one library (first matching rule wins).
func TestCoverageAggregation(t *testing.T) {
	src := "https://cdn.example.test/jquery-3.4.1.min.js"
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "bob", Method: " get ", Status: 201,
			URL: "https://app.example.test/dashboard", ResponseBody: script(src) + script(src)},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/dashboard", ResponseBody: script(src)},
		{IdentityLabel: "bob", Method: "GET", Status: 201,
			URL: "https://app.example.test/dashboard", ResponseBody: script(src)},
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 4 ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 201}) ||
		!reflect.DeepEqual(e.Libraries, []string{"jquery@3.4.1"}) {
		t.Fatalf("entry = %+v", e)
	}

	// A second library name appearing later in the same src
	// (e.g. in a query string) is not double-counted.
	entries = Analyze([]models.Exchange{
		page(script("https://cdn.example.test/jquery-3.4.1.min.js?also=lodash-4.17.20")),
	})
	if len(entries) != 1 || entries[0].Hits != 1 ||
		!reflect.DeepEqual(entries[0].Libraries, []string{"jquery@3.4.1"}) {
		t.Fatalf("one-library-per-src: entries = %+v", entries)
	}
}

// Threshold edges not already pinned, plus the version helpers'
// handling of malformed input (non-numeric parts count as 0).
func TestCoverageClassifyAndVersionEdges(t *testing.T) {
	cases := []struct {
		name, version, want string
		loud                bool
	}{
		{"jquery", "1.12.4", VerdictOutdatedVulnerable, true},
		{"jquery", "4.0.0", VerdictVersioned, false},
		{"bootstrap", "4.3.0", VerdictOutdatedVulnerable, true},
		{"bootstrap", "4.6.2", VerdictVersioned, false},
		{"bootstrap", "5.0.0", VerdictVersioned, false},
		{"lodash", "3.10.1", VerdictOutdatedVulnerable, true},
		{"handlebars", "3.0.8", VerdictOutdatedVulnerable, true},
		{"vue", "1.0.28", VerdictEOL, true},
		{"vue", "0.12.16", VerdictEOL, true},
		{"angularjs", "1.0.0", VerdictEOL, true},
		{"moment", "0.0.0", VerdictDeprecated, false},
		{"react", "0.14.9", VerdictVersioned, false},
		{"unknownlib", "1.0.0", VerdictVersioned, false},
	}
	for _, c := range cases {
		got, loud := classify(c.name, c.version)
		if got != c.want || loud != c.loud {
			t.Errorf("classify(%s,%s) = %s,%v want %s,%v",
				c.name, c.version, got, loud, c.want, c.loud)
		}
	}

	if compareVersion("", "") != 0 || compareVersion("3.5.0.1", "3.5.0") != 1 ||
		compareVersion("3.5", "3.5.0.1") != -1 ||
		compareVersion("x.1.0", "0.1.0") != 0 ||
		compareVersion("3.5.0", "3.5.0") != 0 {
		t.Fatal("compareVersion malformed/unequal-length handling wrong")
	}
	if majorOf("") != 0 || majorOf("x.2.3") != 0 || majorOf("10.0.0") != 10 ||
		majorOf("7") != 7 {
		t.Fatal("majorOf malformed handling wrong")
	}
}

// Detail: unknown verdicts claim no verdict (review
// 2026-12-26: the old versioned fallback fabricated an
// at-or-above-thresholds claim for a bogus verdict),
// and multiple libraries/identities are joined in stored order.
func TestCoverageDetailVariants(t *testing.T) {
	e := Entry{Template: "/dashboard", Method: "GET", Verdict: "something_new",
		Identities: []string{"alice", "bob"}, Hits: 3, Statuses: []int{200, 201},
		Libraries: []string{"jquery@3.7.1", "react@18.3.1"}}
	d := e.Detail()
	for _, want := range []string{
		"GET /dashboard", "jquery@3.7.1, react@18.3.1",
		"3 hit(s)", "alice, bob", "[200 201]", "no jslib verdict",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("Detail() = %q, missing %q", d, want)
		}
	}

	empty := Entry{Template: "/", Method: "GET", Verdict: VerdictDeprecated}.Detail()
	if !strings.Contains(empty, "deprecated") || !strings.Contains(empty, "0 hit(s)") {
		t.Errorf("empty Detail() = %q", empty)
	}
}
