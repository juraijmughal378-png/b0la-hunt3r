package jsonpguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage-hardening tests: HTML Detail rendering, malformed
// URLs, oversized bodies, sort tie-breakers, multi-parameter
// requests, and ID-shaped template segments.

func TestCoverageDetailHTMLAndDefault(t *testing.T) {
	html := Entry{Template: "/api/feed", Method: "GET",
		Verdict: VerdictCallbackHTML, Loud: true,
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Params: []string{"callback"}}
	d := html.Detail()
	for _, want := range []string{
		"GET /api/feed", "text/html", "(callback)",
		"3 hit(s)", "alice, bob", "[200 201]",
		"signal only", "application/json with nosniff",
	} {
		if !strings.Contains(d, want) {
			t.Fatalf("HTML detail %q missing %q", d, want)
		}
	}
	// The quiet JSON verdict and any unrecognised verdict both
	// render through the default (good-shape) sentence.
	for _, verdict := range []string{VerdictCallbackJSON, "something_else", ""} {
		e := Entry{Template: "/api/widgets", Method: "POST",
			Verdict: verdict, Hits: 1, Statuses: []int{204},
			Identities: []string{"alice"}, Params: []string{"cb"}}
		if d := e.Detail(); !strings.Contains(d, "good shape") ||
			!strings.Contains(d, "POST /api/widgets") {
			t.Fatalf("verdict %q detail = %s", verdict, d)
		}
	}
	// A zero Entry must still render without panicking.
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
}

func TestCoverageMalformedAndBoundaryInputs(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("empty entries = %+v", entries)
	}
	// Unparseable URLs are skipped, not fatal, even when a
	// later exchange in the same batch is well formed.
	good := exchange("https://app.example.test/api/widgets?callback=cb1",
		"application/javascript", `cb1({"ok":true})`)
	for _, raw := range []string{
		"://bad",
		"https://exa mple.test/api?callback=cb1",
		"https://app.example.test/%zz?callback=cb1",
		"",
	} {
		bad := exchange(raw, "application/javascript", `cb1({"ok":true})`)
		entries := Analyze([]models.Exchange{bad, good})
		if len(entries) != 1 || entries[0].Hits != 1 {
			t.Fatalf("url %q entries = %+v", raw, entries)
		}
	}
	// Only 2xx responses are judged: both boundaries.
	for status, want := range map[int]int{
		199: 0, 200: 1, 204: 1, 299: 1, 300: 0, 500: 0,
	} {
		ex := exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/javascript", `cb1({"ok":true})`)
		ex.Status = status
		if entries := Analyze([]models.Exchange{ex}); len(entries) != want {
			t.Fatalf("status %d entries = %+v", status, entries)
		}
	}
	// A callback name only in the fragment or path is not a
	// query callback parameter.
	for _, raw := range []string{
		"https://app.example.test/api/widgets#callback=cb1",
		"https://app.example.test/api/callback=cb1",
		"https://app.example.test/api/widgets?Callbackx=cb1",
	} {
		ex := exchange(raw, "application/javascript", `cb1({"ok":true})`)
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("url %q entries = %+v", raw, entries)
		}
	}
}

func TestCoverageOversizedBodyTruncated(t *testing.T) {
	// Reflection at the very start still counts when the body
	// exceeds the scan cap; the tail is never inspected.
	huge := `cb1({"pad":"` + strings.Repeat("a", maxBodyScan) + `"})`
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"text/plain", huge),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
		t.Fatalf("huge reflected entries = %+v", entries)
	}
	// An oversized plain-JSON body stays the quiet shape.
	hugeJSON := `{"pad":"` + strings.Repeat("b", maxBodyScan) + `"}`
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/json", hugeJSON),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJSON ||
		entries[0].Loud {
		t.Fatalf("huge json entries = %+v", entries)
	}
}

func TestCoverageSortOrder(t *testing.T) {
	mk := func(method, path, ct, body string) models.Exchange {
		ex := exchange("https://app.example.test"+path+"?callback=cb1", ct, body)
		ex.Method = method
		return ex
	}
	js := "application/javascript"
	entries := Analyze([]models.Exchange{
		mk("POST", "/b", js, `cb1({})`),
		mk("GET", "/b", js, `cb1({})`),
		mk("GET", "/a", js, `cb1({})`),
		mk("DELETE", "/a", js, `cb1({})`),
		mk("POST", "/a", js, `cb1({})`),
		// Quiet entry sorts after every loud one even though
		// its method/template would come first alphabetically.
		mk("DELETE", "/a", "application/json", `{"ok":true}`),
	})
	type key struct{ method, template, verdict string }
	got := make([]key, 0, len(entries))
	for _, e := range entries {
		got = append(got, key{e.Method, e.Template, e.Verdict})
	}
	want := []key{
		{"DELETE", "/a", VerdictCallbackJavaScript},
		{"GET", "/a", VerdictCallbackJavaScript},
		{"GET", "/b", VerdictCallbackJavaScript},
		{"POST", "/a", VerdictCallbackJavaScript},
		{"POST", "/b", VerdictCallbackJavaScript},
		{"DELETE", "/a", VerdictCallbackJSON},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %+v, want %+v", got, want)
	}
}

func TestCoverageMultipleCallbackParams(t *testing.T) {
	// All four spellings in one request aggregate into a single
	// entry with sorted, de-duplicated parameter names; a
	// case-variant repeat of the same name adds nothing.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets"+
			"?jsonp=cb3&callback=cb1&CALLBACK=other&cb=cb2&_callback=cb4",
			"application/javascript", `cb1({"ok":true})`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if want := []string{"_callback", "callback", "cb", "jsonp"}; !reflect.DeepEqual(e.Params, want) {
		t.Fatalf("params = %v, want %v", e.Params, want)
	}
	if e.Hits != 4 {
		t.Fatalf("hits = %d, want one per distinct parameter name", e.Hits)
	}
	// Reflection by any one of the parameters marks the
	// response reflected (here only cb's value is called).
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=nope&cb=real",
			"text/plain", `real({"ok":true})`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected ||
		!reflect.DeepEqual(entries[0].Params, []string{"callback", "cb"}) {
		t.Fatalf("entries = %+v", entries)
	}
	// Parameter names are case-insensitive, and empty values
	// are recorded by name but can never reflect.
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?CALLBACK=&JsonP",
			"application/json", `{"ok":true}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJSON ||
		!reflect.DeepEqual(entries[0].Params, []string{"callback", "jsonp"}) {
		t.Fatalf("entries = %+v", entries)
	}
	// A repeated parameter judges every value for the
	// reflection check: last-wins frameworks reflect the
	// second (hardening 2026-12-19; was first-value-only).
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=first&callback=second",
			"text/plain", `second({"ok":true})`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
		t.Fatalf("second-value reflection entries = %+v", entries)
	}
}

func TestCoverageTemplateShapes(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test":                                            "/",
		"https://app.example.test/":                                           "/",
		"https://app.example.test/;jsessionid=abc":                            "/",
		"https://app.example.test/widgets;v=2/42;x=1":                         "/widgets/{id}",
		"https://app.example.test/widgets/;jsessionid=abc/list":               "/widgets/list",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000": "/users/{id}",
		"https://app.example.test/users/550E8400-E29B-41D4-A716-446655440000": "/users/{id}",
		"https://app.example.test/items/0123456789abcdef01234567":             "/items/{id}",
		"https://app.example.test/items/0123456789ABCDEF01234567":             "/items/{id}",
		"https://app.example.test/items/widgets":                              "/items/widgets",
		"://bad":                                                              "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	// Distinct UUID / ObjectId-shaped segments group into one
	// template when aggregated through Analyze.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://app.example.test/users/6ba7b810-9dad-11d1-80b4-00c04fd430c8?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://app.example.test/items/0123456789abcdef01234567?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://app.example.test/items/fedcba9876543210fedcba98?callback=cb1",
			"application/javascript", `cb1({})`),
	})
	// 3 since 2026-12-19: /users is a sensitive plural
	// route, so the sensitive verdict co-fires.
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 2 || !strings.HasSuffix(e.Template, "/{id}") {
			t.Fatalf("entry = %+v", e)
		}
	}
}

func TestCoverageIsIDShaped(t *testing.T) {
	for seg, want := range map[string]bool{
		"42":                                   true,
		"007":                                  true,
		"":                                     false,
		"42a":                                  false,
		"550e8400-e29b-41d4-a716-446655440000": true,
		// 36 chars but hyphens in the wrong places.
		"550e84000e29b-41d4-a716-446655440000": false,
		"550e8400-e29b-41d4-a716-44665544000":  false, // 35 chars
		"0123456789abcdef01234567":             true,  // 24 hex
		"0123456789ABCDEF01234567":             true,
		"0123456789abcdef0123456g":             false, // 24, non-hex tail
		"zzzzzzzzzzzzzzzzzzzzzzzz":             false, // 24, no hex at all
		"0123456789abcdef0123456":              false, // 23 hex
		"0123456789abcdef012345678":            false, // 25 hex
		"widgets":                              false,
	} {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
}

func TestCoverageAggregationDetails(t *testing.T) {
	// Method case/whitespace normalises, identities and
	// statuses de-duplicate and sort.
	a := exchange("https://app.example.test/api/widgets?callback=cb1",
		"application/javascript", `cb1({})`)
	a.Method, a.IdentityLabel, a.Status = " get ", "bob", 201
	b := exchange("https://app.example.test/api/widgets?cb=cb2",
		"Application/JavaScript; charset=utf-8", `cb2({})`)
	b.IdentityLabel, b.Status = "alice", 200
	c := exchange("https://app.example.test/api/widgets?callback=cb3",
		"application/javascript", `cb3({})`)
	c.IdentityLabel, c.Status = "bob", 201
	entries := Analyze([]models.Exchange{a, b, c})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 3 ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 201}) ||
		!reflect.DeepEqual(e.Params, []string{"callback", "cb"}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestCoverageVerdictPrecedenceAndNoShape(t *testing.T) {
	// HTML wins over a JavaScript-looking content type and
	// over reflection: one loud shape verdict per response.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"TEXT/HTML; x-javascript", `cb1({"ok":true})`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackHTML {
		t.Fatalf("entries = %+v", entries)
	}
	// No recognisable shape on a non-sensitive path: no entry.
	for _, body := range []string{"", "   ", "hello", `cb1 = {"ok":true}`, `cb1x({"ok":true})`} {
		entries = Analyze([]models.Exchange{
			exchange("https://app.example.test/api/widgets?callback=cb1",
				"text/plain", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
	// The same unshaped response on a sensitive path still
	// fires the sensitive verdict alone.
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/user_profile?callback=cb1",
			"text/plain", "hello"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackSensitive ||
		!entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// "me" only counts as a whole segment, never as a
	// hyphen/underscore sub-segment; sensitive words do.
	for path, sensitive := range map[string]bool{
		"/api/me": true, "/api/ME": true, "/api/foo-me": false,
		"/api/me-foo": false, "/api/ACCOUNT": true,
		"/api/my_account": true, "/api/accounts": true, // plural sensitive since 2026-12-19
		"/api/user2": false,
	} {
		entries = Analyze([]models.Exchange{
			exchange("https://app.example.test"+path+"?callback=cb1",
				"application/json", `{"ok":true}`),
		})
		_, found := verdicts(entries)[VerdictCallbackSensitive]
		if found != sensitive {
			t.Fatalf("path %s sensitive = %v, entries = %+v", path, found, entries)
		}
	}
}

func TestCoverageCallbackValueShapes(t *testing.T) {
	// Dotted, $-prefixed and _-prefixed callback names are
	// valid call shapes; percent-encoding is decoded first.
	for raw, body := range map[string]string{
		"https://app.example.test/api/widgets?callback=app.cb1": `app.cb1({"ok":true})`,
		"https://app.example.test/api/widgets?callback=$cb":     `$cb({"ok":true})`,
		"https://app.example.test/api/widgets?callback=_cb":     `_cb({"ok":true})`,
		"https://app.example.test/api/widgets?callback=%63b1":   `cb1({"ok":true})`,
		"https://app.example.test/api/widgets?callback=cb1":     "/**/  cb1 ({\"ok\":true})",
	} {
		entries := Analyze([]models.Exchange{
			exchange(raw, "text/plain", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
			t.Fatalf("url %q body %q entries = %+v", raw, body, entries)
		}
		if strings.Contains(entries[0].Detail(), "app.cb1") {
			t.Fatalf("detail leaks callback value: %s", entries[0].Detail())
		}
	}
	// A guard comment alone, or a call to a different name,
	// is not reflection.
	for _, body := range []string{`/**/{"ok":true}`, `other({"ok":true})`, `cb2({"ok":true})`} {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test/api/widgets?callback=cb1",
				"text/plain", body),
		})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
}
