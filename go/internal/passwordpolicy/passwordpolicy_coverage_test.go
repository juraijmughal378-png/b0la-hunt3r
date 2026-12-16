package passwordpolicy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// covExchange builds an exchange with explicit identity,
// method and status for aggregation/filter tests.
func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covSignupForm = `<form method="post" action="/signup">` +
	`<input type="password" name="p"></form>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	// Only 2xx responses are inventoried; 199 and 300 are
	// the nearest excluded neighbours, 201/299 included.
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://app.example.test/signup", covSignupForm))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://app.example.test/signup", covSignupForm),
		covExchange("alice", "GET", 201, "https://app.example.test/signup", covSignupForm),
		covExchange("alice", "GET", 201, "https://app.example.test/signup", covSignupForm),
	})
	by := verdicts(entries)
	e, ok := by[VerdictNoMinlength]
	if !ok || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	// Identities and statuses are deduplicated and sorted.
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if !reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
}

func TestCoverageEmptyNoFormAndMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":    {page("https://app.example.test/signup", "")},
		"no form":       {page("https://app.example.test/signup", `<p>Sign up</p>`)},
		"form no input": {page("https://app.example.test/signup", `<form action="/signup"><button>Join</button></form>`)},
		"input outside": {page("https://app.example.test/signup", `<input type="password" name="p">`)},
		"relative URL":  {page("/signup", covSignupForm)},
		"hostless URL":  {page("signup", covSignupForm)},
		"bad URL":       {page("https://exa mple.test/signup", covSignupForm)},
		"control URL":   {page("https://app.example.test/sign\x7fup", covSignupForm)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
	// Wave 14: an unclosed form still renders in a browser,
	// so it is inventoried (was a regex limitation).
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup", `<form action="/signup"><input type="password">`),
	}); len(entries) == 0 {
		t.Fatal("unclosed form not inventoried")
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	// A form wholly beyond the scan cap is not seen.
	late := strings.Repeat("x", maxBodyScan) + covSignupForm
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup", late),
	}); len(entries) != 0 {
		t.Fatalf("late form entries = %+v", entries)
	}
	// A form before the cap counts once; an identical form
	// after the cap must not add a second hit.
	body := covSignupForm + strings.Repeat("x", maxBodyScan) + covSignupForm
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup", body),
	})
	if e := verdicts(entries)[VerdictNoMinlength]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageNonPasswordInputsIgnored(t *testing.T) {
	body := `<form method="post" action="/signup">` +
		`<input type="text" name="u">` +
		`<input type="email" name="e">` +
		`<input name="notype">` +
		`<input type="" name="empty">` +
		`<input type="passwordx" name="almost">` +
		`<input type="checkbox" name="c">` +
		`<input type="password" name="p" minlength="12" autocomplete="new-password">` +
		`</form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape ||
		entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageMinlengthBoundariesAndShapes(t *testing.T) {
	cases := []struct {
		name  string
		attrs string
		want  []string // verdicts, empty means no entry
		shape string
	}{
		{"zero is weak", `minlength="0" autocomplete="new-password"`,
			[]string{VerdictWeakMinlength}, "signup:minlength=0"},
		{"seven is weak", `minlength="7" autocomplete="new-password"`,
			[]string{VerdictWeakMinlength}, "signup:minlength=7"},
		{"eight is middle", `minlength="8" autocomplete="new-password"`, nil, ""},
		{"eleven is middle", `minlength="11" autocomplete="new-password"`, nil, ""},
		{"twelve is strong", `minlength="12" autocomplete="new-password"`,
			[]string{VerdictStrongShape}, "signup:minlength=12"},
		{"unquoted minlength", `minlength=6 autocomplete="new-password"`,
			[]string{VerdictWeakMinlength}, "signup:minlength=6"},
		{"single quotes", `minlength='6' autocomplete='new-password'`,
			[]string{VerdictWeakMinlength}, "signup:minlength=6"},
		{"spaced equals", `minlength = "6" autocomplete = "new-password"`,
			[]string{VerdictWeakMinlength}, "signup:minlength=6"},
		{"pattern only, no autocomplete", `pattern=".{12,}"`,
			[]string{VerdictNoNewPasswordAutocomplete}, "signup:pattern"},
		{"pattern rescues eleven", `minlength="11" pattern=".{11,}" autocomplete="new-password"`,
			[]string{VerdictStrongShape}, "signup:minlength=11+pattern"},
		{"minlength and pattern strong", `minlength="14" pattern=".{14,}" autocomplete="new-password"`,
			[]string{VerdictStrongShape}, "signup:minlength=14+pattern"},
		{"minlength and pattern, no autocomplete", `minlength="14" pattern=".{14,}"`,
			[]string{VerdictNoNewPasswordAutocomplete}, "signup:minlength=14+pattern"},
		{"middle minlength, no autocomplete", `minlength="10"`,
			[]string{VerdictNoNewPasswordAutocomplete}, "signup:minlength=10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `<form method="post" action="/signup">` +
				`<input type="password" name="p" ` + tc.attrs + `></form>`
			entries := Analyze([]models.Exchange{
				page("https://app.example.test/signup", body),
			})
			if len(entries) != len(tc.want) {
				t.Fatalf("entries = %+v, want verdicts %v", entries, tc.want)
			}
			for i, want := range tc.want {
				if entries[i].Verdict != want {
					t.Fatalf("entries = %+v, want verdicts %v", entries, tc.want)
				}
			}
			if tc.shape != "" &&
				(len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape) {
				t.Fatalf("shapes = %v, want [%s]", entries[0].Shapes, tc.shape)
			}
			// Pattern values must never leak into shapes/detail.
			for _, e := range entries {
				if strings.Contains(e.Detail(), ".{") {
					t.Fatalf("detail leaks pattern: %s", e.Detail())
				}
			}
		})
	}
}

func TestCoverageWeakMinlengthWithPatternDualVerdict(t *testing.T) {
	// Fixed 2026-12-13 (coverage review): a weak
	// minlength is loud, and the pattern beside it no
	// longer also earns the quiet strong shape — one
	// input, one judgement.
	body := `<form method="post" action="/signup">` +
		`<input type="password" name="p" minlength="6" pattern=".{12,}" autocomplete="new-password"></form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup", body),
	})
	by := verdicts(entries)
	if len(entries) != 1 || !by[VerdictWeakMinlength].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if len(e.Shapes) != 1 || e.Shapes[0] != "signup:minlength=6+pattern" {
			t.Fatalf("shapes = %v", e.Shapes)
		}
	}
}

func TestCoverageCaseAndAutocompleteVariants(t *testing.T) {
	// Tag/attribute names and enumerated values are
	// case-insensitive; autocomplete is trimmed/lowered.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<FORM METHOD="post" ACTION="/signup">`+
				`<INPUT TYPE="PASSWORD" NAME="p" MINLENGTH="12" AUTOCOMPLETE=" New-Password "></FORM>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape {
		t.Fatalf("entries = %+v", entries)
	}
	// current-password is skipped in any case, even on a
	// signup page.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete=" CURRENT-PASSWORD "></form>`),
	})
	if len(entries) != 0 {
		t.Fatalf("current-password entries = %+v", entries)
	}
	// A wrong autocomplete value is reported as missing
	// new-password help, not treated as current-password.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" minlength="12" autocomplete="off"></form>`),
	})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictNoNewPasswordAutocomplete {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByMethod(t *testing.T) {
	// Two quiet entries differing only by method: method
	// decides the order (GET before POST).
	strong := `<form action="/signup"><input type="password" minlength="12" autocomplete="new-password"></form>`
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/signup", strong),
		covExchange("alice", "GET", 200, "https://app.example.test/signup", strong),
	})
	if len(entries) != 2 || entries[0].Method != "GET" ||
		entries[1].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	// Method is trimmed/upper-cased before grouping, so
	// " get " aggregates with "GET" instead of splitting.
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/signup", strong),
		covExchange("bob", "GET", 200, "https://app.example.test/signup", strong),
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortByVerdictTiebreak(t *testing.T) {
	// Two loud entries, same method and template: verdict
	// name decides (no_minlength before weak_minlength).
	body := `<form action="/signup">` +
		`<input type="password" name="a" autocomplete="new-password">` +
		`<input type="password" name="b" minlength="6" autocomplete="new-password">` +
		`</form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup", body),
	})
	if len(entries) != 2 ||
		entries[0].Verdict != VerdictNoMinlength ||
		entries[1].Verdict != VerdictWeakMinlength ||
		!entries[0].Loud || !entries[1].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSortLoudFirstThenTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/zeta-signup", covSignupForm),
		page("https://app.example.test/alpha-signup",
			`<form action="/alpha-signup"><input type="password" minlength="12" autocomplete="new-password"></form>`),
	})
	// Loud beats template order: the zeta loud entry leads
	// the alpha quiet entry.
	if len(entries) == 0 || !entries[0].Loud ||
		entries[0].Template != "/zeta-signup" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries[1:] {
		if e.Loud && e.Template == "/alpha-signup" {
			t.Fatalf("entries = %+v", entries)
		}
	}
}

func TestCoverageMultipleFormsShapesAggregated(t *testing.T) {
	// Two different new-password forms on one page feeding
	// the same verdict: shapes merge, sorted and unique.
	body := `<form action="/signup"><input type="password" name="a"></form>` +
		`<form action="/change-password"><input type="password" name="b"></form>` +
		`<form action="/signup"><input type="password" name="c"></form>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/account", body),
	})
	e := verdicts(entries)[VerdictNoMinlength]
	if e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"change-password:no-minlength", "signup:no-minlength"}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
}

func TestCoverageRootPageTemplate(t *testing.T) {
	// Host with no path: template is "/" and the form
	// action still classifies the form.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covSignupForm),
	})
	e := verdicts(entries)[VerdictNoMinlength]
	if e.Template != "/" || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageFormKindPhrases(t *testing.T) {
	cases := []struct {
		name     string
		pagePath string
		action   string
		inner    string
		want     string
	}{
		{"update password text", "/account", "/account/save", "Update password", "change-password"},
		{"change-password path", "/account/change-password", "/x", "", "change-password"},
		{"password reset text", "/account", "/account/save", "Password reset", "reset-password"},
		{"reset password text", "/account", "/account/save", "Reset password", "reset-password"},
		{"bare reset in action", "/account", "/reset", "", "reset-password"},
		{"bare reset in page path", "/reset/confirm", "/confirm", "", "reset-password"},
		{"bare reset text only", "/login", "/login", "Forgot it? Reset", ""},
		{"resetting is not reset", "/resetting", "/resetting", "", ""},
		{"choose password", "/welcome", "/welcome", "Choose password", "set-password"},
		{"create password", "/welcome", "/welcome", "Create password", "set-password"},
		{"new password label", "/welcome", "/welcome", "New password", "set-password"},
		{"set_password underscore", "/account/set_password", "/x", "", "set-password"},
		{"sign up text", "/welcome", "/welcome", "Sign up today", "signup"},
		{"registration text", "/welcome", "/welcome", "Registration", "signup"},
		{"create account text", "/welcome", "/welcome", "Create account", "signup"},
		{"join now text", "/welcome", "/welcome", "Join now", "signup"},
		{"register action absolute", "/welcome", "https://app.example.test/register?next=/home", "", "signup"},
		{"action query ignored", "/welcome", "/do?next=/signup", "", ""},
		{"plain login", "/login", "/login", "Sign in", ""},
		{"empty everything", "", "", "", ""},
		// Probe order: change beats signup, set beats signup.
		{"change beats signup", "/signup", "/signup", "Change password", "change-password"},
		{"set beats signup", "/signup", "/signup", "New password", "set-password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formKind(tc.pagePath, tc.action, tc.inner); got != tc.want {
				t.Fatalf("formKind(%q, %q, %q) = %q, want %q",
					tc.pagePath, tc.action, tc.inner, got, tc.want)
			}
		})
	}
}

func TestCoverageShapeOfDirect(t *testing.T) {
	cases := []struct {
		kind         string
		minlength    int
		hasMinlength bool
		hasPattern   bool
		want         string
	}{
		{"signup", 12, true, true, "signup:minlength=12+pattern"},
		{"signup", 12, true, false, "signup:minlength=12"},
		{"reset-password", 0, false, true, "reset-password:pattern"},
		{"set-password", 0, false, false, "set-password:no-minlength"},
		// minlength value is ignored without hasMinlength.
		{"signup", 99, false, false, "signup:no-minlength"},
	}
	for _, tc := range cases {
		if got := shapeOf(tc.kind, tc.minlength, tc.hasMinlength, tc.hasPattern); got != tc.want {
			t.Fatalf("shapeOf(%q, %d, %v, %v) = %q, want %q",
				tc.kind, tc.minlength, tc.hasMinlength, tc.hasPattern, got, tc.want)
		}
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                "/",
		"https://app.example.test":        "/",
		"https://app.example.test/":       "/",
		"://bad-url":                      "/",
		"https://app.example.test/signup": "/signup",
		"https://app.example.test/signup?next=/x":                                    "/signup",
		"https://app.example.test//signup//":                                         "/signup",
		"https://app.example.test/signup;jsessionid=abc123":                          "/signup",
		"https://app.example.test/;jsessionid=abc123/signup":                         "/signup",
		"https://app.example.test/;jsessionid=abc123":                                "/",
		"https://app.example.test/users/42/signup":                                   "/users/{id}/signup",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/signup": "/users/{id}/signup",
		"https://app.example.test/users/507f1f77bcf86cd799439011/signup":             "/users/{id}/signup",
		"https://app.example.test/users/507F1F77BCF86CD799439011/signup":             "/users/{id}/signup",
		// 24 chars but not hex: kept verbatim (single class,
		// so the token folder leaves it alone too).
		"https://app.example.test/users/gggggggggggggggggggggggg/signup": "/users/gggggggggggggggggggggggg/signup",
		// 23 hex chars is not an ObjectId shape.
		"https://app.example.test/users/507f1f77bcf86cd79943901/signup": "/users/{id}/signup",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageIsIDShapedDirect(t *testing.T) {
	cases := map[string]bool{
		"":                                     false,
		"0":                                    true,
		"123456":                               true,
		"12a":                                  false,
		"signup":                               false,
		"550e8400-e29b-41d4-a716-446655440000": true,
		// UUID shape is dashes-only: non-hex still counts.
		"zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz": true,
		// One dash misplaced breaks the UUID shape.
		"550e8400xe29b-41d4-a716-446655440000": false,
		"507f1f77bcf86cd799439011":             true,
		"507F1F77BCF86CD799439011":             true,
		"507f1f77bcf86cd79943901g":             false,
		"507f1f77bcf86cd79943901":              false, // 23
		"507f1f77bcf86cd7994390111":            false, // 25
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
}

func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/signup", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"signup:no-minlength"}}
	wantSub := map[string]string{
		VerdictNoMinlength:               "no minlength and no pattern",
		VerdictWeakMinlength:             "minlength under 8",
		VerdictNoNewPasswordAutocomplete: `without autocomplete="new-password"`,
		VerdictStrongShape:               "strong advertised shape",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /signup", "signup:no-minlength",
			"3 hit(s)", "alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	// Zero-value / unknown verdict falls through to the
	// strong-shape wording rather than panicking.
	if d := (Entry{}).Detail(); !strings.Contains(d, "strong advertised shape") ||
		!strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %q", d)
	}
}
