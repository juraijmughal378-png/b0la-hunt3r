package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 15B hardening: verb/content-type swap baseline
// integrity.
//
// A swap plan is only evidence if the variable it names
// is the variable that changed, over a baseline that
// was read unambiguously. Before this wave:
//   - ContentTypeSwapPlan decoded the JSON body with a
//     map, so trailing data / a second object was
//     ignored and duplicate keys kept the last value —
//     the re-encoding could carry an ID the baseline
//     parser never bound.
//   - A recorded Content-Type that was duplicated,
//     underscore-spelled, empty or control-bearing was
//     read as "missing", so a text/plain baseline was
//     re-encoded as if JSON, and verb swaps replayed
//     the body under no content type at all.
//     "application/+json" passed as JSON on suffix alone.
//   - XML entries emitted raw control/U+FFFE bytes (no
//     XML 1.0 representation) and colliding folded
//     element names; multipart entries emitted colliding
//     folded part names, raw bidi bytes in part names,
//     and a boundary-extension loop a crafted value
//     could make quadratic.
//   - Verb swaps carrying an embedded _method tunnel
//     naming a different verb were merely reclassed
//     destructive: the stack, not the swap, would pick
//     the acting verb, so the result was unattributable.
//   - A multipart part *value* containing the text
//     name="_method" over-classed a generated
//     content-type entry destructive while its form/XML
//     siblings stayed safe.

func wave15bCTExchange(body string, headers ...models.HeaderRecord) models.Exchange {
	return models.Exchange{
		Method: "POST", URL: "https://lab.test/api/orders/42",
		RequestBody: body, RequestHeaders: headers,
	}
}

func wave15bHeader(name, value string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Value: value, Present: true}
}

func wave15bTypes(plan []PlanEntry) []string {
	var out []string
	for _, e := range plan {
		essence, _, _ := strings.Cut(e.ContentType, ";")
		out = append(out, essence)
	}
	return out
}

func TestWave15BContentTypeSwapRefusesAmbiguousJSON(t *testing.T) {
	jsonCT := wave15bHeader("Content-Type", "application/json")
	for name, body := range map[string]string{
		"trailing garbage":  `{"id":42} GARBAGE`,
		"second object":     `{"id":42}{"id":99}`,
		"duplicate ID key":  `{"id":42,"id":99}`,
		"duplicate escaped": `{"id":42,"i\u0064":99}`,
		"duplicate non-ID":  `{"id":42,"note":"a","note":"b"}`,
		"invalid UTF-8":     "{\"id\":\"a\xffb\"}",
		"double BOM":        "\ufeff\ufeff{\"id\":42}",
	} {
		if got := ContentTypeSwapPlan(wave15bCTExchange(body, jsonCT)); got != nil {
			t.Errorf("%s: got %+v, want nil", name, got)
		}
	}
	// Trailing whitespace and duplicates nested below
	// the top level do not make the ID fields ambiguous.
	for name, body := range map[string]string{
		"trailing newline": `{"id":42}` + "\n  ",
		"nested duplicate": `{"id":42,"nested":{"a":1,"a":2}}`,
		"single BOM":       "\ufeff{\"id\":42}",
		// An empty-string ID is a scalar value, unlike
		// null/bool which are not carried.
		"empty string ID": `{"id":""}`,
		"number literal":  `{"id":-0.5e+10}`,
	} {
		if got := ContentTypeSwapPlan(wave15bCTExchange(body, jsonCT)); len(got) != 3 {
			t.Errorf("%s: got %d entries, want 3", name, len(got))
		}
	}
}

func TestWave15BRecordedContentTypeAmbiguity(t *testing.T) {
	body := `{"id":42}`
	for name, headers := range map[string][]models.HeaderRecord{
		"duplicate json+plain": {
			wave15bHeader("Content-Type", "application/json"),
			wave15bHeader("Content-Type", "text/plain")},
		"duplicate identical": {
			wave15bHeader("Content-Type", "application/json"),
			wave15bHeader("content-type", "application/json")},
		"underscore plain": {wave15bHeader("Content_Type", "text/plain")},
		"present empty":    {wave15bHeader("Content-Type", "")},
		"present blank":    {wave15bHeader("Content-Type", "   ")},
		"present CRLF":     {wave15bHeader("Content-Type", "text/plain\r\nX-Evil: 1")},
		"empty subtype":    {wave15bHeader("Content-Type", "application/+json")},
		"text empty subtype": {
			wave15bHeader("Content-Type", "text/+json")},
		"jsonx":     {wave15bHeader("Content-Type", "application/jsonx")},
		"text/json": {wave15bHeader("Content-Type", "text/json")},
	} {
		if got := ContentTypeSwapPlan(wave15bCTExchange(body, headers...)); got != nil {
			t.Errorf("%s: got %+v, want nil", name, got)
		}
	}
	for name, headers := range map[string][]models.HeaderRecord{
		"underscore json": {wave15bHeader("Content_Type", "application/json")},
		"vendor +json":    {wave15bHeader("Content-Type", "application/vnd.api+json")},
		"charset":         {wave15bHeader("Content-Type", "application/json; charset=utf-8")},
		"upper case":      {wave15bHeader("Content-Type", "Application/JSON")},
	} {
		if got := ContentTypeSwapPlan(wave15bCTExchange(body, headers...)); len(got) != 3 {
			t.Errorf("%s: got %d entries, want 3", name, len(got))
		}
	}
}

func TestWave15BVerbSwapContentTypeBaseline(t *testing.T) {
	// Underscore-spelled recorded CT is carried, not
	// dropped, on write swaps.
	ex := models.Exchange{
		Method: "PUT", URL: "https://lab.test/api/orders/42",
		RequestBody:    `{"id":42}`,
		RequestHeaders: []models.HeaderRecord{wave15bHeader("Content_Type", "application/json")},
	}
	for _, e := range VerbSwapPlan(ex) {
		if !isSafeVerb(e.Method) &&
			(e.ContentType != "application/json" ||
				e.Headers["Content-Type"] != "application/json") {
			t.Errorf("write swap %s lost recorded CT: %+v", e.Method, e)
		}
	}
	// Ambiguous/unreadable recorded CT: write swaps
	// (which would replay the body under a guessed or
	// missing CT) are dropped; body-less safe swaps stay.
	for name, headers := range map[string][]models.HeaderRecord{
		"duplicate": {
			wave15bHeader("Content-Type", "application/json"),
			wave15bHeader("Content-Type", "text/plain")},
		"present empty": {wave15bHeader("Content-Type", "")},
		"present CRLF":  {wave15bHeader("Content-Type", "application/json\r\nX-Evil: 1")},
	} {
		ex.RequestHeaders = headers
		plan := VerbSwapPlan(ex)
		if len(plan) != 3 {
			t.Errorf("%s: got %d entries, want 3 safe only: %+v", name, len(plan), plan)
		}
		for _, e := range plan {
			if !isSafeVerb(e.Method) || e.Body != "" {
				t.Errorf("%s: non-safe/body entry survived: %+v", name, e)
			}
		}
		// With no recorded body the CT is irrelevant and
		// every swap still plans.
		ex.RequestBody = ""
		if plan := VerbSwapPlan(ex); len(plan) != 7 {
			t.Errorf("%s, no body: got %d entries, want 7", name, len(plan))
		}
		ex.RequestBody = `{"id":42}`
	}
}

func TestWave15BContentTypeEncodingOmissions(t *testing.T) {
	jsonCT := wave15bHeader("Content-Type", "application/json")
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name string
		body string
		want []string
	}{
		// No XML 1.0 representation: XML omitted only.
		{"xml control value", `{"id":"a\u0001b"}`, []string{form, "multipart/form-data"}},
		{"xml FFFE value", `{"id":"a\ufffeb"}`, []string{form, "multipart/form-data"}},
		{"xml FFFF value", `{"id":"a\uffffb"}`, []string{form, "multipart/form-data"}},
		// Folded element-name collision: XML omitted only.
		{"xml name collision", `{"a/b_id":1,"a_b_id":2}`, []string{form, "multipart/form-data"}},
		// Quote folds in both XML and multipart names.
		{"xml+multipart collision", `{"a\"_id":1,"a__id":2}`, []string{form}},
		// Boundary extension past the bound: multipart
		// omitted rather than rescanning quadratically.
		{"boundary extension cap",
			`{"id":"` + multipartBoundary + strings.Repeat("-x", maxBoundaryExtensions+4) + `"}`,
			[]string{form, "application/xml"}},
	}
	for _, tc := range cases {
		plan := ContentTypeSwapPlan(wave15bCTExchange(tc.body, jsonCT))
		got := wave15bTypes(plan)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: types %v, want %v (plan %+v)", tc.name, got, tc.want, plan)
		}
		for _, e := range plan {
			if err := ValidatePlanEntry(e); err != nil {
				t.Errorf("%s: emitted entry fails validation: %+v: %v", tc.name, e, err)
			}
		}
	}
	// A modest boundary collision still extends.
	plan := ContentTypeSwapPlan(wave15bCTExchange(
		`{"id":"`+multipartBoundary+`-x-x-x"}`, jsonCT))
	if len(plan) != 3 ||
		plan[2].ContentType != "multipart/form-data; boundary="+multipartBoundary+"-x-x-x-x" {
		t.Errorf("modest boundary collision: %+v", plan)
	}
	// CR rides XML as a character reference, never a
	// literal the parser would normalise to LF.
	plan = ContentTypeSwapPlan(wave15bCTExchange(`{"id":"a\rb"}`, jsonCT))
	if len(plan) != 3 || !strings.Contains(plan[1].Body, "a&#xD;b") ||
		strings.Contains(plan[1].Body, "\r") {
		t.Errorf("CR value XML entry: %+v", plan)
	}
	// Bidi bytes in a field name are folded out of the
	// multipart part name (and Fields), not carried raw.
	plan = ContentTypeSwapPlan(wave15bCTExchange("{\"\\u202e_id\":42}", jsonCT))
	if len(plan) != 3 {
		t.Fatalf("bidi field name: got %d entries, want 3", len(plan))
	}
	if strings.Contains(plan[2].Body, "\u202e") ||
		!strings.Contains(plan[2].Body, `name="__id"`) {
		t.Errorf("multipart part name carries bidi: %q", plan[2].Body)
	}
	for _, e := range plan {
		for _, f := range e.Fields {
			if strings.Contains(f, "\u202e") {
				t.Errorf("Fields carries bidi: %q", f)
			}
		}
	}
}

func TestWave15BVerbSwapEmbeddedOverrideAttribution(t *testing.T) {
	verbs := func(plan []PlanEntry) string {
		var out []string
		for _, e := range plan {
			out = append(out, e.Method)
		}
		return strings.Join(out, ",")
	}
	// Body tunnel naming PUT: only the agreeing PUT
	// write swap (plus body-less safe swaps) survives;
	// PATCH/DELETE would be unattributable.
	ex := jsonExchange("POST", `{"_method":"PUT","id":42}`)
	if got := verbs(VerbSwapPlan(ex)); got != "GET,HEAD,OPTIONS,PUT" {
		t.Errorf("body _method=PUT verbs = %s, want GET,HEAD,OPTIONS,PUT", got)
	}
	// Query tunnel naming DELETE from a GET: only the
	// agreeing DELETE swap survives, still destructive.
	ex = models.Exchange{Method: "GET",
		URL: "https://lab.test/api/orders/42?_method=DELETE"}
	plan := VerbSwapPlan(ex)
	if got := verbs(plan); got != "DELETE" {
		t.Errorf("query _method=DELETE verbs = %s, want DELETE", got)
	} else if plan[0].SafetyClass != SafetyDestructive ||
		!plan[0].RequiresAllowWrites || plan[0].OracleJudge != JudgeWrite {
		t.Errorf("agreeing tunnel misclassed: %+v", plan[0])
	}
	// Query tunnel naming the recorded verb itself:
	// every swap disagrees with it, so none plans.
	ex.URL = "https://lab.test/api/orders/42?_method=GET"
	if plan := VerbSwapPlan(ex); len(plan) != 0 {
		t.Errorf("query _method=GET: got %+v, want none", plan)
	}
	// Form body tunnel naming DELETE from a POST.
	ex = models.Exchange{
		Method: "POST", URL: "https://lab.test/api/orders/42",
		RequestBody: "_method=DELETE&id=42",
		RequestHeaders: []models.HeaderRecord{
			wave15bHeader("Content-Type", "application/x-www-form-urlencoded")},
	}
	if got := verbs(VerbSwapPlan(ex)); got != "GET,HEAD,OPTIONS,DELETE" {
		t.Errorf("form _method=DELETE verbs = %s, want GET,HEAD,OPTIONS,DELETE", got)
	}
	// Unknown-shape tunnel (multipart _method part):
	// no write swap can be shown to agree, so all drop.
	ex = models.Exchange{
		Method: "PUT", URL: "https://lab.test/api/orders/42",
		RequestBody: "--x\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--x--\r\n",
		RequestHeaders: []models.HeaderRecord{
			wave15bHeader("Content-Type", "multipart/form-data; boundary=x")},
	}
	if got := verbs(VerbSwapPlan(ex)); got != "GET,HEAD,OPTIONS" {
		t.Errorf("multipart _method verbs = %s, want GET,HEAD,OPTIONS", got)
	}
}

func TestWave15BMultipartValueIsNotOverride(t *testing.T) {
	// The ID value merely contains the text
	// name="_method": all three encodings of a GET stay
	// safe/read, multipart included.
	ex := jsonExchange("GET", `{"id":"x name=\"_method\" y"}`)
	plan := ContentTypeSwapPlan(ex)
	if len(plan) != 3 {
		t.Fatalf("got %d entries, want 3", len(plan))
	}
	for _, e := range plan {
		if e.SafetyClass != SafetySafe || e.RequiresAllowWrites ||
			e.OracleJudge != JudgeRead {
			t.Errorf("%s entry over-classed from value text: %+v", e.ContentType, e)
		}
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("emitted entry fails validation: %+v: %v", e, err)
		}
	}
	// A real disposition-named _method part is still an
	// unknown tunnel: a safe-labelled entry carrying it
	// is refused, under any quoting/spacing.
	for _, disposition := range []string{
		`Content-Disposition: form-data; name="_method"`,
		`content-disposition: form-data; name = '_method'`,
		`Content-Disposition: form-data; name=method_override`,
	} {
		e := PlanEntry{
			Kind: KindContentTypeSwap, OriginalMethod: "GET", Method: "GET",
			URL:         "https://lab.test/api/orders/42",
			Body:        "--x\r\n" + disposition + "\r\n\r\nDELETE\r\n--x--\r\n",
			ContentType: "multipart/form-data; boundary=x",
			Headers: map[string]string{
				"Content-Type": "multipart/form-data; boundary=x"},
			SafetyClass: SafetySafe, OracleJudge: JudgeRead,
			Description: "content-type swap (safe, read oracle)",
		}
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("disposition %q: safe entry accepted, want refusal", disposition)
		}
	}
}

func TestWave15BSwapPlansAlwaysValidate(t *testing.T) {
	// Hostile recordings across both planners: every
	// emitted entry validates, is unique, and the plan
	// is deterministic.
	exchanges := []models.Exchange{
		jsonExchange("POST", `{"id":"a\u0001b","a/b_id":1,"a_b_id":2}`),
		jsonExchange("GET", `{"id":"x name=\"_method\" y"}`),
		{Method: "POST", URL: "https://lab.test/x/42?_method=PUT",
			RequestBody: `{"_method":"DELETE","id":42}`,
			RequestHeaders: []models.HeaderRecord{
				wave15bHeader("Content-Type", "application/json")}},
		{Method: "PUT", URL: "https://lab.test/x/42",
			RequestBody: `{"id":42}`,
			RequestHeaders: []models.HeaderRecord{
				wave15bHeader("Content_Type", "application/json"),
				wave15bHeader("Content-Type", "text/plain")}},
	}
	for _, ex := range exchanges {
		for name, plan := range map[string][]PlanEntry{
			"verb":         VerbSwapPlan(ex),
			"content-type": ContentTypeSwapPlan(ex),
			"round2":       Round2Plan(ex),
		} {
			seen := map[string]bool{}
			for _, e := range plan {
				if err := ValidatePlanEntry(e); err != nil {
					t.Errorf("%s %s: emitted entry fails validation: %+v: %v",
						ex.Method, name, e, err)
				}
				if seen[planKey(e)] {
					t.Errorf("%s %s: duplicate entry %+v", ex.Method, name, e)
				}
				seen[planKey(e)] = true
			}
		}
	}
}
