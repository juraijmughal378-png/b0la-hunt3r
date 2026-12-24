package mutation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane F (2026-12-23): mutation round-2 + differ/profilediff
// correctness/perf. The recorded-Content-Type discipline
// wave 15B established for verb/content-type swaps had not
// reached formAllowed, operatorEntry or addBodyOverride:
// an underscore-spelled or duplicated recorded type was
// read as "missing"/first-wins there, so plans were built
// over a baseline that was never read unambiguously.

func lanefHeader(name, value string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Value: value, Present: true}
}

func TestLaneFFormAllowedRecordedContentType(t *testing.T) {
	body := "id=42&name=x"
	for name, headers := range map[string][]models.HeaderRecord{
		"underscore plain": {lanefHeader("Content_Type", "text/plain")},
		"duplicate": {
			lanefHeader("Content-Type", "application/x-www-form-urlencoded"),
			lanefHeader("Content-Type", "text/plain")},
		"present empty": {lanefHeader("Content-Type", "")},
		"present CRLF":  {lanefHeader("Content-Type", "application/x-www-form-urlencoded\r\nX-Evil: 1")},
	} {
		ex := models.Exchange{
			Method: "GET", URL: "https://lab.test/api/orders/42",
			RequestBody: body, RequestHeaders: headers,
		}
		if formAllowed(ex) {
			t.Errorf("%s: formAllowed=true, want fail-closed false", name)
		}
		for _, m := range Mutate(ex, "42", "99") {
			if m.Kind == KindFormBody {
				t.Errorf("%s: form swap planned over unreadable baseline: %+v", name, m)
			}
		}
	}
	// Underscore-spelled form type is the recorded type:
	// form reading is allowed and the swap plans.
	ex := models.Exchange{
		Method: "GET", URL: "https://lab.test/api/orders/42",
		RequestBody:    body,
		RequestHeaders: []models.HeaderRecord{lanefHeader("Content_Type", "application/x-www-form-urlencoded")},
	}
	if !formAllowed(ex) {
		t.Fatal("underscore form Content-Type: formAllowed=false, want true")
	}
	found := false
	for _, m := range Mutate(ex, "42", "99") {
		if m.Kind == KindFormBody {
			found = true
		}
	}
	if !found {
		t.Fatal("underscore form Content-Type: no form swap planned")
	}
}

func TestLaneFOperatorBaselineContentType(t *testing.T) {
	dup := models.Exchange{
		Method: "POST", URL: "https://lab.test/api/orders/42",
		RequestBody: `{"id":42}`,
		RequestHeaders: []models.HeaderRecord{
			lanefHeader("Content-Type", "application/json"),
			lanefHeader("Content-Type", "text/plain")},
	}
	if got := IDSwapVariantPlan(dup, "42", "99"); got != nil {
		t.Errorf("duplicate CT: IDSwapVariantPlan=%+v, want nil", got)
	}
	if got := MethodOverridePlan(dup); got != nil {
		t.Errorf("duplicate CT: MethodOverridePlan=%+v, want nil", got)
	}
	if got := HeaderProbePlan(dup, "42", "99"); got != nil {
		t.Errorf("duplicate CT: HeaderProbePlan=%+v, want nil", got)
	}
	// No recorded body: the type is irrelevant, mirroring
	// VerbSwapPlan, and header probes still plan.
	dup.RequestBody = ""
	if got := HeaderProbePlan(dup, "42", "99"); len(got) == 0 {
		t.Error("duplicate CT, no body: HeaderProbePlan empty, want probes")
	}
	// Underscore-spelled type is carried on operator
	// entries, not dropped to "".
	ex := models.Exchange{
		Method: "POST", URL: "https://lab.test/api/orders/42",
		RequestBody:    `{"id":42}`,
		RequestHeaders: []models.HeaderRecord{lanefHeader("Content_Type", "application/json")},
	}
	plan := IDSwapVariantPlan(ex, "42", "99")
	if len(plan) == 0 {
		t.Fatal("underscore JSON CT: no operator entries")
	}
	for _, e := range plan {
		if e.ContentType != "application/json" {
			t.Errorf("underscore JSON CT: entry %s ContentType=%q, want application/json",
				e.Kind, e.ContentType)
		}
	}
	// Body-override carrier follows the same reading: an
	// underscore text/plain baseline gets no JSON _method
	// entry; underscore JSON does.
	ex.RequestHeaders = []models.HeaderRecord{lanefHeader("Content_Type", "text/plain")}
	for _, e := range MethodOverridePlan(ex) {
		if e.Carrier == "json:_method" {
			t.Errorf("underscore text/plain: JSON body override planned: %+v", e)
		}
	}
	ex.RequestHeaders = []models.HeaderRecord{lanefHeader("Content_Type", "application/json")}
	found := false
	for _, e := range MethodOverridePlan(ex) {
		if e.Carrier == "json:_method" {
			found = true
		}
	}
	if !found {
		t.Error("underscore JSON CT: no json:_method override planned")
	}
}

func TestLaneFEncodedDoubleWhenSingleIsPathEscape(t *testing.T) {
	// otherID "/" is fully escaped by PathEscape, so the
	// single percent-encoding changes nothing — but the
	// double encoding (%252F) is still a distinct probe.
	// The old early return dropped both.
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/api/orders/42"}
	plan := IDSwapVariantPlan(ex, "42", "/")
	var encoded []PlanEntry
	for _, e := range plan {
		if e.Kind == KindIDSwapEncoded {
			encoded = append(encoded, e)
		}
	}
	if len(encoded) != 1 {
		t.Fatalf("encoded entries=%+v, want exactly the double-encoded one", encoded)
	}
	if !strings.Contains(encoded[0].URL, "%252F") {
		t.Errorf("encoded URL=%q, want %%252F double encoding", encoded[0].URL)
	}
}

func TestLaneFValidateErrorCannotForgeLogLines(t *testing.T) {
	e := PlanEntry{
		Kind: "x", Method: "GET", URL: "https://lab.test/a",
		SafetyClass: "safe\nFORGED LOG LINE", OracleJudge: "read",
	}
	err := ValidatePlanEntry(e)
	if err == nil {
		t.Fatal("ValidatePlanEntry accepted a forged safety class")
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("error contains a raw newline: %q", err.Error())
	}
}

func TestLaneFDedupeKeysLengthPrefixed(t *testing.T) {
	// Field-boundary shift across the old \x00 separator:
	// these two entries collided under the old planKey.
	a := PlanEntry{Kind: "k", Method: "GET", URL: "https://lab.test/a",
		Body: "x\x00application/json", ContentType: "text/plain",
		SafetyClass: SafetyDestructive, RequiresAllowWrites: true, OracleJudge: JudgeWrite}
	b := PlanEntry{Kind: "k", Method: "GET", URL: "https://lab.test/a",
		Body: "x", ContentType: "application/json\x00text/plain",
		SafetyClass: SafetyDestructive, RequiresAllowWrites: true, OracleJudge: JudgeWrite}
	if planKey(a) == planKey(b) {
		t.Error("planKey collision across a shifted field boundary")
	}
	m1 := Mutation{Kind: "k", Method: "GET", URL: "https://lab.test/a",
		Body: "x\x00X-Id=99"}
	m2 := Mutation{Kind: "k", Method: "GET", URL: "https://lab.test/a",
		Body: "x", Headers: map[string]string{"X-Id": "99"}}
	if mutationKey(m1) == mutationKey(m2) {
		t.Error("mutationKey collision across a shifted field boundary")
	}
	if planKey(a) != planKey(a) || mutationKey(m1) != mutationKey(m1) {
		t.Error("dedupe keys are not deterministic")
	}
}

func TestLaneFOverrideGateStillFindsCarriers(t *testing.T) {
	// The mayContainOverrideCarrier gate must never skip a
	// real carrier, however spelled.
	cases := []struct {
		entry PlanEntry
		want  string
	}{
		{PlanEntry{URL: "https://lab.test/a?%5fmethod=DELETE"}, "DELETE"},
		{PlanEntry{URL: "https://lab.test/a?_METHOD=put"}, "PUT"},
		{PlanEntry{URL: "https://lab.test/a", Body: `{"_method":"DELETE"}`,
			ContentType: "application/json"}, "DELETE"},
		{PlanEntry{URL: "https://lab.test/a", Body: `{"\u005fmethod":"PATCH"}`,
			ContentType: "application/json"}, "PATCH"},
		{PlanEntry{URL: "https://lab.test/a", Body: `{"\u006dethod_override":"PUT"}`,
			ContentType: "application/json"}, "PUT"},
		{PlanEntry{URL: "https://lab.test/a", Body: "a=1&method_override=DELETE",
			ContentType: "application/x-www-form-urlencoded"}, "DELETE"},
		{PlanEntry{URL: "https://lab.test/a", Body: "<request><_method>DELETE</_method></request>",
			ContentType: "application/xml"}, "\x00UNKNOWN"}, // XML shape: unknown by design
		{PlanEntry{URL: "https://lab.test/a", Body: `{"_method":{"nested":1}}`,
			ContentType: "application/json"}, "\x00UNKNOWN"}, // add() upper-cases the sentinel
		{PlanEntry{URL: "https://lab.test/a", Body: `{"_method":null,"id":42}`,
			ContentType: "application/json"}, ""},
	}
	for _, tc := range cases {
		got := embeddedOverrideVerbs(tc.entry)
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("entry %+v: verbs=%v, want none", tc.entry, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("entry %+v: verbs=%v, want [%q]", tc.entry, got, tc.want)
		}
	}
	// A large body with no carrier spelling scans clean.
	big := `{"items":[` + strings.Repeat(`{"id":42,"title":"post"},`, 2000) + `{"id":43}]}`
	e := PlanEntry{URL: "https://lab.test/a", Body: big, ContentType: "application/json"}
	if got := embeddedOverrideVerbs(e); len(got) != 0 {
		t.Errorf("large carrier-free body: verbs=%v, want none", got)
	}
}

func TestLaneFJSONIDFieldsManyFieldsCap(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"nested":{"deep":[1,2,3]},`)
	for i := 200; i >= 0; i-- {
		fmt.Fprintf(&sb, `"f%03d_id":%d,`, i, i)
	}
	sb.WriteString(`"z_id":"last"}`)
	fields := jsonIDFields(sb.String())
	if len(fields) != MaxRound2IDFields {
		t.Fatalf("fields=%d, want cap %d", len(fields), MaxRound2IDFields)
	}
	for i, f := range fields {
		want := fmt.Sprintf("f%03d_id", i)
		if f.name != want {
			t.Fatalf("fields[%d]=%q, want smallest-first %q", i, f.name, want)
		}
	}
}

func TestLaneFAppendNonOverlappingEquivalence(t *testing.T) {
	// Brute-force reference: the old overlapsAny scan.
	mk := func(spans ...[2]int) []hit {
		var out []hit
		for _, s := range spans {
			out = append(out, hit{start: s[0], end: s[1]})
		}
		return out
	}
	base := mk([2]int{0, 10}, [2]int{100, 110}, [2]int{200, 210})
	extra := mk([2]int{5, 15}, [2]int{20, 30}, [2]int{105, 115},
		[2]int{120, 130}, [2]int{195, 205}, [2]int{220, 230})
	var want []hit
	want = append(want, base...)
	for _, h := range extra {
		if !overlapsAny(h, base) {
			want = append(want, h)
		}
	}
	got := appendNonOverlapping(append([]hit(nil), base...), extra)
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%v, want %v (all got %v)", i, got[i], want[i], got)
		}
	}
}

func TestLaneFTypeFlipCapStopsWork(t *testing.T) {
	// Thousands of numeric ID occurrences: the plan is
	// still capped and correct (the loop now stops at the
	// cap instead of building an entry per occurrence).
	var sb strings.Builder
	sb.WriteString(`{"items":[`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"id":42}`)
	}
	sb.WriteString(`]}`)
	ex := models.Exchange{
		Method: "POST", URL: "https://lab.test/api/orders",
		RequestBody:    sb.String(),
		RequestHeaders: []models.HeaderRecord{lanefHeader("Content-Type", "application/json")},
	}
	plan := IDSwapVariantPlan(ex, "42", "99")
	if len(plan) == 0 || len(plan) > MaxMutations {
		t.Fatalf("plan=%d entries, want 1..%d", len(plan), MaxMutations)
	}
	for _, e := range plan {
		if err := ValidatePlanEntry(e); err != nil {
			t.Fatalf("planned entry fails validation: %v", err)
		}
	}
}

// Large recorded body with no override carrier: planning
// must not JSON-decode the body once per entry to confirm
// that (mayContainOverrideCarrier gate).
func BenchmarkLaneFRound2OperatorPlanLargeBody(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"items":[`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"id":%d,"title":"post number %d with some body text"}`, i, i)
	}
	sb.WriteString(`],"owner_id":42}`)
	ex := models.Exchange{
		Method: "POST", URL: "https://lab.test/api/orders/42",
		RequestBody:    sb.String(),
		RequestHeaders: []models.HeaderRecord{lanefHeader("Content-Type", "application/json")},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchPlanSink = Round2OperatorPlan(ex, "42", "99")
	}
}

func TestLaneFJSONOverrideTopLevelOnly(t *testing.T) {
	// Nested _method is data, not a carrier; a top-level
	// carrier after a large nested container is found.
	body := `{"items":[{"_method":"DELETE"},{"note":"}_method"}],` +
		`"owner_id":42,"_method":"PUT"}`
	e := PlanEntry{URL: "https://lab.test/a", Body: body,
		ContentType: "application/json"}
	if got := embeddedOverrideVerbs(e); len(got) != 1 || got[0] != "PUT" {
		t.Errorf("verbs=%v, want [PUT]", got)
	}
	nested := PlanEntry{URL: "https://lab.test/a",
		Body:        `{"items":[{"_method":"DELETE"}]}`,
		ContentType: "application/json"}
	if got := embeddedOverrideVerbs(nested); len(got) != 0 {
		t.Errorf("nested-only verbs=%v, want none", got)
	}
	if !jsonObjectHasKey(body, "_method") ||
		jsonObjectHasKey(nested.Body, "_method") {
		t.Error("jsonObjectHasKey top-level semantics broken")
	}
}
