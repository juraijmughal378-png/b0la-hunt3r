package mutation

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func byKind(entries []PlanEntry, kind string) []PlanEntry {
	var out []PlanEntry
	for _, e := range entries {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestIDSwapAllLocations(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders/42?owner=42&view=full",
		RequestBody: `{"owner_id":42}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/json", Present: true},
			{Name: "X-User-Id", Value: "42", Present: true},
		},
	}
	plan := IDSwapVariantPlan(ex, "42", "99")
	all := byKind(plan, KindIDSwapAll)
	if len(all) != 1 {
		t.Fatalf("got %d all-locations entries, want 1: %+v", len(all), plan)
	}
	e := all[0]
	if e.URL != "https://lab.test/api/orders/99?owner=99&view=full" ||
		e.Body != `{"owner_id":99}` ||
		e.Headers["X-User-Id"] != "99" {
		t.Errorf("all-locations entry = %+v", e)
	}
	if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites ||
		e.OracleJudge != JudgeWrite {
		t.Errorf("POST all-locations safety = %s/%t/%s, want destructive/true/write",
			e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge)
	}
	if !strings.Contains(e.Description, "all 4 locations") {
		t.Errorf("description = %q, want location count 4", e.Description)
	}

	// One location only: no all-locations entry (Mutate owns it).
	single := models.Exchange{Method: "GET", URL: "https://lab.test/api/orders/42"}
	if got := byKind(IDSwapVariantPlan(single, "42", "99"), KindIDSwapAll); len(got) != 0 {
		t.Errorf("single location produced all-locations entry: %+v", got)
	}
	// Safe method: safe/read, ungated.
	safe := models.Exchange{Method: "GET", URL: "https://lab.test/api/orders/42?owner=42"}
	got := byKind(IDSwapVariantPlan(safe, "42", "99"), KindIDSwapAll)
	if len(got) != 1 || got[0].SafetyClass != SafetySafe ||
		got[0].RequiresAllowWrites || got[0].OracleJudge != JudgeRead {
		t.Errorf("GET all-locations = %+v, want one safe/read entry", got)
	}
}

func TestIDSwapDuplicateParam(t *testing.T) {
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/orders?id=42&view=full#frag",
	}
	dups := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapDuplicate)
	if len(dups) != 1 {
		t.Fatalf("got %d duplicate entries, want 1", len(dups))
	}
	e := dups[0]
	if e.URL != "https://lab.test/api/orders?id=42&view=full&id=99#frag" ||
		e.Carrier != "query" || !reflect.DeepEqual(e.Fields, []string{"id"}) ||
		e.SafetyClass != SafetySafe || e.OracleJudge != JudgeRead {
		t.Errorf("duplicate query entry = %+v", e)
	}

	// Already carrying the other value: nothing new to test.
	ex.URL = "https://lab.test/api/orders?id=42&id=99"
	if got := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapDuplicate); len(got) != 0 {
		t.Errorf("duplicate already present produced entry: %+v", got)
	}

	// Form body duplicate.
	form := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders",
		RequestBody: "owner_id=42&note=x",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded", Present: true},
		},
	}
	dups = byKind(IDSwapVariantPlan(form, "42", "99"), KindIDSwapDuplicate)
	if len(dups) != 1 || dups[0].Body != "owner_id=42&note=x&owner_id=99" ||
		dups[0].Carrier != "form" || dups[0].SafetyClass != SafetyDestructive ||
		!dups[0].RequiresAllowWrites {
		t.Errorf("duplicate form entries = %+v", dups)
	}
}

func TestIDSwapTypeFlip(t *testing.T) {
	ex := jsonExchange("POST", `{"id":42,"owner_id":"42","note":"user-42","other":7}`)
	flips := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapTypeFlip)
	if len(flips) != 2 {
		t.Fatalf("got %d type flips, want 2: %+v", len(flips), flips)
	}
	bodies := map[string]bool{}
	for _, e := range flips {
		bodies[e.Body] = true
		if e.Carrier != "json" || e.SafetyClass != SafetyDestructive {
			t.Errorf("type flip entry = %+v", e)
		}
	}
	// Number field as string; whole-value string field as
	// number; the embedded "user-42" is never flipped.
	if !bodies[`{"id":"99","owner_id":"42","note":"user-42","other":7}`] ||
		!bodies[`{"id":42,"owner_id":99,"note":"user-42","other":7}`] {
		t.Errorf("type flip bodies = %v", bodies)
	}

	// Non-numeric other ID: the number field still flips to
	// a string (Mutate must skip it); the string field has
	// no numeric form to flip to.
	flips = byKind(IDSwapVariantPlan(ex, "42", "obj-99"), KindIDSwapTypeFlip)
	if len(flips) != 1 || !strings.Contains(flips[0].Body, `"id":"obj-99"`) {
		t.Errorf("non-numeric other type flips = %+v", flips)
	}

	// JSON keys are never flipped.
	keys := jsonExchange("POST", `{"42":"x"}`)
	if got := byKind(IDSwapVariantPlan(keys, "42", "99"), KindIDSwapTypeFlip); len(got) != 0 {
		t.Errorf("key flipped: %+v", got)
	}
}

func TestIDSwapEncodedAndCase(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/api/orders/42"}
	enc := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapEncoded)
	if len(enc) != 2 {
		t.Fatalf("got %d encoded entries, want 2: %+v", len(enc), enc)
	}
	if enc[0].URL != "https://lab.test/api/orders/%39%39" ||
		enc[1].URL != "https://lab.test/api/orders/%2539%2539" {
		t.Errorf("encoded URLs = %q, %q", enc[0].URL, enc[1].URL)
	}
	for _, e := range enc {
		if e.Carrier != "path" || e.SafetyClass != SafetySafe {
			t.Errorf("encoded entry = %+v", e)
		}
	}
	// Numeric other ID has no case to flip.
	if got := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapCase); len(got) != 0 {
		t.Errorf("numeric ID case-flipped: %+v", got)
	}

	uuid := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/docs/550e8400-e29b-41d4-a716-446655440000",
	}
	other := "AbC123-Def"
	cased := byKind(IDSwapVariantPlan(uuid, "550e8400-e29b-41d4-a716-446655440000", other),
		KindIDSwapCase)
	if len(cased) != 1 || !strings.HasSuffix(cased[0].URL, "/aBc123-dEF") {
		t.Errorf("case-flipped entries = %+v", cased)
	}
	// IDs differing only by case: flipping would replay the
	// owner's own object, so no case entry.
	own := models.Exchange{Method: "GET", URL: "https://lab.test/api/docs/aBc123"}
	if got := byKind(IDSwapVariantPlan(own, "aBc123", "AbC123"), KindIDSwapCase); len(got) != 0 {
		t.Errorf("case-only-different IDs produced case entry: %+v", got)
	}
}

func TestIDSwapVariantGuardsAndDescriptions(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders/owner-42x?owner=owner-42x",
		RequestBody: `{"owner_id":"owner-42x"}`,
	}
	for _, tc := range [][2]string{{"", "99"}, {"42", ""}, {"42", "42"}} {
		if got := IDSwapVariantPlan(ex, tc[0], tc[1]); got != nil {
			t.Errorf("IDs %q/%q: got %+v, want nil", tc[0], tc[1], got)
		}
	}
	plan := IDSwapVariantPlan(ex, "owner-42x", "other-99y")
	if len(plan) == 0 {
		t.Fatal("expected variant entries")
	}
	if len(plan) > MaxMutations {
		t.Errorf("plan has %d entries, over cap %d", len(plan), MaxMutations)
	}
	for _, e := range plan {
		if strings.Contains(e.Description, "owner-42x") ||
			strings.Contains(e.Description, "other-99y") {
			t.Errorf("description embeds an ID: %q", e.Description)
		}
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("emitted entry fails validation: %+v: %v", e, err)
		}
	}
	// Unplannable exchanges fail closed.
	for _, bad := range []models.Exchange{
		{Method: "", URL: "https://lab.test/x"},
		{Method: "GE T", URL: "https://lab.test/x"},
		{Method: "GET", URL: ""},
		{Method: "GET", URL: "https://lab.test/x y"},
		{Method: "GET", URL: "https://lab.test/x\r\nInjected: 1"},
	} {
		if got := IDSwapVariantPlan(bad, "42", "99"); got != nil {
			t.Errorf("bad exchange %+v produced %+v", bad, got)
		}
	}
}

func TestMethodOverridePlanFromGET(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/api/orders/42?view=full#frag"}
	plan := MethodOverridePlan(ex)
	// 4 header carriers + 2 query carriers, 3 targets each;
	// no body carrier on a safe verb.
	if len(plan) != 18 {
		t.Fatalf("got %d entries, want 18: %+v", len(plan), plan)
	}
	for _, e := range plan {
		if e.Kind != KindMethodOverride || e.Method != "GET" ||
			e.OriginalMethod != "GET" {
			t.Errorf("override entry identity = %+v", e)
		}
		switch e.TargetMethod {
		case "PUT", "PATCH", "DELETE":
		default:
			t.Errorf("forbidden tunnel target: %+v", e)
		}
		// The carrier is GET; the class must still be the
		// target's: destructive, gated, write-judged.
		if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites ||
			e.OracleJudge != JudgeWrite {
			t.Errorf("GET-tunnelled write understated: %+v", e)
		}
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("emitted entry fails validation: %+v: %v", e, err)
		}
	}
	// Carrier-major order: headers first, then query.
	if plan[0].Carrier != "header:X-HTTP-Method-Override" ||
		plan[0].Headers["X-HTTP-Method-Override"] != "PUT" ||
		plan[0].TargetMethod != "PUT" {
		t.Errorf("first entry = %+v", plan[0])
	}
	query := byKind(plan, KindMethodOverride)[12]
	if query.Carrier != "query:_method" ||
		query.URL != "https://lab.test/api/orders/42?view=full&_method=PUT#frag" {
		t.Errorf("first query entry = %+v", query)
	}
}

func TestMethodOverridePlanBodyCarriers(t *testing.T) {
	// POST + JSON object: _method member inserted first.
	plan := MethodOverridePlan(jsonExchange("POST", `{"owner_id":42}`))
	var jsonEntries []PlanEntry
	for _, e := range plan {
		if e.Carrier == "json:_method" {
			jsonEntries = append(jsonEntries, e)
		}
	}
	if len(jsonEntries) != 3 {
		t.Fatalf("got %d JSON body entries, want 3 (plan %d)", len(jsonEntries), len(plan))
	}
	if jsonEntries[0].Body != `{"_method":"PUT","owner_id":42}` ||
		jsonEntries[0].Headers["Content-Type"] != "application/json; charset=utf-8" ||
		jsonEntries[0].Method != "POST" || jsonEntries[0].TargetMethod != "PUT" {
		t.Errorf("JSON body entry = %+v", jsonEntries[0])
	}
	// Empty JSON object: no stray comma.
	plan = MethodOverridePlan(jsonExchange("POST", `{ }`))
	for _, e := range plan {
		if e.Carrier == "json:_method" && e.TargetMethod == "DELETE" &&
			e.Body != `{"_method":"DELETE" }` {
			t.Errorf("empty-object body = %q", e.Body)
		}
	}
	// Existing override field: body carrier skipped.
	plan = MethodOverridePlan(jsonExchange("POST", `{"_method":"PUT","owner_id":42}`))
	for _, e := range plan {
		if e.Carrier == "json:_method" {
			t.Errorf("body carrier clobbered recorded _method: %+v", e)
		}
	}

	// POST + form body: _method field appended.
	form := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders/42",
		RequestBody: "owner_id=42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded", Present: true},
		},
	}
	var formEntries []PlanEntry
	for _, e := range MethodOverridePlan(form) {
		if e.Carrier == "form:_method" {
			formEntries = append(formEntries, e)
		}
	}
	if len(formEntries) != 3 || formEntries[2].Body != "owner_id=42&_method=DELETE" {
		t.Errorf("form body entries = %+v", formEntries)
	}
}

func TestMethodOverridePlanSkipsRecordedCarriersAndRefusals(t *testing.T) {
	ex := models.Exchange{
		Method: "POST",
		URL:    "https://lab.test/api/orders/42?_method=PUT",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-HTTP-Method-Override", Present: true}, // value redacted
		},
	}
	for _, e := range MethodOverridePlan(ex) {
		if e.Carrier == "header:X-HTTP-Method-Override" ||
			e.Carrier == "query:_method" {
			t.Errorf("recorded carrier reused: %+v", e)
		}
	}
	// Write and unknown carrier verbs fail closed.
	for _, method := range []string{"PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "PURGE", ""} {
		if got := MethodOverridePlan(models.Exchange{
			Method: method, URL: "https://lab.test/x",
		}); got != nil {
			t.Errorf("carrier %q produced %+v, want nil", method, got)
		}
	}
}

func TestHeaderProbePlan(t *testing.T) {
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/orders/42?owner=42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-User-Id", Value: "42", Present: true},
		},
	}
	plan := HeaderProbePlan(ex, "42", "99")
	identity := byKind(plan, KindHeaderIdentity)
	// X-User-Id already recorded: skipped, not clobbered.
	if len(identity) != 3 {
		t.Fatalf("got %d identity probes, want 3: %+v", len(identity), identity)
	}
	for _, e := range identity {
		for name, value := range e.Headers {
			if name == "X-User-Id" || value != "99" {
				t.Errorf("identity probe header %s=%q", name, value)
			}
		}
		if e.SafetyClass != SafetySafe || e.OracleJudge != JudgeRead ||
			e.RequiresAllowWrites {
			t.Errorf("GET identity probe safety = %+v", e)
		}
	}
	rewrite := byKind(plan, KindHeaderRewrite)
	if len(rewrite) != 2 {
		t.Fatalf("got %d rewrite probes, want 2", len(rewrite))
	}
	for _, e := range rewrite {
		for _, value := range e.Headers {
			if value != "/api/orders/99?owner=99" {
				t.Errorf("rewrite value = %q, want swapped path+query", value)
			}
		}
		// The recorded URL itself is untouched: only the
		// header names the other object.
		if e.URL != ex.URL {
			t.Errorf("rewrite probe changed URL: %q", e.URL)
		}
	}

	// Header-injection guard: an ID that cannot ride in a
	// header value produces no probes at all.
	for _, other := range []string{"99\r\nX-Evil: 1", "99\n", " 99", "99 ", "9\x009", ""} {
		if got := HeaderProbePlan(ex, "42", other); got != nil {
			t.Errorf("other ID %q produced probes: %+v", other, got)
		}
	}
	// Write method: probes are destructive/write-judged.
	ex.Method = "DELETE"
	for _, e := range HeaderProbePlan(ex, "42", "99") {
		if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites ||
			e.OracleJudge != JudgeWrite {
			t.Errorf("DELETE header probe understated: %+v", e)
		}
	}
}

func TestValidatePlanEntryGuards(t *testing.T) {
	valid := PlanEntry{
		Kind: KindHeaderIdentity, OriginalMethod: "GET", Method: "GET",
		URL:         "https://lab.test/api/orders/42",
		Headers:     map[string]string{"X-User-Id": "99"},
		SafetyClass: SafetySafe, OracleJudge: JudgeRead,
		Description: "inject X-User-Id header carrying the other ID (safe, read oracle)",
	}
	if err := ValidatePlanEntry(valid); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	mutate := func(f func(*PlanEntry)) PlanEntry {
		e := valid
		e.Headers = map[string]string{"X-User-Id": "99"}
		f(&e)
		return e
	}
	cases := map[string]PlanEntry{
		"no kind":           mutate(func(e *PlanEntry) { e.Kind = "" }),
		"trace carrier":     mutate(func(e *PlanEntry) { e.Method = "TRACE" }),
		"trace target":      mutate(func(e *PlanEntry) { e.TargetMethod = "TRACE" }),
		"control in URL":    mutate(func(e *PlanEntry) { e.URL += "\r\nX: 1" }),
		"space in URL":      mutate(func(e *PlanEntry) { e.URL += " x" }),
		"empty URL":         mutate(func(e *PlanEntry) { e.URL = "" }),
		"safe but gated":    mutate(func(e *PlanEntry) { e.RequiresAllowWrites = true }),
		"safe write judge":  mutate(func(e *PlanEntry) { e.OracleJudge = JudgeWrite }),
		"write called safe": mutate(func(e *PlanEntry) { e.Method = "DELETE" }),
		"tunnel called safe": mutate(func(e *PlanEntry) {
			e.TargetMethod = "DELETE"
		}),
		"unknown verb safe": mutate(func(e *PlanEntry) { e.Method = "PURGE" }),
		"CRLF header value": mutate(func(e *PlanEntry) {
			e.Headers["X-User-Id"] = "99\r\nX-Evil: 1"
		}),
		"edge-space value": mutate(func(e *PlanEntry) {
			e.Headers["X-User-Id"] = " 99"
		}),
		"empty header value": mutate(func(e *PlanEntry) {
			e.Headers["X-User-Id"] = ""
		}),
		"oversized value": mutate(func(e *PlanEntry) {
			e.Headers["X-User-Id"] = strings.Repeat("9", MaxPlanHeaderValueBytes+1)
		}),
		"bad header name": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"X Bad": "99"}
		}),
		"host header": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"Host": "evil.test"}
		}),
		"content-length": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"Content-Length": "0"}
		}),
		"transfer-encoding": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"Transfer-Encoding": "chunked"}
		}),
		"authorization": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"Authorization": "Bearer x"}
		}),
		"cookie": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"Cookie": "session=x"}
		}),
		"case-duplicate headers": mutate(func(e *PlanEntry) {
			e.Headers = map[string]string{"X-User-Id": "99", "x-user-id": "98"}
		}),
		"content-type disagreement": mutate(func(e *PlanEntry) {
			e.ContentType = "application/json"
			e.Headers = map[string]string{"Content-Type": "text/plain"}
		}),
		"control in description": mutate(func(e *PlanEntry) {
			e.Description = "probe\nforged log line"
		}),
	}
	for name, e := range cases {
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("%s: accepted, want rejection: %+v", name, e)
		}
	}
	// A correctly classified tunnel passes.
	tunnel := mutate(func(e *PlanEntry) {
		e.Kind = KindMethodOverride
		e.TargetMethod = "DELETE"
		e.SafetyClass = SafetyDestructive
		e.RequiresAllowWrites = true
		e.OracleJudge = JudgeWrite
		e.Headers = map[string]string{"X-HTTP-Method-Override": "DELETE"}
	})
	if err := ValidatePlanEntry(tunnel); err != nil {
		t.Errorf("valid tunnel rejected: %v", err)
	}
}

func TestGuardPlanFiltersAndDedupes(t *testing.T) {
	ex := jsonExchange("POST", `{"owner_id":42}`)
	round2 := Round2Plan(ex)
	guarded := GuardPlan(round2)
	if len(guarded) != len(round2) {
		t.Errorf("GuardPlan dropped %d of %d legitimate round 2 entries",
			len(round2)-len(guarded), len(round2))
	}
	// Duplicates and invalid entries are dropped, order kept.
	doubled := append(append([]PlanEntry{}, round2...), round2...)
	doubled = append(doubled, PlanEntry{Kind: "x", Method: "GET",
		URL: "https://lab.test/", SafetyClass: SafetyDestructive})
	if got := GuardPlan(doubled); len(got) != len(round2) {
		t.Errorf("GuardPlan(doubled+invalid) = %d entries, want %d", len(got), len(round2))
	}
	if got := GuardPlan(nil); got != nil {
		t.Errorf("GuardPlan(nil) = %+v, want nil", got)
	}
}

func TestRound2OperatorPlanDeterministicSafeFirst(t *testing.T) {
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/orders/42?owner=42",
	}
	first := Round2OperatorPlan(ex, "42", "99")
	if len(first) == 0 || len(first) > MaxRound2OperatorPlan {
		t.Fatalf("plan size %d, want 1..%d", len(first), MaxRound2OperatorPlan)
	}
	seenDestructive := false
	kinds := map[string]bool{}
	for _, e := range first {
		kinds[e.Kind] = true
		if e.SafetyClass == SafetyDestructive {
			seenDestructive = true
		}
		if seenDestructive && e.SafetyClass == SafetySafe {
			t.Errorf("safe entry after destructive entry: %+v", first)
			break
		}
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("emitted entry fails validation: %+v: %v", e, err)
		}
	}
	for _, kind := range []string{KindIDSwapAll, KindIDSwapDuplicate,
		KindIDSwapEncoded, KindMethodOverride, KindHeaderIdentity,
		KindHeaderRewrite} {
		if !kinds[kind] {
			t.Errorf("combined plan missing kind %s: %+v", kind, first)
		}
	}
	for i := 0; i < 20; i++ {
		again := Round2OperatorPlan(ex, "42", "99")
		if len(again) != len(first) {
			t.Fatalf("run %d: %d entries, want %d", i, len(again), len(first))
		}
		for j := range first {
			if planKey(again[j]) != planKey(first[j]) ||
				again[j].Description != first[j].Description {
				t.Fatalf("run %d entry %d differs:\n%+v\n%+v", i, j, again[j], first[j])
			}
		}
	}
}

func TestOperatorsNeverPanicOnHostileExchanges(t *testing.T) {
	exchanges := []models.Exchange{
		{},
		{Method: "GET", URL: "https://lab.test/" + strings.Repeat("42/", 500)},
		{Method: "POST", URL: "https://lab.test/x", RequestBody: strings.Repeat("{", 1000)},
		{Method: "POST", URL: "https://lab.test/x", RequestBody: "\x00\xff\xfe"},
		{Method: "POST", URL: "https://lab.test/x?_method", RequestBody: "a"},
		{Method: "get", URL: "://bad"},
		{Method: "POST", URL: "https://lab.test/x",
			RequestBody: `{"id":"` + strings.Repeat("42", 5000) + `"}`},
	}
	for _, ex := range exchanges {
		for _, plan := range [][]PlanEntry{
			IDSwapVariantPlan(ex, "42", "99"),
			MethodOverridePlan(ex),
			HeaderProbePlan(ex, "42", "99"),
			Round2OperatorPlan(ex, "42", "99"),
		} {
			for _, e := range plan {
				if err := ValidatePlanEntry(e); err != nil {
					t.Errorf("hostile exchange %+v emitted invalid entry %+v: %v", ex, e, err)
				}
			}
		}
	}
}
