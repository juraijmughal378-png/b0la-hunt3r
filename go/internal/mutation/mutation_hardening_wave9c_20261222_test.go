package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 9C hardening: mutation-operator safety refusals.
//
// The safety class must cover every verb that could act
// on replay — the carrier Method, the TargetMethod, and
// any method-override payload embedded in the entry's
// headers, query or body — not just the verb the entry
// claims. A DELETE carrier tunnelling GET, or a GET
// carrying _method=DELETE in its query/body or an
// override header, is a write however it is labelled.
// ValidatePlanEntry refuses entries whose class
// understates any of those, entries whose override
// carriers disagree with each other or with
// TargetMethod, non-http(s)/credentialed/backslash URLs,
// framing/credential headers under underscore spellings,
// and control/bidi bytes in any metadata field
// (Kind/Carrier/Fields/OriginalMethod/ContentType/
// Description). The operators classify embedded tunnels
// as destructive at construction instead of emitting
// them safe, and verb/content-type plans guard their
// output like the operator plans do.

func wave9cSafeEntry() PlanEntry {
	return PlanEntry{
		Kind: KindHeaderIdentity, OriginalMethod: "GET", Method: "GET",
		URL:         "https://lab.test/api/orders/42",
		Headers:     map[string]string{"X-User-Id": "99"},
		SafetyClass: SafetySafe, OracleJudge: JudgeRead,
		Description: "inject X-User-Id header carrying the other ID (safe, read oracle)",
	}
}

func TestWave9CValidateRefusesUnderstatedEffectiveVerb(t *testing.T) {
	cases := map[string]func(*PlanEntry){
		// The carrier acts if the tunnel is ignored: a
		// write carrier can never be classed safe by
		// naming a safe target.
		"DELETE carrier, GET target, safe": func(e *PlanEntry) {
			e.Method, e.TargetMethod = "DELETE", "GET"
		},
		"POST carrier, GET target, safe": func(e *PlanEntry) {
			e.Method, e.TargetMethod = "POST", "GET"
		},
		// Override payloads embedded in the entry are
		// effective verbs even with no TargetMethod.
		"override header DELETE, safe": func(e *PlanEntry) {
			e.Headers = map[string]string{"X-HTTP-Method-Override": "DELETE"}
		},
		"override header underscore spelling": func(e *PlanEntry) {
			e.Headers = map[string]string{"X_HTTP_Method_Override": "DELETE"}
		},
		"override header lower-case verb": func(e *PlanEntry) {
			e.Headers = map[string]string{"x-method-override": "delete"}
		},
		"query _method DELETE, safe": func(e *PlanEntry) {
			e.URL += "?_method=DELETE"
		},
		"query encoded _method key": func(e *PlanEntry) {
			e.URL += "?%5Fmethod=delete"
		},
		"query semicolon _method": func(e *PlanEntry) {
			e.URL += "?view=full;_method=DELETE"
		},
		"form body _method DELETE, safe": func(e *PlanEntry) {
			e.Body = "_method=DELETE&owner_id=42"
			e.ContentType = "application/x-www-form-urlencoded"
		},
		"JSON body _method DELETE, safe": func(e *PlanEntry) {
			e.Body = `{"_method":"DELETE","owner_id":42}`
			e.ContentType = "application/json"
		},
		"JSON body escaped _method key": func(e *PlanEntry) {
			e.Body = `{"\u005fmethod":"DELETE","owner_id":42}`
			e.ContentType = "application/json"
		},
		// TRACE/CONNECT tunnels are never plannable,
		// however they are classed.
		"query _method TRACE, destructive": func(e *PlanEntry) {
			e.URL += "?_method=TRACE"
			e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
				SafetyDestructive, true, JudgeWrite
		},
		// Carriers that disagree are ambiguous: the
		// stack, not the plan, would pick the verb.
		"header DELETE vs query PUT": func(e *PlanEntry) {
			e.URL += "?_method=PUT"
			e.Headers = map[string]string{"X-HTTP-Method-Override": "DELETE"}
			e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
				SafetyDestructive, true, JudgeWrite
		},
		"target PUT vs header DELETE": func(e *PlanEntry) {
			e.Kind, e.TargetMethod = KindMethodOverride, "PUT"
			e.Headers = map[string]string{"X-HTTP-Method-Override": "DELETE"}
			e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
				SafetyDestructive, true, JudgeWrite
		},
	}
	for name, mutate := range cases {
		e := wave9cSafeEntry()
		mutate(&e)
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("%s: accepted, want refusal: %+v", name, e)
		}
	}
	// The same embedded tunnel, honestly classed
	// destructive/write/gated, passes: refusal is about
	// understatement, not about the recorded shape.
	e := wave9cSafeEntry()
	e.URL += "?_method=DELETE"
	e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
		SafetyDestructive, true, JudgeWrite
	if err := ValidatePlanEntry(e); err != nil {
		t.Errorf("honestly classed embedded tunnel rejected: %v", err)
	}
	// Agreeing carriers pass.
	e.Headers = map[string]string{"X-HTTP-Method-Override": "DELETE"}
	e.Kind, e.TargetMethod = KindMethodOverride, "DELETE"
	if err := ValidatePlanEntry(e); err != nil {
		t.Errorf("agreeing override carriers rejected: %v", err)
	}
}

func TestWave9CValidateRefusesUnsafeURLsAndMetadata(t *testing.T) {
	cases := map[string]func(*PlanEntry){
		"file scheme":       func(e *PlanEntry) { e.URL = "file:///etc/passwd" },
		"javascript scheme": func(e *PlanEntry) { e.URL = "javascript:alert(1)" },
		"protocol-relative": func(e *PlanEntry) { e.URL = "//evil.test/x/42" },
		"relative path":     func(e *PlanEntry) { e.URL = "/api/orders/42" },
		"embedded credentials": func(e *PlanEntry) {
			e.URL = "https://user:pass@lab.test/api/orders/42"
		},
		"backslash authority": func(e *PlanEntry) {
			e.URL = `https:\\evil.test\api\orders\42`
		},
		"hostless https": func(e *PlanEntry) { e.URL = "https:///api/orders/42" },
		"wildcard host":  func(e *PlanEntry) { e.URL = "https://*.lab.test/x" },
		"ContentType CRLF, no header": func(e *PlanEntry) {
			e.ContentType = "text/plain\r\nX-Evil: 1"
			e.Headers = nil
		},
		"Content-Type header, empty field": func(e *PlanEntry) {
			e.Headers = map[string]string{"Content-Type": "text/plain"}
		},
		"Kind CRLF":           func(e *PlanEntry) { e.Kind = "x\r\nFORGED" },
		"Carrier CRLF":        func(e *PlanEntry) { e.Carrier = "x\r\nFORGED" },
		"Fields CRLF":         func(e *PlanEntry) { e.Fields = []string{"a\r\nFORGED"} },
		"OriginalMethod CRLF": func(e *PlanEntry) { e.OriginalMethod = "GET\r\nFORGED" },
		"OriginalMethod TRACE": func(e *PlanEntry) {
			e.OriginalMethod = "TRACE"
		},
		"lower-case carrier verb": func(e *PlanEntry) {
			e.Method = "delete"
			e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
				SafetyDestructive, true, JudgeWrite
		},
		"description bidi":  func(e *PlanEntry) { e.Description = "x\u202eFORGED" },
		"description U2028": func(e *PlanEntry) { e.Description = "x\u2028FORGED" },
		// Framing/credential headers under the underscore
		// spellings some stacks normalise to hyphens.
		"Content_Length": func(e *PlanEntry) {
			e.Headers = map[string]string{"Content_Length": "0"}
		},
		"Transfer_Encoding": func(e *PlanEntry) {
			e.Headers = map[string]string{"Transfer_Encoding": "chunked"}
		},
		"Proxy-Connection": func(e *PlanEntry) {
			e.Headers = map[string]string{"Proxy-Connection": "keep-alive"}
		},
		"Set-Cookie": func(e *PlanEntry) {
			e.Headers = map[string]string{"Set-Cookie": "session=x"}
		},
		"underscore duplicate": func(e *PlanEntry) {
			e.Headers = map[string]string{"X-User-Id": "99", "X_User_Id": "98"}
		},
		// A rewrite header naming an absolute or
		// protocol-relative URL is host confusion, not
		// the path rewrite the probe means.
		"rewrite absolute URL": func(e *PlanEntry) {
			e.Kind = KindHeaderRewrite
			e.Headers = map[string]string{"X-Original-URL": "https://evil.test/x"}
		},
		"rewrite protocol-relative": func(e *PlanEntry) {
			e.Kind = KindHeaderRewrite
			e.Headers = map[string]string{"X-Rewrite-URL": "//evil.test/x"}
		},
	}
	for name, mutate := range cases {
		e := wave9cSafeEntry()
		mutate(&e)
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("%s: accepted, want refusal: %+v", name, e)
		}
	}
	if err := ValidatePlanEntry(wave9cSafeEntry()); err != nil {
		t.Errorf("valid entry rejected: %v", err)
	}
}

func TestWave9COperatorsClassifyEmbeddedTunnelDestructive(t *testing.T) {
	// Recorded GET whose query already tunnels DELETE:
	// every operator entry carrying that URL is a write,
	// never safe/read.
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/orders/42?_method=DELETE&owner=42",
	}
	plans := map[string][]PlanEntry{
		"id-swap variants": IDSwapVariantPlan(ex, "42", "99"),
		"header probes":    HeaderProbePlan(ex, "42", "99"),
		"verb swaps":       VerbSwapPlan(ex),
	}
	for name, plan := range plans {
		if len(plan) == 0 {
			t.Errorf("%s: no entries, want classified entries", name)
		}
		for _, e := range plan {
			if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites ||
				e.OracleJudge != JudgeWrite {
				t.Errorf("%s: embedded tunnel understated: %+v", name, e)
			}
			if err := ValidatePlanEntry(e); err != nil {
				t.Errorf("%s: emitted entry fails validation: %+v: %v", name, e, err)
			}
		}
	}
	// Recorded form body tunnelling DELETE under a GET:
	// ID-swap and header-probe entries carry the body, so
	// they are destructive too.
	form := models.Exchange{
		Method:      "GET",
		URL:         "https://lab.test/api/orders/42?owner=42",
		RequestBody: "_method=DELETE&owner_id=42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded", Present: true},
		},
	}
	for _, e := range append(IDSwapVariantPlan(form, "42", "99"),
		HeaderProbePlan(form, "42", "99")...) {
		if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites {
			t.Errorf("body tunnel understated: %+v", e)
		}
	}
}

func TestWave9CMethodOverrideRecordedCarrierAgreement(t *testing.T) {
	// Recorded _method=PUT in the query: a header tunnel
	// to PUT agrees with it and may proceed; tunnels to
	// other verbs would fight the recorded carrier over
	// which verb acts, so they are refused, not emitted.
	ex := models.Exchange{
		Method: "POST",
		URL:    "https://lab.test/api/orders/42?_method=PUT",
	}
	plan := MethodOverridePlan(ex)
	if len(plan) == 0 {
		t.Fatal("expected agreeing PUT tunnels")
	}
	for _, e := range plan {
		if e.TargetMethod != "PUT" {
			t.Errorf("disagreeing tunnel emitted: %+v", e)
		}
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("emitted entry fails validation: %+v: %v", e, err)
		}
	}
	// A recorded override header under an underscore
	// spelling is still a recorded carrier: the hyphen
	// spelling must not be layered over it.
	under := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/orders/42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X_HTTP_Method_Override", Value: "DELETE", Present: true},
			{Name: "X_User_Id", Value: "42", Present: true},
		},
	}
	for _, e := range MethodOverridePlan(under) {
		if e.Carrier == "header:X-HTTP-Method-Override" {
			t.Errorf("underscore recorded carrier layered over: %+v", e)
		}
	}
	for _, e := range HeaderProbePlan(under, "42", "99") {
		if _, ok := e.Headers["X-User-Id"]; ok {
			t.Errorf("underscore recorded identity header clobbered: %+v", e)
		}
	}
}

func TestWave9CPlansRefuseUnplannableRecordings(t *testing.T) {
	// TRACE/CONNECT baselines, non-http(s) and
	// credentialed URLs, and URLs with spaces produce no
	// plan entries from any operator, verb/content-type
	// plans included (they guard their output too).
	exchanges := []models.Exchange{
		{Method: "TRACE", URL: "https://lab.test/x/42",
			RequestBody: `{"owner_id":42}`,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: "application/json", Present: true}}},
		{Method: "CONNECT", URL: "https://lab.test/x/42"},
		{Method: "GET", URL: "file:///etc/42"},
		{Method: "GET", URL: "https://user:pass@lab.test/x/42"},
		{Method: "GET", URL: "https://lab.test/x y/42"},
		{Method: "POST", URL: "https://lab.test/x\r\nInjected: 1",
			RequestBody: `{"owner_id":42}`},
	}
	for _, ex := range exchanges {
		plans := map[string][]PlanEntry{
			"verb":         VerbSwapPlan(ex),
			"content-type": ContentTypeSwapPlan(ex),
			"round2":       Round2Plan(ex),
			"id-swap":      IDSwapVariantPlan(ex, "42", "99"),
			"override":     MethodOverridePlan(ex),
			"header":       HeaderProbePlan(ex, "42", "99"),
			"combined":     Round2OperatorPlan(ex, "42", "99"),
		}
		for name, plan := range plans {
			if len(plan) != 0 {
				t.Errorf("%s %s: %s plan = %+v, want none",
					ex.Method, ex.URL, name, plan)
			}
		}
	}
	// Every entry of a legitimate round 2 plan passes
	// the guard (no coverage lost to the new refusals).
	for _, e := range Round2Plan(jsonExchange("POST", `{"owner_id":42}`)) {
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("legitimate round2 entry rejected: %+v: %v", e, err)
		}
	}
}

func TestWave9CDuplicateParamHostileNameCleaned(t *testing.T) {
	// A parameter name carrying CRLF is percent-encoded
	// in the URL and folded in Fields/Description, so
	// the entry survives without a log-forging name.
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/x?a%0d%0aFORGED=42",
	}
	plan := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapDuplicate)
	if len(plan) != 1 {
		t.Fatalf("got %d duplicate entries, want 1", len(plan))
	}
	e := plan[0]
	for _, f := range e.Fields {
		if strings.ContainsAny(f, "\r\n") {
			t.Errorf("Fields carries control bytes: %q", f)
		}
	}
	if strings.ContainsAny(e.Description, "\r\n") {
		t.Errorf("Description carries control bytes: %q", e.Description)
	}
	if err := ValidatePlanEntry(e); err != nil {
		t.Errorf("emitted entry fails validation: %+v: %v", e, err)
	}
}
