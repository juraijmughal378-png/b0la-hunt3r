package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane D 2026-12-31, Week 5 mutation round 2 adversarial
// hardening: destructive carriers in body shapes the
// embedded-override scan did not read. bodyHasOverrideShape
// recognised only the exact lower-case <_method> element,
// and bodyOverrideValues had no YAML arm at all, so a safe
// GET/QUERY entry carrying a namespaced/attributed/upper-case
// XML tunnel, a YAML _method mapping (block or flow), or an
// XML/YAML/multipart action=delete dispatch was classed
// safe/read and passed ValidatePlanEntry — the replay engine
// would send a write ungated. Replay's carrier gates already
// judge these shapes (lane E 2026-12-30); mutation must not
// judge less. Positive controls: the same words as ordinary
// data (a note element/field naming delete) stay safe.
func TestLaneD20261231XMLYAMLCarriersGated(t *testing.T) {
	destructive := []string{
		`<request><x:_method>DELETE</x:_method></request>`,
		`<request><_method value="DELETE"/></request>`,
		`<request><_METHOD>DELETE</_METHOD></request>`,
		`<request><_method >DELETE</_method></request>`,
		`<request _method="DELETE"></request>`,
		`<request><method-override>DELETE</method-override></request>`,
		`<request><x-method>DELETE</x-method></request>`,
		"_method: DELETE\nid: 42\n",
		"{_method: DELETE, id: 42}",
		"method_override: DELETE\n",
		`<request><action>delete</action></request>`,
		`<request action="delete"></request>`,
		"action: delete\nid: 42\n",
		"{action: delete, id: 42}",
		"--b\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\ndelete\r\n--b--\r\n",
		"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n",
		// XML shapes report unknown, never the verb read
		// out of them (pinned discipline), so even a GET
		// tunnel gates fail-closed.
		`<request><_method>GET</_method></request>`,
	}
	for _, body := range destructive {
		e := PlanEntry{
			Kind: KindVerbSwap, OriginalMethod: "GET", Method: "QUERY",
			URL: "https://api.example.test/notes/42", Body: body,
			SafetyClass: SafetySafe, OracleJudge: JudgeRead,
		}
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("safe entry carrying %q passed validation", body)
		}
		// Classed honestly as destructive/write, the same
		// entry is a legitimate gated write probe.
		e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
			SafetyDestructive, true, JudgeWrite
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("destructive entry carrying %q rejected: %v", body, err)
		}
	}
	safe := []string{
		`<request><note>delete</note></request>`,
		"note: delete\nid: 42\n",
		`{"note":"delete"}`,
		"note: _method\n",
	}
	for _, body := range safe {
		e := PlanEntry{
			Kind: KindVerbSwap, OriginalMethod: "GET", Method: "QUERY",
			URL: "https://api.example.test/notes/42", Body: body,
			SafetyClass: SafetySafe, OracleJudge: JudgeRead,
		}
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("safe entry carrying ordinary data %q rejected: %v", body, err)
		}
	}
}

// A recorded POST whose XML body already tunnels DELETE:
// MethodOverridePlan must not emit PUT/PATCH tunnels that
// would ride beside the embedded DELETE (the stack picks
// the acting verb, so the result could not be attributed).
// Positive control: a plain JSON POST still plans all three
// tunnel targets.
func TestLaneD20261231MethodOverrideBesideEmbeddedXMLTunnel(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://api.example.test/notes/42",
		RequestBody: `<request><x:_method>DELETE</x:_method></request>`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/xml", Present: true},
		},
	}
	for _, e := range MethodOverridePlan(ex) {
		if e.TargetMethod != "" && e.TargetMethod != "DELETE" {
			t.Errorf("tunnel %s planned beside embedded XML DELETE: %+v",
				e.TargetMethod, e)
		}
		if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites {
			t.Errorf("entry beside embedded tunnel not gated: %+v", e)
		}
	}
	plain := models.Exchange{
		Method:      "POST",
		URL:         "https://api.example.test/notes/42",
		RequestBody: `{"id":42}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/json", Present: true},
		},
	}
	targets := map[string]bool{}
	for _, e := range MethodOverridePlan(plain) {
		targets[e.TargetMethod] = true
	}
	for _, want := range []string{"PUT", "PATCH", "DELETE"} {
		if !targets[want] {
			t.Errorf("plain POST plan missing %s tunnel: %v", want, targets)
		}
	}
}

// Content-type swap safety: a safe recorded method whose
// URL dispatches a destructive action stays destructive in
// every re-encoding, and a hostile ID value cannot forge a
// second multipart part or break out of its XML element.
// Positive control: the same swap on a clean URL is safe.
func TestLaneD20261231ContentTypeSwapSafetyAndFraming(t *testing.T) {
	mk := func(url, body string) models.Exchange {
		return models.Exchange{
			Method: "GET", URL: url, RequestBody: body,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: "application/json", Present: true},
			},
		}
	}
	for _, e := range ContentTypeSwapPlan(mk(
		"https://api.example.test/notes/42?action=delete", `{"id":42}`)) {
		if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites ||
			e.OracleJudge != JudgeWrite {
			t.Errorf("content-type entry over action=delete URL not gated: %+v", e)
		}
	}
	clean := ContentTypeSwapPlan(mk(
		"https://api.example.test/notes/42", `{"id":42}`))
	if len(clean) != 3 {
		t.Fatalf("clean content-type plan = %d entries, want 3", len(clean))
	}
	for _, e := range clean {
		if e.SafetyClass != SafetySafe || e.RequiresAllowWrites {
			t.Errorf("clean content-type entry gated: %+v", e)
		}
	}
	hostile := `{"id":"x\r\n--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE","owner_id":"</owner_id><_method>DELETE</_method>"}`
	for _, e := range ContentTypeSwapPlan(mk(
		"https://api.example.test/notes/42", hostile)) {
		if strings.HasPrefix(e.ContentType, "multipart/") {
			// The forged disposition rides inside a value
			// under a different boundary: only the two real
			// delimiter lines (plus the close) frame parts.
			boundary := strings.TrimPrefix(e.ContentType,
				"multipart/form-data; boundary=")
			if n := strings.Count(e.Body, "--"+boundary); n != 3 {
				t.Errorf("multipart body has %d delimiter lines, want 3:\n%s", n, e.Body)
			}
		}
		if e.ContentType == "application/xml" &&
			strings.Contains(e.Body, "<_method>") {
			t.Errorf("XML body carries unescaped _method element:\n%s", e.Body)
		}
		// Whatever class the hostile values earn (the
		// disposition-shaped text over-classes fail-closed),
		// the entry must never understate it.
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("hostile-ID entry understates its class: %v (%+v)", err, e)
		}
	}
}

// Verb swap with an embedded form tunnel: safe verbs that
// drop the body stay safe, QUERY (which carries it) is
// dropped on disagreement, the agreeing DELETE swap is
// kept destructive, and disagreeing write swaps are dropped.
func TestLaneD20261231VerbSwapEmbeddedTunnelAttribution(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://api.example.test/notes/42",
		RequestBody: "_method=DELETE&id=42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded", Present: true},
		},
	}
	byVerb := map[string]PlanEntry{}
	for _, e := range VerbSwapPlan(ex) {
		byVerb[e.Method] = e
	}
	for _, verb := range []string{"GET", "HEAD", "OPTIONS"} {
		e, ok := byVerb[verb]
		if !ok || e.SafetyClass != SafetySafe || e.Body != "" {
			t.Errorf("%s swap = %+v (present %v), want safe bodyless", verb, e, ok)
		}
	}
	if _, ok := byVerb["QUERY"]; ok {
		t.Errorf("QUERY swap carrying disagreeing _method=DELETE kept")
	}
	for _, verb := range []string{"PUT", "PATCH"} {
		if _, ok := byVerb[verb]; ok {
			t.Errorf("%s swap carrying _method=DELETE kept", verb)
		}
	}
	if e, ok := byVerb["DELETE"]; !ok ||
		e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites {
		t.Errorf("DELETE swap = %+v (present %v), want destructive gated", e, ok)
	}
}

// Wave 2: carrier keys under extra encoding layers and
// bracket/nested spellings. Replay folds three percent
// layers off a carrier name; mutation decoded once, so
// ?%255fmethod=DELETE (double-encoded _method) and
// _method[verb]=DELETE rode safe, and a nested JSON
// action dispatch was invisible to the top-level-only
// scan while replay's scan reads it.
// Positive controls: the same spellings naming GET, and
// an ordinary nested note, stay safe.
func TestLaneD20261231EncodedAndNestedCarriers(t *testing.T) {
	destructive := []PlanEntry{
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "GET",
			URL: "https://api.example.test/notes/42?%255fmethod=DELETE"},
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "GET",
			URL: "https://api.example.test/notes/42?_method[verb]=DELETE"},
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "GET",
			URL: "https://api.example.test/notes/42;_method[verb]=DELETE"},
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "QUERY",
			URL:  "https://api.example.test/notes/42",
			Body: `{"data":{"action":"delete"}}`},
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "QUERY",
			URL:  "https://api.example.test/notes/42",
			Body: "%255fmethod=DELETE&id=42"},
	}
	for _, e := range destructive {
		e.SafetyClass, e.OracleJudge = SafetySafe, JudgeRead
		if err := ValidatePlanEntry(e); err == nil {
			t.Errorf("safe entry %+v passed validation", e)
		}
		e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
			SafetyDestructive, true, JudgeWrite
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("destructive entry %+v rejected: %v", e, err)
		}
	}
	safe := []PlanEntry{
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "QUERY",
			URL:  "https://api.example.test/notes/42",
			Body: `{"data":{"note":"delete"}}`},
		{Kind: KindVerbSwap, OriginalMethod: "GET", Method: "GET",
			URL: "https://api.example.test/notes/42?note=%255fmethod"},
	}
	for _, e := range safe {
		e.SafetyClass, e.OracleJudge = SafetySafe, JudgeRead
		if err := ValidatePlanEntry(e); err != nil {
			t.Errorf("safe entry %+v rejected: %v", e, err)
		}
	}
}

// Shape planning: a double-encoded dot segment names a
// different object to a double-decoding stack and must
// refuse like the single-encoded spelling; a shape path
// tunnelling DELETE under a double-encoded key must not
// plan read-only. Positive control: a clean shape plans
// read-only GET/QUERY entries.
func TestLaneD20261231ShapePathEncodingTraps(t *testing.T) {
	for _, path := range []string{
		"/notes/%252e%252e/admin",
		"/notes/..;/admin",
		"/notes/%2e%2e;/admin",
	} {
		plan := PlanShapeMutations(RequestShape{
			Method: "GET", Path: path, BodyKind: BodyNone,
			Allowlisted: true,
		}, ShapePlanOptions{})
		if len(plan.Entries) != 0 {
			t.Errorf("shape path %q planned %d entries, want refusal",
				path, len(plan.Entries))
		}
	}
	plan := PlanShapeMutations(RequestShape{
		Method: "GET", Path: "/notes/42?%255fmethod=DELETE",
		BodyKind: BodyNone, Allowlisted: true,
	}, ShapePlanOptions{})
	for _, e := range plan.Entries {
		if e.Safety == ShapeReadOnly || e.AutoSafe {
			t.Errorf("double-encoded tunnel planned read-only: %+v", e)
		}
	}
	clean := PlanShapeMutations(RequestShape{
		Method: "POST", Path: "/notes/42", BodyKind: BodyJSON,
		ContentType: "application/json", Allowlisted: true,
		Fields: []string{"id"},
	}, ShapePlanOptions{})
	readOnly := 0
	for _, e := range clean.Entries {
		if e.Safety == ShapeReadOnly && e.AutoSafe {
			readOnly++
		}
	}
	if readOnly == 0 {
		t.Errorf("clean shape planned no read-only entries: %+v", clean)
	}
}

// Wave 3: a recorded query already carrying a
// double-encoded _method must not gain a second plain
// _method parameter from MethodOverridePlan — duplicate
// carriers are the ambiguity the plan exists to avoid.
// Positive control: a clean POST still plans query
// tunnels.
func TestLaneD20261231MethodOverrideQueryAlreadyCarried(t *testing.T) {
	ex := models.Exchange{
		Method: "POST",
		URL:    "https://api.example.test/notes/42?%255fmethod=DELETE",
	}
	for _, e := range MethodOverridePlan(ex) {
		if strings.Contains(e.URL, "_method=") &&
			strings.Contains(e.URL, "%255fmethod=") {
			t.Errorf("duplicate _method carriers planned: %s", e.URL)
		}
		if e.TargetMethod != "" && e.TargetMethod != "DELETE" {
			t.Errorf("tunnel %s beside recorded DELETE: %+v", e.TargetMethod, e)
		}
	}
	clean := models.Exchange{
		Method: "POST", URL: "https://api.example.test/notes/42",
	}
	found := false
	for _, e := range MethodOverridePlan(clean) {
		if e.Carrier == "query:_method" {
			found = true
		}
	}
	if !found {
		t.Errorf("clean POST lost query tunnel")
	}
}

// Wave 4 pins: verb swap over an XML tunnel body drops
// the body-carrying safe QUERY entry (unknown tunnel
// disagrees), and a hand-built entry whose override
// header disagrees with its target is refused. Positive
// control: agreeing DELETE tunnel entry validates.
func TestLaneD20261231VerbSwapXMLTunnelAndGuardDisagreement(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://api.example.test/notes/42",
		RequestBody: `<request><_method>DELETE</_method></request>`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/xml", Present: true},
		},
	}
	for _, e := range VerbSwapPlan(ex) {
		if e.Method == "QUERY" {
			t.Errorf("QUERY swap carrying XML tunnel kept: %+v", e)
		}
		if e.SafetyClass == SafetySafe && e.Body != "" {
			t.Errorf("safe verb swap carries body: %+v", e)
		}
	}
	disagree := PlanEntry{
		Kind: KindMethodOverride, OriginalMethod: "POST",
		Method: "POST", TargetMethod: "PUT",
		URL:         "https://api.example.test/notes/42",
		Headers:     map[string]string{"X-HTTP-Method-Override": "DELETE"},
		SafetyClass: SafetyDestructive, RequiresAllowWrites: true,
		OracleJudge: JudgeWrite,
	}
	if err := ValidatePlanEntry(disagree); err == nil {
		t.Errorf("disagreeing override header/target validated")
	}
	agree := disagree
	agree.TargetMethod = "DELETE"
	if err := ValidatePlanEntry(agree); err != nil {
		t.Errorf("agreeing override entry rejected: %v", err)
	}
}

// Wave 5 property sweep: every entry every planner
// emits for a spread of recorded shapes validates, safe
// entries never require writes, destructive entries
// always do, and planning is deterministic.
func TestLaneD20261231PlannerInvariantSweep(t *testing.T) {
	exchanges := []models.Exchange{
		{Method: "GET", URL: "https://api.example.test/notes/42"},
		{Method: "POST", URL: "https://api.example.test/notes/42?action=delete",
			RequestBody: `{"id":42,"owner_id":7}`,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: "application/json", Present: true}}},
		{Method: "QUERY", URL: "https://api.example.test/notes/42",
			RequestBody: "_method: DELETE\n",
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: "application/yaml", Present: true}}},
		{Method: "PUT", URL: "https://api.example.test/notes/42?%255fmethod=DELETE",
			RequestBody: `<request><action>delete</action></request>`,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: "application/xml", Present: true}}},
	}
	for _, ex := range exchanges {
		plans := [][]PlanEntry{
			Round2Plan(ex), Round2OperatorPlan(ex, "42", "99"),
			VerbSwapPlan(ex), ContentTypeSwapPlan(ex),
			MethodOverridePlan(ex), HeaderProbePlan(ex, "42", "99"),
			IDSwapVariantPlan(ex, "42", "99"),
		}
		for _, plan := range plans {
			for _, e := range plan {
				if err := ValidatePlanEntry(e); err != nil {
					t.Errorf("planned entry invalid: %v (%+v)", err, e)
				}
				if e.SafetyClass == SafetySafe && e.RequiresAllowWrites {
					t.Errorf("safe entry requires writes: %+v", e)
				}
				if e.SafetyClass == SafetyDestructive && !e.RequiresAllowWrites {
					t.Errorf("destructive entry ungated: %+v", e)
				}
			}
		}
		again := Round2OperatorPlan(ex, "42", "99")
		first := Round2OperatorPlan(ex, "42", "99")
		if len(again) != len(first) {
			t.Fatalf("nondeterministic plan size %d vs %d", len(first), len(again))
		}
		for i := range first {
			if planKey(first[i]) != planKey(again[i]) {
				t.Errorf("nondeterministic plan entry %d", i)
			}
		}
	}
}

// Wave 6: a nested action dispatch a few levels down
// still gates; ordinary nested data at the same depth
// stays safe.
func TestLaneD20261231NestedActionDepth(t *testing.T) {
	nest := func(inner string) string {
		s := inner
		for i := 0; i < 4; i++ {
			s = `{"data":` + s + `}`
		}
		return s
	}
	e := PlanEntry{
		Kind: KindVerbSwap, OriginalMethod: "GET", Method: "QUERY",
		URL:         "https://api.example.test/notes/42",
		Body:        nest(`{"action":"delete"}`),
		SafetyClass: SafetySafe, OracleJudge: JudgeRead,
	}
	if err := ValidatePlanEntry(e); err == nil {
		t.Errorf("nested action at depth 4 passed as safe")
	}
	e.Body = nest(`{"note":"delete"}`)
	if err := ValidatePlanEntry(e); err != nil {
		t.Errorf("nested note at depth 4 rejected: %v", err)
	}
}
