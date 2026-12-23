package mutation

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func shapeJSON() RequestShape {
	return RequestShape{
		Method: "POST", Path: "/api/orders/42",
		ContentType: "application/json", BodyKind: BodyJSON,
		Allowlisted: true, Fields: []string{"order_id"},
	}
}

func entryKeys(plan ShapePlan) []string {
	var keys []string
	for _, e := range plan.Entries {
		keys = append(keys, e.Kind+":"+e.Method+":"+e.ContentType)
	}
	return keys
}

func TestShapePlanJSONPostFullPlan(t *testing.T) {
	plan := PlanShapeMutations(shapeJSON(), ShapePlanOptions{})
	if len(plan.Refusals) != 0 {
		t.Fatalf("refusals = %+v, want none", plan.Refusals)
	}
	// Verb swaps: GET, QUERY (read), PUT, PATCH (state),
	// DELETE (destructive). CT swaps keep POST (state):
	// form, xml, text, multipart. Safest first, verb
	// before CT within a tier.
	want := []string{
		"shape_verb_swap:GET:",
		"shape_verb_swap:QUERY:application/json",
		"shape_verb_swap:PUT:application/json",
		"shape_verb_swap:PATCH:application/json",
		"shape_content_type_swap:POST:application/x-www-form-urlencoded",
		"shape_content_type_swap:POST:application/xml",
		"shape_content_type_swap:POST:text/plain",
		"shape_content_type_swap:POST:multipart/form-data",
		"shape_verb_swap:DELETE:",
	}
	if got := entryKeys(plan); !reflect.DeepEqual(got, want) {
		t.Errorf("plan =\n%v\nwant\n%v", got, want)
	}
	for _, e := range plan.Entries {
		if err := ValidateShapePlanEntry(e); err != nil {
			t.Errorf("entry %+v invalid: %v", e, err)
		}
		if e.Method == "POST" && e.Kind == ShapeKindVerbSwap {
			t.Errorf("recorded verb re-proposed: %+v", e)
		}
	}
}

func TestShapePlanSafetyTiersAndGates(t *testing.T) {
	plan := PlanShapeMutations(shapeJSON(), ShapePlanOptions{})
	for _, e := range plan.Entries {
		switch e.Method {
		case "GET", "QUERY":
			if e.Safety != ShapeReadOnly || !e.AutoSafe ||
				e.OperatorGate || e.RequiresCleanup ||
				e.Oracle.Kind != OracleCanaryPrivateValue {
				t.Errorf("read entry misgated: %+v", e)
			}
		case "DELETE":
			if e.Safety != ShapeDestructive || e.AutoSafe ||
				!e.OperatorGate || !e.RequiresCleanup ||
				e.Oracle.Kind != OracleStateAbsence {
				t.Errorf("DELETE entry must be destructive, gated, cleanup, never auto-safe: %+v", e)
			}
		default:
			if e.Safety != ShapeStateChanging || e.AutoSafe ||
				!e.OperatorGate || !e.RequiresCleanup ||
				e.Oracle.Kind != OracleStateChange {
				t.Errorf("state-changing entry misgated: %+v", e)
			}
		}
		if e.Oracle.ConfirmWhen == "" || e.Oracle.RejectWhen == "" {
			t.Errorf("entry without oracle binding: %+v", e)
		}
	}
}

func TestShapePlanBodyActions(t *testing.T) {
	plan := PlanShapeMutations(shapeJSON(), ShapePlanOptions{})
	byKey := map[string]ShapePlanEntry{}
	for _, e := range plan.Entries {
		byKey[e.Kind+":"+e.Method+":"+e.ContentType] = e
	}
	cases := map[string]struct {
		action string
		kind   BodyKind
	}{
		"shape_verb_swap:GET:":                                           {BodyActionDrop, BodyNone},
		"shape_verb_swap:DELETE:":                                        {BodyActionDrop, BodyNone},
		"shape_verb_swap:QUERY:application/json":                         {BodyActionPreserve, BodyJSON},
		"shape_verb_swap:PUT:application/json":                           {BodyActionPreserve, BodyJSON},
		"shape_content_type_swap:POST:text/plain":                        {BodyActionRawPreserve, BodyText},
		"shape_content_type_swap:POST:application/xml":                   {BodyActionReencodeFields, BodyXML},
		"shape_content_type_swap:POST:multipart/form-data":               {BodyActionReencodeFields, BodyMultipart},
		"shape_content_type_swap:POST:application/x-www-form-urlencoded": {BodyActionReencodeFields, BodyForm},
	}
	for key, want := range cases {
		e, ok := byKey[key]
		if !ok {
			t.Errorf("missing entry %s", key)
			continue
		}
		if e.BodyAction != want.action || e.BodyKind != want.kind {
			t.Errorf("%s body = %s/%s, want %s/%s", key, e.BodyAction, e.BodyKind, want.action, want.kind)
		}
	}
	if mp := byKey["shape_content_type_swap:POST:multipart/form-data"]; !mp.BoundarySafe {
		t.Errorf("multipart entry not boundary-safe: %+v", mp)
	}
	// Only Content-Type is ever mutated, only on CT entries.
	for _, e := range plan.Entries {
		for _, h := range e.HeaderMutations {
			if h != "Content-Type" || e.Kind != ShapeKindContentTypeSwap {
				t.Errorf("unexpected header mutation %q on %+v", h, e)
			}
		}
	}
}

func TestShapePlanQuerySensibility(t *testing.T) {
	cases := []struct {
		name  string
		shape RequestShape
		query bool
	}{
		{"GET no body no query", RequestShape{Method: "GET", Path: "/api/orders/42", BodyKind: BodyNone, Allowlisted: true}, false},
		{"GET with query string", RequestShape{Method: "GET", Path: "/api/search?owner=42", BodyKind: BodyNone, Allowlisted: true}, true},
		{"POST with body", shapeJSON(), true},
		{"recorded QUERY", RequestShape{Method: "QUERY", Path: "/api/search", ContentType: "application/json", BodyKind: BodyJSON, Allowlisted: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			found := false
			for _, e := range PlanShapeMutations(tc.shape, ShapePlanOptions{}).Entries {
				if e.Kind == ShapeKindVerbSwap && e.Method == "QUERY" {
					found = true
					if e.Safety != ShapeReadOnly || !e.AutoSafe {
						t.Errorf("QUERY must be read-only/auto-safe: %+v", e)
					}
				}
			}
			if found != tc.query {
				t.Errorf("QUERY planned = %v, want %v", found, tc.query)
			}
		})
	}
}

func TestShapePlanRefusals(t *testing.T) {
	base := shapeJSON()
	cases := []struct {
		name   string
		mutate func(*RequestShape)
		code   string
	}{
		{"not allowlisted", func(s *RequestShape) { s.Allowlisted = false }, "not_allowlisted"},
		{"TRACE", func(s *RequestShape) { s.Method = "TRACE" }, "unplannable_method"},
		{"CONNECT", func(s *RequestShape) { s.Method = "CONNECT" }, "unplannable_method"},
		{"method with space", func(s *RequestShape) { s.Method = "PO ST" }, "unplannable_method"},
		{"absolute URL path", func(s *RequestShape) { s.Path = "https://evil.example/x" }, "unplannable_path"},
		{"protocol-relative path", func(s *RequestShape) { s.Path = "//evil.example/x" }, "unplannable_path"},
		{"dot segment", func(s *RequestShape) { s.Path = "/api/../admin" }, "unplannable_path"},
		{"encoded dot segment", func(s *RequestShape) { s.Path = "/api/%2e%2e/admin" }, "unplannable_path"},
		{"fragment", func(s *RequestShape) { s.Path = "/api/orders/42#x" }, "unplannable_path"},
		{"backslash", func(s *RequestShape) { s.Path = `/api\orders\42` }, "unplannable_path"},
		{"unknown body kind", func(s *RequestShape) { s.BodyKind = "protobuf" }, "unknown_body_kind"},
		{"ct/kind mismatch", func(s *RequestShape) { s.ContentType = "text/plain" }, "content_type_body_mismatch"},
		{"missing ct with body", func(s *RequestShape) { s.ContentType = "" }, "content_type_body_mismatch"},
		{"ct without body", func(s *RequestShape) { s.BodyKind = BodyNone }, "content_type_body_mismatch"},
		{"unmodelled ct", func(s *RequestShape) { s.ContentType = "application/octet-stream" }, "content_type_body_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shape := base
			tc.mutate(&shape)
			plan := PlanShapeMutations(shape, ShapePlanOptions{})
			if len(plan.Entries) != 0 {
				t.Errorf("entries = %+v, want none", plan.Entries)
			}
			found := false
			for _, r := range plan.Refusals {
				if r.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Errorf("refusals = %+v, want code %s", plan.Refusals, tc.code)
			}
		})
	}
}

func TestShapePlanAuthHeaderRefusal(t *testing.T) {
	plan := PlanShapeMutations(shapeJSON(), ShapePlanOptions{
		RequestedHeaderMutations: []string{
			"Authorization", "cookie", "X_Api_Key", "Host",
			"Content-Length", "X-Custom-Probe",
		},
	})
	codes := map[string]int{}
	for _, r := range plan.Refusals {
		codes[r.Code]++
	}
	// Authorization/Cookie/Host/Content-Length are in the
	// forbidden set; X_Api_Key and X-Custom-Probe are
	// refused under the general no-header-mutation rule.
	if codes["auth_header_mutation_refused"] != 4 ||
		codes["header_mutation_refused"] != 2 {
		t.Errorf("refusal codes = %v, want 4 auth + 2 general (%+v)", codes, plan.Refusals)
	}
	for _, e := range plan.Entries {
		for _, h := range e.HeaderMutations {
			if authOrFramingHeader(h) {
				t.Errorf("entry mutates forbidden header %q", h)
			}
		}
	}
	// Refusal is reported even when the shape itself is refused.
	shape := shapeJSON()
	shape.Allowlisted = false
	plan = PlanShapeMutations(shape, ShapePlanOptions{
		RequestedHeaderMutations: []string{"Authorization"},
	})
	if len(plan.Entries) != 0 || len(plan.Refusals) != 2 {
		t.Errorf("non-allowlisted + auth request: %+v", plan)
	}
}

func TestShapePlanCapKeepsSafest(t *testing.T) {
	plan := PlanShapeMutations(shapeJSON(), ShapePlanOptions{MaxEntries: 3})
	if len(plan.Entries) != 3 {
		t.Fatalf("capped plan = %d entries, want 3", len(plan.Entries))
	}
	for _, e := range plan.Entries {
		if e.Safety == ShapeDestructive {
			t.Errorf("cap kept a destructive entry over safer ones: %+v", plan.Entries)
		}
	}
	found := false
	for _, r := range plan.Refusals {
		if r.Code == "plan_capped" {
			found = true
		}
	}
	if !found {
		t.Errorf("no plan_capped refusal: %+v", plan.Refusals)
	}
	// Oversized cap clamps to the hard maximum, never errors.
	plan = PlanShapeMutations(shapeJSON(), ShapePlanOptions{MaxEntries: 10000})
	if len(plan.Entries) > MaxShapePlanCap {
		t.Errorf("plan exceeds hard cap: %d", len(plan.Entries))
	}
}

func TestShapePlanOmitDestructiveAndDeterminism(t *testing.T) {
	plan := PlanShapeMutations(shapeJSON(), ShapePlanOptions{OmitDestructive: true})
	for _, e := range plan.Entries {
		if e.Safety == ShapeDestructive || e.Method == "DELETE" {
			t.Errorf("destructive entry survived OmitDestructive: %+v", e)
		}
	}
	a := PlanShapeMutations(shapeJSON(), ShapePlanOptions{})
	b := PlanShapeMutations(shapeJSON(), ShapePlanOptions{})
	if !reflect.DeepEqual(a, b) {
		t.Errorf("plan not deterministic:\n%+v\n%+v", a, b)
	}
	// No duplicates under the dedupe key.
	seen := map[string]bool{}
	for _, e := range a.Entries {
		key := strings.Join([]string{e.Kind, e.Method, e.ContentType, string(e.BodyKind)}, "\x00")
		if seen[key] {
			t.Errorf("duplicate entry %s", key)
		}
		seen[key] = true
	}
}

func TestShapePlanContentTypeVariantsPerBodyKind(t *testing.T) {
	cases := []struct {
		name  string
		shape RequestShape
		want  []string // CT essences planned, in plan order
	}{
		{"form original", RequestShape{Method: "POST", Path: "/api/orders/42",
			ContentType: "application/x-www-form-urlencoded", BodyKind: BodyForm,
			Allowlisted: true, Fields: []string{"order_id"}},
			[]string{"application/json", "application/xml", "text/plain", "multipart/form-data"}},
		{"xml original with charset", RequestShape{Method: "PUT", Path: "/api/orders/42",
			ContentType: "application/xml; charset=utf-8", BodyKind: BodyXML,
			Allowlisted: true, Fields: []string{"order_id"}},
			[]string{"application/json", "application/x-www-form-urlencoded", "text/plain", "multipart/form-data"}},
		{"vendor json original", RequestShape{Method: "PATCH", Path: "/api/orders/42",
			ContentType: "application/vnd.api+json", BodyKind: BodyJSON,
			Allowlisted: true, Fields: []string{"order_id"}},
			// Vendor essence -> plain application/json is
			// itself a parser-binding variant, so it plans.
			[]string{"application/json", "application/x-www-form-urlencoded", "application/xml", "text/plain", "multipart/form-data"}},
		{"text original without fields plans no structured target", RequestShape{Method: "POST", Path: "/api/notes/42",
			ContentType: "text/plain", BodyKind: BodyText, Allowlisted: true},
			nil},
		{"text original with fields", RequestShape{Method: "POST", Path: "/api/notes/42",
			ContentType: "text/plain", BodyKind: BodyText,
			Allowlisted: true, Fields: []string{"note_id"}},
			[]string{"application/json", "application/x-www-form-urlencoded", "application/xml", "multipart/form-data"}},
		{"multipart original", RequestShape{Method: "POST", Path: "/api/upload/42",
			ContentType: "multipart/form-data; boundary=abc", BodyKind: BodyMultipart,
			Allowlisted: true, Fields: []string{"file_id"}},
			[]string{"application/json", "application/x-www-form-urlencoded", "application/xml", "text/plain"}},
		{"no body plans no CT swap", RequestShape{Method: "GET", Path: "/api/orders/42",
			BodyKind: BodyNone, Allowlisted: true}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, e := range PlanShapeMutations(tc.shape, ShapePlanOptions{}).Entries {
				if e.Kind == ShapeKindContentTypeSwap {
					got = append(got, e.ContentType)
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("CT targets = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestShapePlanRecordedDeleteIsDestructiveTier(t *testing.T) {
	shape := RequestShape{Method: "DELETE", Path: "/api/orders/42",
		ContentType: "application/json", BodyKind: BodyJSON, Allowlisted: true}
	plan := PlanShapeMutations(shape, ShapePlanOptions{})
	for _, e := range plan.Entries {
		if e.Kind == ShapeKindContentTypeSwap {
			if e.Safety != ShapeDestructive || e.AutoSafe ||
				!e.OperatorGate || !e.RequiresCleanup ||
				e.Oracle.Kind != OracleStateAbsence {
				t.Errorf("CT swap on recorded DELETE misgated: %+v", e)
			}
		}
		if e.Kind == ShapeKindVerbSwap && e.Method == "DELETE" {
			t.Errorf("recorded DELETE re-proposed: %+v", e)
		}
	}
	plan = PlanShapeMutations(shape, ShapePlanOptions{OmitDestructive: true})
	for _, e := range plan.Entries {
		if e.Safety == ShapeDestructive {
			t.Errorf("destructive entry survived OmitDestructive: %+v", e)
		}
	}
}

func TestValidateShapePlanEntryRefusesUnderstatement(t *testing.T) {
	good := PlanShapeMutations(shapeJSON(), ShapePlanOptions{}).Entries
	var del ShapePlanEntry
	for _, e := range good {
		if e.Method == "DELETE" {
			del = e
		}
	}
	cases := []struct {
		name   string
		mutate func(*ShapePlanEntry)
	}{
		{"DELETE claimed read-only", func(e *ShapePlanEntry) { e.Safety = ShapeReadOnly }},
		{"DELETE auto-safe", func(e *ShapePlanEntry) { e.AutoSafe = true }},
		{"DELETE ungated", func(e *ShapePlanEntry) { e.OperatorGate = false }},
		{"DELETE no cleanup", func(e *ShapePlanEntry) { e.RequiresCleanup = false }},
		{"DELETE read oracle", func(e *ShapePlanEntry) { e.Oracle.Kind = OracleCanaryPrivateValue }},
		{"auth header mutation", func(e *ShapePlanEntry) { e.HeaderMutations = []string{"Authorization"} }},
		{"cookie header mutation", func(e *ShapePlanEntry) { e.HeaderMutations = []string{"Cookie"} }},
		{"verb swap mutating CT", func(e *ShapePlanEntry) { e.HeaderMutations = []string{"Content-Type"} }},
		{"TRACE method", func(e *ShapePlanEntry) { e.Method = "TRACE" }},
		{"absolute URL path", func(e *ShapePlanEntry) { e.Path = "https://evil.example/x" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := del
			tc.mutate(&e)
			if err := ValidateShapePlanEntry(e); err == nil {
				t.Errorf("understated entry accepted: %+v", e)
			}
		})
	}
	if err := ValidateShapePlanEntry(del); err != nil {
		t.Errorf("genuine DELETE entry rejected: %v", err)
	}
}

// Existing ID-location mutations must be untouched by
// this layer: Mutate still plans its round 1 swaps.
func TestShapePlanDoesNotDisturbRound1(t *testing.T) {
	ex := fuzzExchange("GET", "https://lab.example/api/orders/42", "", "", "")
	if ms := Mutate(ex, "42", "43"); len(ms) == 0 {
		t.Errorf("round 1 Mutate returned nothing for a path ID")
	}
}

func FuzzPlanShapeMutations(f *testing.F) {
	f.Add("POST", "/api/orders/42", "application/json", "json", true)
	f.Add("GET", "/api/search?q=1", "", "none", true)
	f.Add("DELETE", "//evil.example/x", "text/plain", "text", false)
	f.Add("TRACE", "/api/../admin", "", "none", true)
	f.Fuzz(func(t *testing.T, method, path, contentType, bodyKind string, allowlisted bool) {
		if len(method) > 64 || len(path) > 512 ||
			len(contentType) > 256 || len(bodyKind) > 64 {
			return
		}
		shape := RequestShape{
			Method: method, Path: path, ContentType: contentType,
			BodyKind: BodyKind(bodyKind), Allowlisted: allowlisted,
			Fields: []string{"order_id"},
		}
		plan := PlanShapeMutations(shape, ShapePlanOptions{
			RequestedHeaderMutations: []string{"Authorization", "Cookie"},
		})
		if !allowlisted && len(plan.Entries) != 0 {
			t.Fatalf("non-allowlisted shape planned entries: %+v", plan.Entries)
		}
		if len(plan.Entries) > MaxShapePlanCap {
			t.Fatalf("plan exceeds hard cap: %d", len(plan.Entries))
		}
		seen := map[string]bool{}
		for _, e := range plan.Entries {
			if err := ValidateShapePlanEntry(e); err != nil {
				t.Fatalf("planned entry invalid: %v (%+v)", err, e)
			}
			if e.Method == "DELETE" && (e.AutoSafe || !e.OperatorGate || !e.RequiresCleanup) {
				t.Fatalf("DELETE entry not gated: %+v", e)
			}
			for _, h := range e.HeaderMutations {
				if authOrFramingHeader(h) {
					t.Fatalf("entry mutates forbidden header %q", h)
				}
			}
			key := e.Kind + "\x00" + e.Method + "\x00" + e.ContentType + "\x00" + string(e.BodyKind)
			if seen[key] {
				t.Fatalf("duplicate entry %q", key)
			}
			seen[key] = true
		}
		again := PlanShapeMutations(shape, ShapePlanOptions{
			RequestedHeaderMutations: []string{"Authorization", "Cookie"},
		})
		if !reflect.DeepEqual(plan, again) {
			t.Fatalf("plan not deterministic for %+v", shape)
		}
	})
}

// Exchange-level QUERY (OWASP WSTG APIT-02): safe and
// read-judged, but body-carrying — the entry must carry
// the recorded body and content type, and must be
// refused when a recorded body has no usable
// content type to carry it under.
func TestVerbSwapPlanQueryCarriesBody(t *testing.T) {
	plan := VerbSwapPlan(jsonExchange("POST", `{"owner_id":42}`))
	var query *PlanEntry
	for i := range plan {
		if plan[i].Method == "QUERY" {
			query = &plan[i]
		}
	}
	if query == nil {
		t.Fatalf("no QUERY entry in verb swap plan: %+v", plan)
	}
	if query.Body != `{"owner_id":42}` ||
		query.ContentType != "application/json; charset=utf-8" ||
		query.Headers["Content-Type"] != query.ContentType ||
		query.SafetyClass != SafetySafe || query.RequiresAllowWrites ||
		query.OracleJudge != JudgeRead {
		t.Errorf("QUERY entry must carry body+CT, safe/read, ungated: %+v", *query)
	}
	if err := ValidatePlanEntry(*query); err != nil {
		t.Errorf("QUERY entry fails validation: %v", err)
	}
	// Round2Plan (CLI 197's source) includes it, signature
	// unchanged.
	found := false
	for _, e := range Round2Plan(jsonExchange("POST", `{"owner_id":42}`)) {
		if e.Kind == KindVerbSwap && e.Method == "QUERY" {
			found = true
		}
	}
	if !found {
		t.Errorf("Round2Plan lacks QUERY verb swap")
	}
	// Recorded QUERY is not re-proposed, and its
	// content-type swaps are safe/read-judged.
	for _, e := range VerbSwapPlan(jsonExchange("QUERY", `{"owner_id":42}`)) {
		if e.Method == "QUERY" {
			t.Errorf("recorded QUERY re-proposed: %+v", e)
		}
	}
	for _, e := range ContentTypeSwapPlan(jsonExchange("QUERY", `{"owner_id":42}`)) {
		if e.SafetyClass != SafetySafe || e.RequiresAllowWrites ||
			e.OracleJudge != JudgeRead {
			t.Errorf("CT swap on recorded QUERY must be safe/read: %+v", e)
		}
	}
}

func TestVerbSwapPlanQueryRefusedWithoutUsableContentType(t *testing.T) {
	body := `{"owner_id":42}`
	cases := map[string][]models.HeaderRecord{
		"absent": nil,
		"empty":  {{Name: "Content-Type", Value: "", Present: true}},
		"duplicate": {{Name: "Content-Type", Value: "application/json", Present: true},
			{Name: "Content-Type", Value: "text/plain", Present: true}},
		"CRLF": {{Name: "Content-Type", Value: "application/json\r\nX-Evil: 1", Present: true}},
	}
	for name, headers := range cases {
		ex := models.Exchange{
			Method: "POST", URL: "https://lab.test/api/orders/42",
			RequestBody: body, RequestHeaders: headers,
		}
		for _, e := range VerbSwapPlan(ex) {
			if e.Method == "QUERY" {
				t.Errorf("%s CT: QUERY entry planned over unusable CT: %+v", name, e)
			}
		}
		// Body-less recorded request: QUERY still plans,
		// carrying nothing.
		ex.RequestBody = ""
		found := false
		for _, e := range VerbSwapPlan(ex) {
			if e.Method == "QUERY" && e.Body == "" && e.ContentType == "" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s CT, no body: QUERY entry missing", name)
		}
	}
	// A QUERY entry carrying an embedded _method tunnel
	// naming another verb is dropped for attribution,
	// like every other verb swap.
	ex := jsonExchange("POST", `{"_method":"DELETE","owner_id":42}`)
	for _, e := range VerbSwapPlan(ex) {
		if e.Method == "QUERY" {
			t.Errorf("QUERY carrying _method=DELETE planned: %+v", e)
		}
	}
}

func TestShapePlanRefusalsDoNotEchoSecrets(t *testing.T) {
	plan := PlanShapeMutations(RequestShape{
		Method: "PUT", Path: "/api/notes/42", Allowlisted: true,
		ContentType: "application/json; token=SECRETVALUE123456789",
		BodyKind:    BodyForm,
	}, ShapePlanOptions{RequestedHeaderMutations: []string{"Authorization=SECRETVALUE123456789"}})
	if len(plan.Entries) != 0 || len(plan.Refusals) == 0 {
		t.Fatalf("plan = %+v, want refusals only", plan)
	}
	for _, r := range plan.Refusals {
		if strings.Contains(r.Detail, "SECRETVALUE") {
			t.Fatalf("refusal echoes secret: %+v", r)
		}
	}
}
