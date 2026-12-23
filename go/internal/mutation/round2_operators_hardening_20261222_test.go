package mutation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening pins for the round 2 operators: global-ID
// handling inside the all-locations swap, case-duplicate
// recorded headers, TRACE/CONNECT carriers failing closed,
// recorded body-override fields, and the header-count
// bound.

func TestIDSwapAllLocationsGlobalIDAndCaseDuplicateHeaders(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders/42",
		RequestBody: `{"id":"VXNlcjo0Mg==","owner_id":42}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/json", Present: true},
			{Name: "X-User-Id", Value: "42", Present: true},
			{Name: "x-user-id", Value: "42", Present: true},
		},
	}
	all := byKind(IDSwapVariantPlan(ex, "42", "99"), KindIDSwapAll)
	if len(all) != 1 {
		t.Fatalf("got %d all-locations entries, want 1", len(all))
	}
	e := all[0]
	// The Relay global ID is re-encoded under its type, not
	// textually degraded; the plain field swaps normally.
	if e.Body != `{"id":"VXNlcjo5OQ==","owner_id":99}` {
		t.Errorf("all-locations body = %s", e.Body)
	}
	// Case-duplicate recorded headers collapse to the first
	// spelling instead of dropping the entry at the guard.
	if len(e.Headers) != 1 || e.Headers["X-User-Id"] != "99" {
		t.Errorf("all-locations headers = %v", e.Headers)
	}
}

func TestOperatorsTraceConnectFailClosed(t *testing.T) {
	for _, method := range []string{"TRACE", "CONNECT"} {
		ex := models.Exchange{Method: method, URL: "https://lab.test/api/orders/42?owner=42"}
		if got := IDSwapVariantPlan(ex, "42", "99"); len(got) != 0 {
			t.Errorf("%s ID-swap variants = %+v, want none", method, got)
		}
		if got := HeaderProbePlan(ex, "42", "99"); len(got) != 0 {
			t.Errorf("%s header probes = %+v, want none", method, got)
		}
		if got := Round2OperatorPlan(ex, "42", "99"); got != nil {
			t.Errorf("%s combined plan = %+v, want nil", method, got)
		}
	}
}

func TestMethodOverrideRecordedBodyFieldAndNonJSONCT(t *testing.T) {
	// Form body already carrying method_override: no body
	// carrier is appended into ambiguity.
	form := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders/42",
		RequestBody: "method_override=PUT&owner_id=42",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded", Present: true},
		},
	}
	for _, e := range MethodOverridePlan(form) {
		if e.Carrier == "form:_method" {
			t.Errorf("form carrier appended over recorded field: %+v", e)
		}
	}
	// JSON-shaped body recorded as text/plain: the baseline
	// is not invented, so no JSON body carrier.
	plain := jsonExchange("POST", `{"owner_id":42}`)
	plain.RequestHeaders[0].Value = "text/plain"
	for _, e := range MethodOverridePlan(plain) {
		if e.Carrier == "json:_method" {
			t.Errorf("JSON carrier invented over text/plain baseline: %+v", e)
		}
	}
	// HEAD and OPTIONS are carriers like GET (18 entries,
	// no body carrier), still destructive/write-judged.
	for _, method := range []string{"HEAD", "OPTIONS"} {
		plan := MethodOverridePlan(models.Exchange{
			Method: method, URL: "https://lab.test/api/orders/42",
		})
		if len(plan) != 18 {
			t.Errorf("%s override plan = %d entries, want 18", method, len(plan))
		}
		for _, e := range plan {
			if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites {
				t.Errorf("%s tunnel understated: %+v", method, e)
			}
		}
	}
}

func TestValidatePlanEntryHeaderCountBoundAndLowercaseMethod(t *testing.T) {
	headers := map[string]string{}
	for i := 0; i <= MaxPlanHeaders; i++ {
		headers[fmt.Sprintf("X-Probe-%d", i)] = "1"
	}
	e := PlanEntry{
		Kind: KindHeaderIdentity, Method: "GET",
		URL: "https://lab.test/x", Headers: headers,
		SafetyClass: SafetySafe, OracleJudge: JudgeRead,
	}
	if err := ValidatePlanEntry(e); err == nil {
		t.Errorf("%d headers accepted, want bound rejection", len(headers))
	}
	// A lower-case method is not classified safe by
	// safetyFor, so a safe-classed entry carrying one is
	// rejected rather than trusted.
	e.Headers = nil
	e.Method = "get"
	if err := ValidatePlanEntry(e); err == nil {
		t.Errorf("lower-case get with safe class accepted: %+v", e)
	}
	if !strings.Contains(fmt.Sprint(ValidatePlanEntry(e)), "get") {
		t.Errorf("rejection should name the verb: %v", ValidatePlanEntry(e))
	}
}
