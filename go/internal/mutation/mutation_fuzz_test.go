package mutation

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func fuzzExchange(method, rawURL, body, contentType, headerValue string) models.Exchange {
	return models.Exchange{
		Method:      method,
		URL:         rawURL,
		RequestBody: body,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: contentType},
			{Name: "X-Object-Id", Present: true, Value: headerValue},
			{Name: "X-User-Id", Present: true, Value: headerValue},
		},
	}
}

func fuzzBounded(s string, max int) bool { return len(s) <= max }

// FuzzMutateAndSwapIDs feeds hostile recorded requests
// and ID values to the round-1 swap. Invariants:
// deterministic, capped at MaxMutations, never identical
// to the original, known kinds only, header overrides
// framing-safe, every emitted mutation replayable
// (plannable verb, planURLSafe URL — wave 16C), and
// SwapIDs reports change honestly while never touching
// the fragment.
func FuzzMutateAndSwapIDs(f *testing.F) {
	f.Add("GET", "https://lab.test/api/users/42/profile?user_id=42#42", `{"id":42,"owner_id":"42"}`, "application/json", "42", "42", "99")
	f.Add("POST", "https://lab.test/api/docs/a%20b?x=a+b", "user_id=42&note=42", "application/x-www-form-urlencoded", "user-42", "42", "c d")
	f.Add("PUT", "https://lab.test/graphql", `{"variables":{"id":"VXNlcjo0Mg=="}}`, "application/json", "", "42", "99")
	f.Add("", "", "", "", "", "", "")
	f.Add("GET", "https://lab.test/123/x42y?42=x", `{"id":1e999}`, "application/json", "42\r\nInjected: 1", "42", "99\r\nInjected: 1")
	f.Fuzz(func(t *testing.T, method, rawURL, body, contentType, headerValue, ownerID, otherID string) {
		if !fuzzBounded(method, 64) || !fuzzBounded(rawURL, 4096) ||
			!fuzzBounded(body, 8192) || !fuzzBounded(contentType, 256) ||
			!fuzzBounded(headerValue, 1024) || !fuzzBounded(ownerID, 512) ||
			!fuzzBounded(otherID, 512) {
			t.Skip()
		}
		ex := fuzzExchange(method, rawURL, body, contentType, headerValue)
		for _, opts := range []Options{{}, {IncludeTypeConfusion: true}} {
			got := MutateWithOptions(ex, ownerID, otherID, opts)
			again := MutateWithOptions(ex, ownerID, otherID, opts)
			if !reflect.DeepEqual(got, again) {
				t.Fatalf("MutateWithOptions not deterministic (%+v)", opts)
			}
			if len(got) > MaxMutations {
				t.Fatalf("%d mutations over cap %d", len(got), MaxMutations)
			}
			if ownerID == "" || otherID == "" || ownerID == otherID {
				if len(got) != 0 {
					t.Fatalf("mutations for empty/equal IDs: %+v", got)
				}
			}
			seen := map[string]bool{}
			for _, m := range got {
				switch m.Kind {
				case KindPath, KindQuery, KindJSONBody, KindFormBody,
					KindHeader, KindGlobalID, KindGlobalIDTypeConfusion:
				default:
					t.Fatalf("unknown mutation kind %q", m.Kind)
				}
				if m.Kind == KindGlobalIDTypeConfusion && !opts.IncludeTypeConfusion {
					t.Fatalf("type-confusion mutation without opt-in")
				}
				if m.URL == ex.URL && m.Body == ex.RequestBody && len(m.Headers) == 0 {
					t.Fatalf("mutation identical to original: %+v", m)
				}
				if !plannableVerb(m.Method) || !planURLSafe(m.URL) {
					t.Fatalf("mutation not replayable: %+v (recorded %q %q)", m, ex.Method, ex.URL)
				}
				if want := strings.ToUpper(strings.TrimSpace(ex.Method)); m.Method != want {
					t.Fatalf("mutation changed method %q -> %q, want normalised %q", ex.Method, m.Method, want)
				}
				for name, value := range m.Headers {
					if strings.ContainsAny(name, "\r\n") || strings.ContainsAny(value, "\r\n\x00") {
						t.Fatalf("header override breaks framing: %q: %q", name, value)
					}
				}
				key := mutationKey(m)
				if seen[key] {
					t.Fatalf("duplicate mutation: %+v", m)
				}
				seen[key] = true
			}
		}

		swapped, changed := SwapIDs(rawURL, ownerID, otherID)
		swapped2, changed2 := SwapIDs(rawURL, ownerID, otherID)
		if swapped != swapped2 || changed != changed2 {
			t.Fatalf("SwapIDs not deterministic")
		}
		if !changed && swapped != rawURL {
			t.Fatalf("SwapIDs changed URL but reported no change: %q -> %q", rawURL, swapped)
		}
		if changed && swapped == rawURL {
			t.Fatalf("SwapIDs reported change but URL identical: %q", rawURL)
		}
		if ownerID == "" || otherID == "" || ownerID == otherID {
			if changed || swapped != rawURL {
				t.Fatalf("SwapIDs swapped for empty/equal IDs")
			}
		}
		// The fragment is never touched.
		if i := strings.IndexByte(rawURL, '#'); i >= 0 {
			if !strings.HasSuffix(swapped, rawURL[i:]) {
				t.Fatalf("SwapIDs touched fragment: %q -> %q", rawURL, swapped)
			}
		}
	})
}

// FuzzRound2Plans feeds hostile recorded requests to
// every round-2 planner. Invariants: deterministic,
// TRACE/CONNECT never proposed (carrier or target),
// safety class/gate/judge always match every verb that
// could act (carrier, target, embedded override payload
// — wave 9C), operator-plan entries all pass
// ValidatePlanEntry, and GuardPlan only ever keeps
// entries that validate.
func FuzzRound2Plans(f *testing.F) {
	f.Add("GET", "https://lab.test/api/users/42", `{"id":42,"user_id":"42"}`, "application/json", "42", "42", "99")
	f.Add("POST", "https://lab.test/api/users/42?_method=DELETE", `{"id":"AbC42"}`, "application/json", "", "AbC42", "XyZ99")
	f.Add("DELETE", "https://lab.test/api/users/42?user_id=42&user_id=42", "user_id=42", "application/x-www-form-urlencoded", "42", "42", "99")
	f.Add("TRACE", "https://lab.test/api/users/42", "", "", "", "42", "99")
	f.Add("", "", "", "", "", "", "")
	f.Add("GET", "https://lab.test/api/users/42", `{"id":42}`, "application/json\r\nInjected: 1", "42\r\nInjected: 1", "42", "99\r\nInjected: 1")
	f.Fuzz(func(t *testing.T, method, rawURL, body, contentType, headerValue, ownerID, otherID string) {
		if !fuzzBounded(method, 64) || !fuzzBounded(rawURL, 4096) ||
			!fuzzBounded(body, 8192) || !fuzzBounded(contentType, 256) ||
			!fuzzBounded(headerValue, 1024) || !fuzzBounded(ownerID, 512) ||
			!fuzzBounded(otherID, 512) {
			t.Skip()
		}
		ex := fuzzExchange(method, rawURL, body, contentType, headerValue)

		plans := map[string][]PlanEntry{
			"verb":         VerbSwapPlan(ex),
			"content-type": ContentTypeSwapPlan(ex),
			"round2":       Round2Plan(ex),
			"id-variants":  IDSwapVariantPlan(ex, ownerID, otherID),
			"override":     MethodOverridePlan(ex),
			"header-probe": HeaderProbePlan(ex, ownerID, otherID),
			"operator":     Round2OperatorPlan(ex, ownerID, otherID),
		}
		again := map[string][]PlanEntry{
			"verb":         VerbSwapPlan(ex),
			"content-type": ContentTypeSwapPlan(ex),
			"round2":       Round2Plan(ex),
			"id-variants":  IDSwapVariantPlan(ex, ownerID, otherID),
			"override":     MethodOverridePlan(ex),
			"header-probe": HeaderProbePlan(ex, ownerID, otherID),
			"operator":     Round2OperatorPlan(ex, ownerID, otherID),
		}
		for name, plan := range plans {
			if !reflect.DeepEqual(plan, again[name]) {
				t.Fatalf("%s plan not deterministic", name)
			}
			for _, e := range plan {
				if e.Method == "TRACE" || e.Method == "CONNECT" ||
					e.TargetMethod == "TRACE" || e.TargetMethod == "CONNECT" {
					t.Fatalf("%s plan proposes TRACE/CONNECT: %+v", name, e)
				}
				class, requires, judge := safetyForEntry(e)
				if e.SafetyClass != class || e.RequiresAllowWrites != requires ||
					e.OracleJudge != judge {
					t.Fatalf("%s entry understates an effective verb: %+v", name, e)
				}
				for hname, hvalue := range e.Headers {
					if strings.ContainsAny(hname, "\r\n") ||
						strings.ContainsAny(hvalue, "\r\n\x00") {
						t.Fatalf("%s entry header breaks framing: %q: %q", name, hname, hvalue)
					}
				}
				if strings.ContainsAny(e.Description, "\r\n\x00") {
					t.Fatalf("%s entry description breaks log framing: %q", name, e.Description)
				}
			}
			// GuardPlan keeps only validating entries.
			for _, e := range GuardPlan(plan) {
				if err := ValidatePlanEntry(e); err != nil {
					t.Fatalf("GuardPlan kept invalid %s entry: %v (%+v)", name, err, e)
				}
			}
		}
		if len(plans["operator"]) > MaxRound2OperatorPlan {
			t.Fatalf("operator plan %d over cap %d",
				len(plans["operator"]), MaxRound2OperatorPlan)
		}
		for _, e := range plans["operator"] {
			if err := ValidatePlanEntry(e); err != nil {
				t.Fatalf("operator entry fails validation: %v (%+v)", err, e)
			}
		}

		// A hand-built hostile entry: GuardPlan must never
		// keep it unless it fully validates.
		hostile := PlanEntry{
			Kind: KindHeaderIdentity, Method: method, TargetMethod: otherID,
			URL: rawURL, Body: body, ContentType: contentType,
			Headers:             map[string]string{headerValue: otherID, "Host": ownerID},
			SafetyClass:         SafetySafe,
			RequiresAllowWrites: false,
			OracleJudge:         JudgeRead,
			Description:         body,
		}
		for _, e := range GuardPlan([]PlanEntry{hostile}) {
			if err := ValidatePlanEntry(e); err != nil {
				t.Fatalf("GuardPlan kept hostile entry: %v", err)
			}
		}
	})
}

// Regression (wave 4A fuzz): a recorded ID header whose
// value itself carries a control byte must not produce
// a header override — checking otherID alone let the
// recorded newline ride into the replacement value.
func TestMutateHeaderRecordedControlByteRefused(t *testing.T) {
	for _, value := range []string{"\n42", "42\r\nInjected: 1", "\x0042", "4\x7f2"} {
		ex := fuzzExchange("GET", "https://lab.test/api/users/me", "", "", value)
		for _, m := range Mutate(ex, "42", "99") {
			if m.Kind == KindHeader {
				t.Errorf("header mutation from control-byte value %q: %+v", value, m)
			}
		}
	}
	// A clean recorded value still swaps.
	ex := fuzzExchange("GET", "https://lab.test/api/users/me", "", "", "user-42")
	found := false
	for _, m := range Mutate(ex, "42", "99") {
		if m.Kind == KindHeader && m.Headers["X-Object-Id"] == "user-99" {
			found = true
		}
	}
	if !found {
		t.Errorf("clean header value no longer swaps: %+v", Mutate(ex, "42", "99"))
	}
}
