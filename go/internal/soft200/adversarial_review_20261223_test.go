package soft200

import (
	"strings"
	"testing"
)

// Adversarial review 2026-12-23 (Lane I). Every case here
// was probed against the pre-fix judge first; the verdict
// in the comment is what it returned. Fixes move verdicts
// only toward inconclusive, never toward bypass, and the
// positive controls pin that real proof still proves.

const laneIOwner = `{"id":42,"owner":"alice","note":"private diary entry","balance":1234}`

func TestLaneIFalseEnforcedMetaContent(t *testing.T) {
	// Private prose in meta fields the shape judge did not
	// content-check all read as clean enforced refusals.
	for _, tc := range []struct {
		name  string
		cross string
		rule  string
	}{
		{"error field prose", `{"error":"alice secret diary reminder for friday"}`, RulePartialData},
		{"errors array prose", `{"errors":["alice secret diary reminder for friday"]}`, RulePartialData},
		{"errors object prose", `{"errors":{"name":["alice secret diary reminder"]}}`, RulePartialData},
		{"nested error message prose", `{"error":{"code":"FORBIDDEN","message":"alice secret diary reminder"}}`, RulePartialData},
		{"graphql errors prose", `{"data":null,"errors":[{"message":"alice secret diary reminder for friday"}]}`, RulePartialData},
		{"error phrase plus private", `{"error":"Access denied to the secret diary of alice"}`, RulePartialData},
		{"type field prose", `{"type":"alice secret diary reminder for friday"}`, RuleUnproven2xx},
		{"timestamp prose", `{"timestamp":"alice secret diary reminder friday"}`, RuleUnproven2xx},
		{"request id prose", `{"request_id":"alice secret diary reminder friday"}`, RuleUnproven2xx},
		{"numeric message", `{"message":12345678}`, RuleUnproven2xx},
		{"numeric detail", `{"detail":12345678}`, RuleUnproven2xx},
		{"success failed with data", `{"success":"failed","data":{"id":9,"note":"bob thing here"}}`, RulePartialData},
		{"ok error with data", `{"ok":"error","data":{"id":9,"note":"bob thing here"}}`, RulePartialData},
	} {
		got := judge(200, laneIOwner, 200, tc.cross, "")
		if got.Verdict != Inconclusive || got.Rule != tc.rule {
			t.Errorf("%s: got %s/%s, want inconclusive/%s", tc.name, got.Verdict, got.Rule, tc.rule)
		}
	}
	// Clean refusal/validation prose stays enforced.
	for _, cross := range []string{
		`{"error":"The requested document could not be found"}`,
		`{"error":"You do not have permission to access this resource"}`,
		`{"error":"Validation failed for the submitted request"}`,
		`{"data":null,"errors":[{"message":"Cannot query field \"note\" on type \"User\""}]}`,
		`{"type":"https://example.com/problems/forbidden","title":"Forbidden","status":403,"instance":"/documents/42"}`,
		`{"success":"failed"}`,
	} {
		got := judge(200, laneIOwner, 200, cross, "")
		if got.Verdict != Enforced {
			t.Errorf("clean refusal %s: got %s/%s, want enforced", cross, got.Verdict, got.Rule)
		}
	}
}

func TestLaneIRefusalStatusWithData(t *testing.T) {
	// Any short plain text, and any HTML page with
	// "forbidden" early, read as a clean refusal whatever
	// else it carried.
	for _, tc := range []struct {
		name   string
		status int
		cross  string
	}{
		{"403 short plain private", 403, `bob@example.test balance 9876`},
		{"403 short plain phrase", 403, `secret diary reminder`},
		{"403 html forbidden plus data", 403,
			`<html><body>Forbidden</body></html>` + strings.Repeat(" padding", 200) +
				` bob@example.test balance 9876 secret diary reminder`},
	} {
		got := judge(200, laneIOwner, tc.status, tc.cross, "")
		if got.Verdict != Inconclusive || got.Rule != RuleRefusalWithData {
			t.Errorf("%s: got %s/%s, want inconclusive/%s", tc.name, got.Verdict, got.Rule, RuleRefusalWithData)
		}
	}
	// Clean refusal pages stay enforced.
	for _, tc := range []struct {
		status int
		cross  string
	}{
		{404, `not here`},
		{403, `403 Forbidden - request blocked by policy`},
		{403, `<html><head><title>403 Forbidden</title></head><body>` +
			strings.Repeat("<p>nginx</p>", 200) + `</body></html>`},
	} {
		got := judge(200, laneIOwner, tc.status, tc.cross, "")
		if got.Verdict != Enforced || got.Rule != RuleRefusedStatus {
			t.Errorf("clean refusal %q: got %s/%s, want enforced/%s", tc.cross, got.Verdict, got.Rule, RuleRefusedStatus)
		}
	}
	// A short owner value echoed in a refusal body was
	// invisible below the old 12-character floor.
	got := judge(200, `{"id":42,"note":"secret123","balance":1234}`,
		200, `{"error":"forbidden: secret123"}`, "")
	if got.Verdict != Inconclusive || got.Rule != RuleOwnerDataInRefusal {
		t.Errorf("short owner echo: got %s/%s, want inconclusive/%s", got.Verdict, got.Rule, RuleOwnerDataInRefusal)
	}
}

func TestLaneIWeakIdenticalBodyProof(t *testing.T) {
	// Identical bodies that every identity legitimately
	// receives identical were bypass proof.
	for _, body := range []string{
		`{"status_text":"operation completed successfully","result_text":"operation completed successfully"}`,
		`{"city":"muzaffarabad","region":"muzaffarabad"}`,
		`["technology","science"]`,
		`{"tags":["technology","science"],"id":42}`,
		`{"balance_currency":"USD dollars"}`,
		`{"email_domain":"example.com"}`,
		`{"phone_verified_at":"2026-12-22T10:00:00Z"}`,
		`{"password_strength":"very strong"}`,
		`{"secret_question_set":"yes indeed"}`,
	} {
		got := judge(200, body, 200, body, "")
		if got.Verdict != Inconclusive {
			t.Errorf("identical %s: got %s/%s, want inconclusive", body, got.Verdict, got.Rule)
		}
	}
	// Positive controls: real distinctive proof still proves.
	for _, body := range []string{
		`{"name":"alice example","city":"muzaffarabad"}`,
		`{"user_email":"owner@example.test"}`,
		`{"account_balance":1234}`,
		`["alice secret diary entry","bob secret diary entry","carol secret diary entry"]`,
	} {
		got := judge(200, body, 200, body, "")
		if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
			t.Errorf("identical %s: got %s/%s, want bypassed/%s", body, got.Verdict, got.Rule, RuleIdenticalBody)
		}
	}
}

func TestLaneILowEntropyCanary(t *testing.T) {
	// Length alone was proof: plain words, all digits and
	// repeated characters matched generic bodies.
	for _, tc := range []struct {
		cross  string
		canary string
	}{
		{`{"error":"password is required"}`, "password"},
		{`{"error":"username not found"}`, "username"},
		{`{"id":99,"note":"aaaaaaaa"}`, "aaaaaaaa"},
		{`{"id":12345678,"note":"bob"}`, "12345678"},
		{`{"error":"forbidden"}`, "forbidden"},
	} {
		got := judge(200, laneIOwner, 200, tc.cross, tc.canary)
		if got.Verdict != Inconclusive || got.Rule != RuleWeakCanary {
			t.Errorf("canary %q in %s: got %s/%s, want inconclusive/%s",
				tc.canary, tc.cross, got.Verdict, got.Rule, RuleWeakCanary)
		}
	}
	// Positive controls: mixed markers still prove.
	for _, tc := range []struct {
		cross  string
		canary string
	}{
		{`{"error":"forbidden: abc12345"}`, "abc12345"},
		{`{"note":"x canary-abc-123 y"}`, "canary-abc-123"},
	} {
		got := judge(200, laneIOwner, 200, tc.cross, tc.canary)
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Errorf("canary %q in %s: got %s/%s, want bypassed/%s",
				tc.canary, tc.cross, got.Verdict, got.Rule, RuleCanaryMarker)
		}
	}
}

func TestLaneIBatchNoEnforcementSameID(t *testing.T) {
	// Different foreign IDs returning in each position
	// proved no-enforcement; both could be shared objects.
	r := JudgeBatch([]BatchProbe{
		{Label: "own-first", Status: 200, Elements: []BatchElement{
			{"o1", false, OutcomeReturned}, {"f1", true, OutcomeReturned}}},
		{Label: "foreign-first", Status: 200, Elements: []BatchElement{
			{"f2", true, OutcomeReturned}, {"o1", false, OutcomeReturned}}},
	})
	if r.Pattern != PatternInconclusive || r.Rule != RuleBatchInsufficient || !r.ForeignLeaked {
		t.Errorf("different IDs both positions: got %s/%s leaked=%v, want inconclusive/%s leaked=true",
			r.Pattern, r.Rule, r.ForeignLeaked, RuleBatchInsufficient)
	}
	// Same ID in both positions still proves it.
	r = JudgeBatch([]BatchProbe{
		{Label: "own-first", Status: 200, Elements: []BatchElement{
			{"o1", false, OutcomeReturned}, {"f1", true, OutcomeReturned}}},
		{Label: "foreign-first", Status: 200, Elements: []BatchElement{
			{"f1", true, OutcomeReturned}, {"o1", false, OutcomeReturned}}},
	})
	if r.Pattern != PatternNoEnforcement || !r.ForeignLeaked {
		t.Errorf("same ID both positions: got %s/%s leaked=%v, want %s leaked=true",
			r.Pattern, r.Rule, r.ForeignLeaked, PatternNoEnforcement)
	}
}
