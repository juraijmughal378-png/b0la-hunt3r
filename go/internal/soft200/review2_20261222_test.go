package soft200

import (
	"strings"
	"testing"
)

// Regression tests for the remaining 2026-12-22 review
// findings R1-R3 (soft200 canary/identical-body proof
// strength, refusal status over a data-carrying body, and
// envelope heuristics calling private data enforced).
// Each test names the finding it pins.

func TestReview2ShortCanaryIsNotProof(t *testing.T) {
	// R1: canary "a" substring-matches almost any body and
	// " true " trimmed to "true" matches generic bodies;
	// both were bypassed/canary_marker_match.
	for _, tc := range []struct {
		name   string
		cross  string
		canary string
	}{
		{"one char canary", `{"id":99,"note":"banana"}`, "a"},
		{"trimmed true canary", `{"success":true,"role":"user"}`, " true "},
		{"seven char canary in error body", `{"error":"forbidden: abc1234"}`, "abc1234"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := judge(200, ownerBody, 200, tc.cross, tc.canary)
			if got.Verdict != Inconclusive || got.Rule != RuleWeakCanary {
				t.Fatalf("short canary match = %+v, want inconclusive/%s", got, RuleWeakCanary)
			}
			if !strings.Contains(got.Reason, "8") {
				t.Fatalf("weak-canary reason must state the minimum length: %q", got.Reason)
			}
		})
	}
	// Exactly MinCanaryLength still proves.
	got := judge(200, ownerBody, 403, `{"error":"forbidden: abc12345"}`, "abc12345")
	if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
		t.Fatalf("8-char canary must still prove bypass: %+v", got)
	}
	// A weak canary that does not match does not disturb an
	// otherwise clean enforced verdict.
	got = judge(200, ownerBody, 200, `{"error":"forbidden"}`, "zz")
	if got.Verdict != Enforced || got.Rule != RuleSoft200Error {
		t.Fatalf("unmatched weak canary must not block enforcement: %+v", got)
	}
	// Identical-body proof still decides independently of a
	// weak canary match.
	got = judge(200, ownerBody, 200, ownerBody, "a")
	if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
		t.Fatalf("identical-body proof must win over weak canary: %+v", got)
	}
}

func TestReview2GenericIdenticalBodyIsNotProof(t *testing.T) {
	// R1: owner {"role":"user"} and cross {"role":"user"}
	// (a value every identity legitimately receives) was
	// bypassed/identical_private_body.
	for _, body := range []string{
		`{"role":"user"}`,
		`{"role":"administrator","plan":"premium"}`,
		`{"status":"active","count":5}`,
		`{"id":42}`,
		`{"id":42,"role":"user"}`,
		`{"success":true,"role":"user"}`,
		`[1,2,3,4]`,
		`{"balance":0}`,
		`true`,
	} {
		got := judge(200, body, 200, body, "")
		if got.Verdict == Bypassed {
			t.Fatalf("generic identical body %s must not prove bypass: %+v", body, got)
		}
	}
	// Distinctive bodies still prove: a private-looking
	// field, or several substantive fields.
	for _, body := range []string{
		`{"email":"owner@example.test"}`,
		`{"note":"private diary entry"}`,
		`{"id":42,"balance":100}`,
		`{"name":"alice example","city":"muzaffarabad"}`,
		ownerBody,
	} {
		got := judge(200, body, 200, body, "")
		if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
			t.Fatalf("distinctive identical body %s must prove bypass: %+v", body, got)
		}
	}
}

func TestReview2TokenAndObjectFieldsNotMasked(t *testing.T) {
	// R1: volatile masking covered access_token/session_id
	// (and created_at/view_count), so bodies differing only
	// there compared identical.
	owner := `{"id":42,"note":"private diary entry","access_token":"owner-token-aaa","session_id":"sess-owner","created_at":"2026-01-01T00:00:00Z","view_count":10}`
	for _, cross := range []string{
		`{"id":42,"note":"private diary entry","access_token":"cross-token-bbb","session_id":"sess-owner","created_at":"2026-01-01T00:00:00Z","view_count":10}`,
		`{"id":42,"note":"private diary entry","access_token":"owner-token-aaa","session_id":"sess-cross","created_at":"2026-01-01T00:00:00Z","view_count":10}`,
		`{"id":42,"note":"private diary entry","access_token":"owner-token-aaa","session_id":"sess-owner","created_at":"2026-02-02T00:00:00Z","view_count":10}`,
		`{"id":42,"note":"private diary entry","access_token":"owner-token-aaa","session_id":"sess-owner","created_at":"2026-01-01T00:00:00Z","view_count":11}`,
	} {
		got := judge(200, owner, 200, cross, "")
		if got.Verdict == Bypassed {
			t.Fatalf("body differing in token/session/object field must not prove bypass: %+v", got)
		}
	}
	// Per-request rotating fields still mask.
	cross := `{"id":42,"note":"private diary entry","access_token":"owner-token-aaa","session_id":"sess-owner","created_at":"2026-01-01T00:00:00Z","view_count":10,"request_id":"r2","timestamp":"2026-12-22T10:05:00Z"}`
	ownerReq := `{"id":42,"note":"private diary entry","access_token":"owner-token-aaa","session_id":"sess-owner","created_at":"2026-01-01T00:00:00Z","view_count":10,"request_id":"r1","timestamp":"2026-12-22T10:00:00Z"}`
	if got := judge(200, ownerReq, 200, cross, ""); got.Verdict != Bypassed {
		t.Fatalf("request-scoped rotation must still mask: %+v", got)
	}
	// Plain text: a differing long hex token is not masked
	// into equality.
	got := judge(200,
		"Alice private statement token 0123456789abcdef0123456789abcdef end of statement",
		200,
		"Alice private statement token fedcba9876543210fedcba9876543210 end of statement",
		"")
	if got.Verdict == Bypassed {
		t.Fatalf("differing hex token in text must not prove bypass: %+v", got)
	}
}

func TestReview2RefusalStatusWithDataBodyInconclusive(t *testing.T) {
	// R2: cross 403 with partial owner data (not identical
	// to the baseline) was enforced/refused_status.
	for _, status := range []int{401, 403, 404} {
		got := judge(200, ownerBody, status, `{"id":9,"note":"owner private thing"}`, "")
		if got.Verdict != Inconclusive || got.Rule != RuleRefusalWithData {
			t.Fatalf("status %d with data body = %+v, want inconclusive/%s",
				status, got, RuleRefusalWithData)
		}
	}
	// Refusal shapes under a refusal status stay enforced:
	// error JSON, empty, short plain text, HTML WAF page.
	for _, tc := range []struct {
		status int
		cross  string
	}{
		{401, `{"error":"unauthorized"}`},
		{403, `<html><head><title>403 Forbidden</title></head><body>` +
			strings.Repeat("<p>blocked by policy</p>", 40) + `</body></html>`},
		{404, `not here`},
		{403, `{}`},
		{403, `{"data":null}`},
	} {
		got := judge(200, ownerBody, tc.status, tc.cross, "")
		if got.Verdict != Enforced || got.Rule != RuleRefusedStatus {
			t.Fatalf("status %d refusal body %q = %+v, want enforced/%s",
				tc.status, tc.cross, got, RuleRefusedStatus)
		}
	}
	// A refusal body echoing a substantive owner string is
	// inconclusive even when error-shaped.
	got := judge(200, ownerBody, 403,
		`{"error":"forbidden: private diary entry is not yours"}`, "")
	if got.Verdict != Inconclusive || got.Rule != RuleOwnerDataInRefusal {
		t.Fatalf("403 echoing owner note = %+v, want inconclusive/%s",
			got, RuleOwnerDataInRefusal)
	}
	// Oversized data body under a refusal status is not
	// enforced either.
	huge := `{"id":9,"note":"` + strings.Repeat("p", MaxParseBytes) + `"}`
	got = judge(200, ownerBody, 403, huge, "")
	if got.Verdict != Inconclusive {
		t.Fatalf("403 with oversized data body = %+v, want inconclusive", got)
	}
}

func TestReview2AllMetaPrivateContentNotEnforced(t *testing.T) {
	// R3: all-meta objects carrying private content were
	// no_data_envelope/enforced.
	for _, cross := range []string{
		`{"message":"alice secret diary reminder","code":200}`,
		`{"title":"alice secret diary title","type":"document"}`,
		`{"status":"active","count":5}`,
		`{"detail":{"note":"alice secret diary"}}`,
		`{"items":[],"total":5}`,
		`{"success":true,"message":"alice secret diary reminder"}`,
	} {
		got := judge(200, ownerBody, 200, cross, "")
		if got.Verdict == Enforced {
			t.Fatalf("all-meta private content %s must not be enforced: %+v", cross, got)
		}
	}
	// Genuine envelopes stay enforced.
	for _, cross := range []string{
		`{"success":true}`,
		`{"status":"ok"}`,
		`{"code":200}`,
		`{"items":[],"total":0}`,
		`{"message":"created successfully","code":201}`,
		`{"title":"Forbidden","status":403}`,
	} {
		got := judge(200, ownerBody, 200, cross, "")
		if got.Verdict != Enforced {
			t.Fatalf("genuine envelope %s must stay enforced: %+v", cross, got)
		}
	}
	// A refusal phrase carrying a private title is partial,
	// and one echoing the owner's own string value is
	// inconclusive via the owner-data rule.
	got := judge(200, ownerBody, 200,
		`{"message":"Access denied to the secret diary of alice"}`, "")
	if got.Verdict != Inconclusive {
		t.Fatalf("refusal phrase plus private title = %+v, want inconclusive", got)
	}
	got = judge(200, ownerBody, 200,
		`{"message":"Access denied to private diary entry"}`, "")
	if got.Verdict != Inconclusive || got.Rule != RuleOwnerDataInRefusal {
		t.Fatalf("refusal echoing owner note = %+v, want inconclusive/%s",
			got, RuleOwnerDataInRefusal)
	}
}

func TestReview2Ambiguous4xxValidationNotAuthz(t *testing.T) {
	// R3: ambiguous 4xx plus any "permission" substring
	// anywhere was enforced; a validation error naming a
	// permission field is not an authorisation refusal.
	for _, cross := range []string{
		`{"error":"permission field is required"}`,
		`{"errors":[{"field":"permission","message":"is required"}]}`,
		`{"error":"validation failed","field":"permission"}`,
	} {
		got := judge(200, ownerBody, 422, cross, "")
		if got.Verdict != Inconclusive || got.Rule != RuleAmbiguous4xx {
			t.Fatalf("422 validation body %s = %+v, want inconclusive/%s",
				cross, got, RuleAmbiguous4xx)
		}
	}
	// A genuine authorisation error body still decides.
	got := judge(200, ownerBody, 422, `{"message":"You do not have permission"}`, "")
	if got.Verdict != Enforced || got.Rule != RuleRefusedStatus {
		t.Fatalf("422 authz body = %+v, want enforced/%s", got, RuleRefusedStatus)
	}
	got = judge(200, ownerBody, 400, `{"error":{"code":"FORBIDDEN","message":"no"}}`, "")
	if got.Verdict != Enforced {
		t.Fatalf("400 forbidden code body = %+v, want enforced", got)
	}
}

func TestReview2OversizedErrorPlusDataNotEnforced(t *testing.T) {
	// R3 residual: oversized {"error":"forbidden","data":
	// {...private...}} still tripped the head sniff.
	huge := strings.Repeat("p", MaxParseBytes)
	for _, cross := range []string{
		`{"error":"forbidden","data":{"id":9,"note":"` + huge + `"}}`,
		`{"success":false,"data":{"id":9,"note":"` + huge + `"}}`,
	} {
		got := judge(200, ownerBody, 200, cross, "")
		if got.Verdict == Enforced {
			t.Fatalf("oversized error+data body must not be enforced: %+v", got)
		}
	}
	// A giant error dump with no data payload stays
	// enforced, and an empty data payload does not defeat
	// the sniff.
	got := judge(200, ownerBody, 200,
		`{"error":"forbidden","detail":"`+huge+`"}`, "")
	if got.Verdict != Enforced || got.Rule != RuleSoft200Error {
		t.Fatalf("huge error dump = %+v, want enforced/%s", got, RuleSoft200Error)
	}
	got = judge(200, ownerBody, 200,
		`{"error":"forbidden","data":null,"detail":"`+huge+`"}`, "")
	if got.Verdict != Enforced {
		t.Fatalf("huge error with null data = %+v, want enforced", got)
	}
}

func TestReview2EmptyResultReasonStatesReadOnly(t *testing.T) {
	// R3 scope: the judge has no method/action input, so an
	// empty/success read result must say it does not prove
	// write/delete authorisation.
	for _, cross := range []string{``, `{"success":true}`} {
		got := judge(200, ownerBody, 204, cross, "")
		if got.Verdict != Enforced {
			t.Fatalf("empty cross %q = %+v, want enforced", cross, got)
		}
		if !strings.Contains(got.Reason, "does not prove write/delete authorisation") {
			t.Fatalf("empty-result reason must state the read-only constraint: %q", got.Reason)
		}
	}
}
