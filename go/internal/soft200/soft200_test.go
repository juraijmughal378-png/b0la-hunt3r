package soft200

import (
	"strings"
	"testing"
)

const ownerBody = `{"id":42,"owner":"alice","note":"private diary entry","balance":1234}`

func judge(ownerStatus int, owner string, crossStatus int, cross string, canary string) Result {
	return JudgeEnforcement(Input{
		Owner:  Response{Status: ownerStatus, Body: owner},
		Cross:  Response{Status: crossStatus, Body: cross},
		Canary: canary,
	})
}

func TestJudgeEnforcement(t *testing.T) {
	cases := []struct {
		name        string
		ownerStatus int
		owner       string
		crossStatus int
		cross       string
		canary      string
		want        Verdict
		wantRule    string
		wantSoft    bool
	}{
		// --- soft-200 error bodies: enforced, never bypassed ---
		{name: "soft200 error string", cross: `{"error":"forbidden"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 nested error object", cross: `{"error":{"code":"FORBIDDEN","message":"You do not own this"}}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 success false", cross: `{"success":false,"message":"denied"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 ok false alone", cross: `{"ok":false}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 numeric code", cross: `{"code":403,"message":"nope"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 string code", cross: `{"code":"NOT_FOUND"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 status field", cross: `{"status":"error","message":"failed"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 message access denied", cross: `{"message":"Access denied"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 detail not found", cross: `{"detail":"Document not found"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "soft200 title forbidden (RFC7807-ish)", cross: `{"title":"Forbidden","status":403}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "graphql errors null data", cross: `{"data":null,"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "graphql errors no data key", cross: `{"errors":[{"message":"Cannot query field"}]}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "graphql errors data all null fields", cross: `{"data":{"document":null},"errors":[{"message":"Forbidden"}]}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "wrapped nested error", cross: `{"result":{"error":"forbidden"}}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "array of errors", cross: `[{"error":"forbidden"},{"error":"forbidden"}]`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "fullwidth error key", cross: `{"Ｅｒｒｏｒ":"forbidden"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "zero width error key", cross: "{\"err\u200bor\":\"forbidden\"}", want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "capitalised Error key", cross: `{"Error":"Access Denied"}`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "plain text forbidden 200", cross: `Forbidden`, want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		{name: "plain text access denied 200", cross: "Access denied.", want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},
		// Wave 12C: duplicate keys are ambiguous across
		// readers (first-wins vs last-wins), so even a
		// no-data duplicate body is not a clean refusal.
		{name: "duplicate keys ambiguous", cross: `{"error":"forbidden","error":null,"data":null}`, want: Inconclusive, wantRule: RuleUnproven2xx},

		// --- empty / filtered / no-data: enforced ---
		{name: "empty object", cross: `{}`, want: Enforced, wantRule: RuleEmptyResult, wantSoft: true},
		{name: "empty array", cross: `[]`, want: Enforced, wantRule: RuleEmptyResult, wantSoft: true},
		{name: "null body", cross: `null`, want: Enforced, wantRule: RuleEmptyResult, wantSoft: true},
		{name: "blank body", cross: "  \n ", want: Enforced, wantRule: RuleEmptyResult, wantSoft: true},
		{name: "data null", cross: `{"data":null}`, want: Enforced, wantSoft: true},
		{name: "data empty array", cross: `{"data":[]}`, want: Enforced, wantSoft: true},
		{name: "items empty with total", cross: `{"items":[],"total":0}`, want: Enforced, wantSoft: true},
		{name: "success envelope no data", cross: `{"success":true}`, want: Enforced, wantRule: RuleNoDataEnvelope, wantSoft: true},
		{name: "status ok no data", cross: `{"status":"ok"}`, want: Enforced, wantRule: RuleNoDataEnvelope, wantSoft: true},
		{name: "code 200 no data", cross: `{"code":200}`, want: Enforced, wantRule: RuleNoDataEnvelope, wantSoft: true},
		{name: "204 empty", crossStatus: 204, cross: ``, want: Enforced, wantRule: RuleEmptyResult, wantSoft: true},

		// --- hard refusal statuses ---
		{name: "401", crossStatus: 401, cross: `{"error":"unauthorized"}`, want: Enforced, wantRule: RuleRefusedStatus},
		{name: "403 html", crossStatus: 403, cross: `<html><body>Forbidden</body></html>`, want: Enforced, wantRule: RuleRefusedStatus},
		{name: "404", crossStatus: 404, cross: `not here`, want: Enforced, wantRule: RuleRefusedStatus},
		{name: "422 authz body", crossStatus: 422, cross: `{"message":"You do not have permission"}`, want: Enforced, wantRule: RuleRefusedStatus},

		// --- ambiguous statuses: inconclusive ---
		{name: "400 validation", crossStatus: 400, cross: `{"error":"id must be an integer"}`, want: Inconclusive, wantRule: RuleAmbiguous4xx},
		{name: "409 conflict", crossStatus: 409, cross: `{"error":"version conflict"}`, want: Inconclusive, wantRule: RuleAmbiguous4xx},
		{name: "302 redirect", crossStatus: 302, cross: ``, want: Inconclusive, wantRule: RuleRedirect},
		{name: "500", crossStatus: 500, cross: `{"error":"boom"}`, want: Inconclusive, wantRule: RuleServerError},
		{name: "503", crossStatus: 503, cross: `down`, want: Inconclusive, wantRule: RuleServerError},
		{name: "transport zero", crossStatus: 0, cross: ``, want: Inconclusive, wantRule: RuleTransportError},

		// --- identical-body proof: bypassed ---
		{name: "identical exact", cross: ownerBody, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical key order", cross: `{"balance":1234,"note":"private diary entry","owner":"alice","id":42}`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical dynamic fields", owner: `{"id":42,"note":"private diary entry","request_id":"aaa","timestamp":"2026-12-22T10:00:00Z"}`,
			cross: `{"id":42,"note":"private diary entry","request_id":"bbb","timestamp":"2026-12-22T10:05:00Z"}`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical envelope unwrapped", cross: `{"success":true,"data":` + ownerBody + `}`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical array wrapped", cross: `[` + ownerBody + `]`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical number spellings", owner: `{"id":42,"balance":100}`, cross: `{"id":42,"balance":1e2}`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical despite 403 status", crossStatus: 403, cross: ownerBody, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical unicode", owner: `{"id":7,"note":"私の秘密の日記エントリ"}`, cross: `{"id":7,"note":"私の秘密の日記エントリ"}`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "identical plain text dynamic uuid",
			owner: "Alice private statement ref 11111111-2222-3333-4444-555555555555 end",
			cross: "Alice private statement ref 99999999-8888-7777-6666-555555555555 end",
			want:  Bypassed, wantRule: RuleIdenticalBody},
		{name: "legit error field identical", owner: `{"id":42,"error":"none recorded","note":"private diary entry"}`,
			cross: `{"id":42,"error":"none recorded","note":"private diary entry"}`, want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "graphql data identical plus errors", cross: `{"data":` + ownerBody + `,"errors":[{"message":"partial"}]}`,
			want: Bypassed, wantRule: RuleIdenticalBody},
		{name: "error false with owner data", cross: `{"error":false,"data":` + ownerBody + `}`, want: Bypassed, wantRule: RuleIdenticalBody},

		// --- canary proof: bypassed regardless ---
		{name: "canary in 200 data", cross: `{"id":42,"note":"x canary-abc-123 y"}`, canary: "canary-abc-123", want: Bypassed, wantRule: RuleCanaryMarker},
		{name: "canary in 403 body", crossStatus: 403, cross: `{"error":"forbidden: canary-abc-123"}`, canary: "canary-abc-123", want: Bypassed, wantRule: RuleCanaryMarker},
		{name: "canary in error shaped 200", cross: `{"error":"object canary-abc-123 is not yours"}`, canary: "canary-abc-123", want: Bypassed, wantRule: RuleCanaryMarker},
		{name: "canary json escaped unicode", cross: `{"note":"canary-\u00fc-123"}`, canary: "canary-ü-123", want: Bypassed, wantRule: RuleCanaryMarker},
		{name: "canary escaped slash", cross: `{"note":"canary\/abc\/123"}`, canary: "canary/abc/123", want: Bypassed, wantRule: RuleCanaryMarker},
		{name: "canary beats invalid baseline", ownerStatus: 500, owner: `boom`, cross: `{"note":"canary-abc-123"}`, canary: "canary-abc-123", want: Bypassed, wantRule: RuleCanaryMarker},
		{name: "canary absent error body", cross: `{"error":"forbidden"}`, canary: "canary-abc-123", want: Enforced, wantRule: RuleSoft200Error, wantSoft: true},

		// --- unproven 2xx data: inconclusive, never bypassed ---
		{name: "different object", cross: `{"id":99,"owner":"bob","note":"bob private note","balance":5}`, want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "subset field stripped", cross: `{"id":42,"owner":"alice"}`, want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "error field plus foreign data", cross: `{"error":"forbidden","id":99,"note":"someone else note"}`, want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "graphql partial different data", cross: `{"data":{"id":99,"note":"other"},"errors":[{"message":"partial"}]}`, want: Inconclusive, wantRule: RulePartialData, wantSoft: true},
		{name: "large int id differs beyond float53", owner: `{"id":9007199254740993,"note":"private diary entry"}`,
			cross: `{"id":9007199254740992,"note":"private diary entry"}`, want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "lone private message different", cross: `{"message":"alice private reminder text"}`, want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "lone error-report message is content", cross: `{"message":"error report summary for alice account"}`, want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "long text containing forbidden", cross: strings.Repeat("the forbidden city tour notes of alice. ", 10), want: Inconclusive, wantRule: RuleUnproven2xx},
		{name: "generic true both", owner: `true`, cross: `true`, want: Inconclusive},

		// --- invalid baseline: inconclusive ---
		{name: "owner 403 cross 403", ownerStatus: 403, owner: `{"error":"forbidden"}`, crossStatus: 403, cross: `{"error":"forbidden"}`, want: Inconclusive, wantRule: RuleInvalidBaseline},
		{name: "owner soft200 error", owner: `{"error":"forbidden"}`, cross: `{"error":"forbidden"}`, want: Inconclusive, wantRule: RuleInvalidBaseline},
		{name: "owner empty", owner: `{}`, cross: `{}`, want: Inconclusive, wantRule: RuleInvalidBaseline},
		{name: "owner success envelope only", owner: `{"success":true}`, cross: `{"success":true}`, want: Inconclusive, wantRule: RuleInvalidBaseline},
		{name: "owner 500", ownerStatus: 500, owner: `boom`, cross: ownerBody, want: Inconclusive, wantRule: RuleInvalidBaseline},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ownerStatus, owner, crossStatus := tc.ownerStatus, tc.owner, tc.crossStatus
			if ownerStatus == 0 {
				ownerStatus = 200
			}
			if owner == "" {
				owner = ownerBody
			}
			if crossStatus == 0 && tc.name != "transport zero" {
				crossStatus = 200
			}
			got := judge(ownerStatus, owner, crossStatus, tc.cross, tc.canary)
			if got.Verdict != tc.want {
				t.Fatalf("verdict = %s (%s: %s), want %s", got.Verdict, got.Rule, got.Reason, tc.want)
			}
			if tc.wantRule != "" && got.Rule != tc.wantRule {
				t.Fatalf("rule = %s, want %s (reason: %s)", got.Rule, tc.wantRule, got.Reason)
			}
			if got.Soft200 != tc.wantSoft {
				t.Fatalf("soft200 = %v, want %v", got.Soft200, tc.wantSoft)
			}
			if got.Reason == "" {
				t.Fatal("reason must never be empty")
			}
		})
	}
}

// Adversarial / robustness cases that need constructed bodies.
func TestJudgeEnforcementAdversarial(t *testing.T) {
	huge := strings.Repeat("x", MaxParseBytes+1024)

	t.Run("huge body canary at end still proof", func(t *testing.T) {
		got := judge(200, ownerBody, 200, huge+"canary-abc-123", "canary-abc-123")
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("huge identical raw body bypassed", func(t *testing.T) {
		body := `{"id":42,"note":"` + huge + `"}`
		got := judge(200, body, 200, body, "")
		if got.Verdict != Bypassed {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("huge data body no proof inconclusive not bypassed", func(t *testing.T) {
		got := judge(200, ownerBody, 200, `{"id":42,"note":"`+huge+`"}`, "")
		if got.Verdict != Inconclusive || got.Rule != RuleBodyTooLarge {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("huge error head enforced", func(t *testing.T) {
		got := judge(200, ownerBody, 200, `{"error":"forbidden","detail":"`+huge+`"}`, "")
		if got.Verdict != Enforced || got.Rule != RuleSoft200Error {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("huge owner baseline cross error enforced", func(t *testing.T) {
		got := judge(200, `{"id":42,"note":"`+huge+`"}`, 200, `{"error":"forbidden"}`, "")
		if got.Verdict != Enforced {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("deeply nested body no panic inconclusive", func(t *testing.T) {
		deep := strings.Repeat("[", 5000) + "1" + strings.Repeat("]", 5000)
		got := judge(200, ownerBody, 200, deep, "")
		if got.Verdict != Inconclusive {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("malformed json with error word inconclusive", func(t *testing.T) {
		got := judge(200, ownerBody, 200, `{"error": forbidden, "id": 42`, "")
		if got.Verdict == Bypassed {
			t.Fatalf("malformed body must never bypass: %+v", got)
		}
	})
	t.Run("invalid utf8 no panic", func(t *testing.T) {
		got := judge(200, ownerBody, 200, "\xff\xfe{\"error\":\"forbidden\"}", "")
		if got.Verdict == Bypassed {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("canary with regex metachars literal", func(t *testing.T) {
		got := judge(200, ownerBody, 200, `{"note":"a+b.*[x]"}`, "a+b.*[x]")
		if got.Verdict != Bypassed {
			t.Fatalf("got %+v", got)
		}
		got = judge(200, ownerBody, 200, `{"note":"aabxxxx"}`, "a+b.*[x]")
		if got.Verdict == Bypassed {
			t.Fatalf("canary must match literally, got %+v", got)
		}
	})
}

func TestIsSoft200Error(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{200, `{"error":"forbidden"}`, true},
		{201, `{"success":false}`, true},
		{403, `{"error":"forbidden"}`, false}, // hard refusal, not soft
		{200, ownerBody, false},
		{200, `{}`, false}, // empty is enforced but not an error body
		{200, `{"data":null,"errors":[{"message":"x"}]}`, true},
		{500, `{"error":"boom"}`, false},
	}
	for _, tc := range cases {
		if got := IsSoft200Error(Response{tc.status, tc.body}); got != tc.want {
			t.Errorf("IsSoft200Error(%d, %s) = %v, want %v", tc.status, tc.body, got, tc.want)
		}
	}
}
