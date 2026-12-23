package soft200

import (
	"strings"
	"testing"
)

// Added 2026-12-22 hardening wave: this package had no fuzz
// target. Arbitrary status/body/canary inputs must never
// panic, the verdict must stay in the known set, a
// distinctive canary in the cross-identity body is always
// a bypass (a low-entropy canary is not proof; adversarial
// review 2026-12-23), and an
// error-shaped cross body is never a bypass unless the
// canary itself is in it (the marker is the leaked data).
func FuzzJudgeEnforcement(f *testing.F) {
	owner := `{"id":42,"owner":"alice","note":"private canary-object"}`
	f.Add(200, owner, 200, `{"error":"forbidden"}`, "canary-object")
	f.Add(200, owner, 403, `{"error":"forbidden"}`, "")
	f.Add(200, owner, 200, owner, "")
	f.Add(200, owner, 200, `{"success":false,"message":"access denied"}`, "")
	f.Add(200, owner, 200, `{"data":null,"errors":[{"message":"forbidden"}]}`, "")
	f.Add(200, owner, 200, `{"data":{"id":42,"owner":"alice","note":"private canary-object"},"request_id":"r1"}`, "")
	// Envelope-wrapped error payload: the owner's data wrapper
	// holds an error-shaped object and the cross body is that
	// same error object bare. Identical-body proof must not
	// turn an error envelope into a bypass.
	f.Add(200, `{"data":{"error":"forbidden","code":403},"meta_info":"hi"}`,
		200, `{"error":"forbidden","code":403}`, "")
	f.Add(200, owner, 500, "Internal Server Error", "")
	// 1xx is not a final response: it must not fall through
	// to the 2xx body-shape switch and read as enforced.
	f.Add(200, owner, 101, `{"error":"forbidden"}`, "")
	f.Add(0, "", 0, "", "")
	f.Add(200, owner, 200, "Forbidden", "")
	f.Add(200, owner, 200, `{"error":"denied: canary-object"}`, "canary-object")
	f.Add(200, owner, 200, `{"error":"denied: canary\u002dobject"}`, "canary-object")
	f.Add(-1, "\x00\xff", 999, strings.Repeat("[", 500), "x")
	f.Add(200, `{"id":9007199254740993,"owner":"alice"}`, 200,
		`{"id":9007199254740992,"owner":"alice"}`, "")

	f.Fuzz(func(t *testing.T, ownerStatus int, ownerBody string,
		crossStatus int, crossBody, canary string) {
		in := Input{
			Owner:  Response{Status: ownerStatus, Body: ownerBody},
			Cross:  Response{Status: crossStatus, Body: crossBody},
			Canary: canary,
		}
		got := JudgeEnforcement(in)

		switch got.Verdict {
		case Enforced, Bypassed, Inconclusive:
		default:
			t.Fatalf("verdict %q outside the known set (input %+v)", got.Verdict, in)
		}
		switch got.Rule {
		case RuleCanaryMarker, RuleIdenticalBody, RuleRefusedStatus,
			RuleSoft200Error, RuleEmptyResult, RuleNoDataEnvelope,
			RuleInvalidBaseline, RuleServerError, RuleRedirect,
			RuleTransportError, RuleUnproven2xx, RulePartialData,
			RuleBodyTooLarge, RuleAmbiguous4xx, RuleWeakCanary,
			RuleRefusalWithData, RuleOwnerDataInRefusal:
		default:
			t.Fatalf("rule %q outside the known set (input %+v)", got.Rule, in)
		}
		if got.Reason == "" {
			t.Fatalf("empty reason (input %+v)", in)
		}
		if got.Verdict == Bypassed && got.Rule != RuleCanaryMarker &&
			got.Rule != RuleIdenticalBody {
			t.Fatalf("bypassed via non-proof rule %q (input %+v)", got.Rule, in)
		}

		trimmed := strings.TrimSpace(canary)
		canaryInCross := trimmed != "" && containsCanary(crossBody, trimmed)
		if len([]rune(trimmed)) >= MinCanaryLength &&
			!weakCanaryEntropy(trimmed) && canaryInCross {
			// Distinctive canary token in the cross body
			// (raw or encoded, wave 3B boundary rule):
			// always a bypass, whatever the status or
			// body shape.
			if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
				t.Fatalf("canary in cross body but verdict=%q rule=%q (input %+v)",
					got.Verdict, got.Rule, in)
			}
		}
		if shapeOf(crossBody) == shapeError && !canaryInCross &&
			got.Verdict == Bypassed {
			t.Fatalf("error-shaped cross body judged bypassed without canary "+
				"(rule %q, input %+v)", got.Rule, in)
		}
		if got.Soft200 && !(is2xx(crossStatus) && got.Verdict != Bypassed) {
			t.Fatalf("Soft200 set on non-2xx or bypassed result %+v (input %+v)", got, in)
		}
		if again := JudgeEnforcement(in); again != got {
			t.Fatalf("JudgeEnforcement not deterministic: %+v vs %+v", got, again)
		}
		// IsSoft200Error must agree with the shape judge.
		if want := is2xx(crossStatus) && shapeOf(crossBody) == shapeError; IsSoft200Error(in.Cross) != want {
			t.Fatalf("IsSoft200Error disagrees for %+v", in.Cross)
		}
	})
}
