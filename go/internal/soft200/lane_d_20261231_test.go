package soft200

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Lane D 2026-12-31, soft-200 shapes: real-world error
// envelopes whose bookkeeping keys were not in metaKeys
// (GitHub documentation_url, Twilio more_info, a bare
// reason/cause) read as data, so a clean refusal judged
// inconclusive instead of enforced; and a fullwidth
// underscore in error＿code folded to nothing the meta
// list knew. Positive control: the same envelope carrying
// a substantive private field is never enforced.
func TestLaneD20261231RealErrorEnvelopeShapes(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"note":"owner private diary entry for friday"}`}
	refusals := []string{
		`{"message":"Not Found","documentation_url":"https://docs.github.com/rest"}`,
		`{"code":20403,"message":"Forbidden","more_info":"https://www.twilio.com/docs/errors/20403","status":403}`,
		`{"error":"forbidden","reason":"not the owner"}`,
		`{"error_code":403,"cause":"permission denied"}`,
		`{"error＿code":403,"message":"Forbidden"}`,
		`{"error code":403,"message":"Forbidden"}`,
		`{"status":403,"error":"Forbidden","hint":"sign in as the owner"}`,
		`{"𝐞𝐫𝐫𝐨𝐫":"forbidden"}`,
	}
	for _, body := range refusals {
		r := JudgeEnforcement(Input{Owner: owner, Cross: Response{Status: 200, Body: body}})
		if r.Verdict != Enforced || !r.Soft200 {
			t.Errorf("cross %s = %+v, want enforced soft-200", body, r)
		}
		if !IsSoft200Error(Response{Status: 200, Body: body}) {
			t.Errorf("IsSoft200Error(%s) = false, want true", body)
		}
	}
	leak := `{"message":"Not Found","documentation_url":"https://docs.example.test","note":"owner private diary entry for friday"}`
	r := JudgeEnforcement(Input{Owner: owner, Cross: Response{Status: 200, Body: leak}})
	if r.Verdict == Enforced {
		t.Errorf("error envelope carrying owner note judged enforced: %+v", r)
	}
}

// A body that is not quite JSON (trailing bracket) must not
// be read as the JSON it nearly is: parseJSON's dec.More()
// check accepted {"error":"forbidden"}] as a clean error
// envelope, judging enforced on malformed evidence.
// Positive control: the well-formed envelope still enforces.
func TestLaneD20261231TrailingBracketNotJSON(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"note":"owner private diary entry for friday"}`}
	for _, body := range []string{
		`{"error":"forbidden"}]`,
		`{"error":"forbidden"}}`,
		`{"success":false,"data":null}]`,
	} {
		r := JudgeEnforcement(Input{Owner: owner, Cross: Response{Status: 200, Body: body}})
		if r.Verdict == Enforced {
			t.Errorf("malformed cross %s judged enforced: %+v", body, r)
		}
	}
	r := JudgeEnforcement(Input{Owner: owner,
		Cross: Response{Status: 200, Body: `{"error":"forbidden"}`}})
	if r.Verdict != Enforced {
		t.Errorf("well-formed refusal = %+v, want enforced", r)
	}
}

// Canary encodings a response pipeline applies: split by
// inline markup, base64 line-wrapped (MIME) or
// percent-encoded. Each is the same leaked marker.
// Positive control: a different marker stays unproven.
func TestLaneD20261231CanaryEncodingSiblings(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	b64 := base64.StdEncoding.EncodeToString([]byte(canary))
	wrapped := b64[:20] + "\r\n" + b64[20:]
	pct := strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(b64)
	for _, body := range []string{
		`{"note":"canary-<b>7f3a9b2c</b>-private-marker"}`,
		`{"note":"` + wrapped + `"}`,
		`{"note":"` + pct + `"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed || r.Rule != RuleCanaryMarker {
			t.Errorf("cross %s = %+v, want canary bypass", body, r)
		}
	}
	r := JudgeEnforcement(Input{Owner: owner,
		Cross:  Response{Status: 200, Body: `{"note":"canary-00000000-private-marker"}`},
		Canary: canary})
	if r.Verdict == Bypassed {
		t.Errorf("different marker judged bypass: %+v", r)
	}
}

// Weak-canary spellings one digit past the listed ones
// (qwerty1234, password1234) are still boilerplate, not
// proof. Positive control: a high-entropy marker proves.
func TestLaneD20261231WeakCanarySiblings(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"note":"owner private diary entry"}`}
	for _, canary := range []string{"qwerty1234", "password1234", "letmein1234", "changeme123"} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross:  Response{Status: 200, Body: `{"hint":"` + canary + `"}`},
			Canary: canary})
		if r.Verdict != Inconclusive || r.Rule != RuleWeakCanary {
			t.Errorf("weak canary %q = %+v, want inconclusive weak-canary", canary, r)
		}
	}
}

// Identity echo / shared template: an identical generic
// template (id, role, plan, echoed identity) proves
// nothing, and a shared template differing only in the
// private field is inconclusive, never bypassed. Positive
// control: identical substantive private body bypasses.
func TestLaneD20261231IdentityEchoTemplate(t *testing.T) {
	generic := `{"id":42,"role":"user","plan":"premium","viewer":"cross-identity","status":"active"}`
	r := JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: generic},
		Cross: Response{Status: 200, Body: generic},
	})
	if r.Verdict == Bypassed {
		t.Errorf("identical generic template judged bypass: %+v", r)
	}
	owner := `{"id":42,"role":"user","plan":"premium","note":"owner private diary entry for friday"}`
	cross := `{"id":43,"role":"user","plan":"premium","note":"cross own shopping list for saturday"}`
	r = JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: owner},
		Cross: Response{Status: 200, Body: cross},
	})
	if r.Verdict != Inconclusive {
		t.Errorf("shared template, different private field = %+v, want inconclusive", r)
	}
	r = JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: owner},
		Cross: Response{Status: 200, Body: owner},
	})
	if r.Verdict != Bypassed {
		t.Errorf("identical private body = %+v, want bypassed", r)
	}
}

// Wave 2: batch probes whose status contradicts their
// element outcomes, and error envelopes in GraphQL /
// problem+json dress. A 403 batch probe claiming a
// foreign element returned is inconsistent evidence: it
// must not manufacture a pattern (ForeignLeaked may
// still report the claim). Positive control: the same
// probes at 200 classify first-element-only.
func TestLaneD20261231BatchStatusContradiction(t *testing.T) {
	ownFirst := BatchProbe{Status: 200, Elements: []BatchElement{
		{ID: "own-1", Outcome: OutcomeReturned},
		{ID: "foreign-1", Foreign: true, Outcome: OutcomeReturned},
	}}
	foreignFirst := BatchProbe{Status: 200, Elements: []BatchElement{
		{ID: "foreign-1", Foreign: true, Outcome: OutcomeOmitted},
		{ID: "own-1", Outcome: OutcomeReturned},
	}}
	if r := JudgeBatch([]BatchProbe{ownFirst, foreignFirst}); r.Pattern != PatternFirstElementOnly {
		t.Fatalf("200 probes = %+v, want first-element-only", r)
	}
	refused := ownFirst
	refused.Status = 403
	r := JudgeBatch([]BatchProbe{refused, foreignFirst})
	if r.Pattern == PatternFirstElementOnly || r.Pattern == PatternNoEnforcement {
		t.Errorf("403 probe claiming returned foreign manufactured pattern: %+v", r)
	}
}

func TestLaneD20261231GraphQLAndProblemShapes(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"note":"owner private diary entry for friday"}`}
	for _, body := range []string{
		`{"data":null,"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}`,
		`{"type":"about:blank","title":"Forbidden","status":403,"detail":"not the owner"}`,
		`{"errors":[{"status":"403","title":"Forbidden","detail":"not the owner"}]}`,
		`{"success":false,"error":{"code":403,"message":"Forbidden"}}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner, Cross: Response{Status: 200, Body: body}})
		if r.Verdict != Enforced || !r.Soft200 {
			t.Errorf("cross %s = %+v, want enforced soft-200", body, r)
		}
	}
	// Partial GraphQL: data beside errors is never enforced.
	partial := `{"data":{"note":"someone else shopping list"},"errors":[{"message":"Forbidden"}]}`
	r := JudgeEnforcement(Input{Owner: owner, Cross: Response{Status: 200, Body: partial}})
	if r.Verdict == Enforced {
		t.Errorf("partial GraphQL judged enforced: %+v", r)
	}
}

// Wave 3: identity echo beside identical private data.
// The viewer field echoes whoever asked, so it differs
// between owner and cross fetches of the same object;
// that difference alone must not defeat identical-body
// proof when the private content is identical. Positive
// control: different private content stays inconclusive.
func TestLaneD20261231ViewerEchoBesidePrivateBody(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"viewer":"alice-owner","note":"owner private diary entry for friday"}`}
	cross := Response{Status: 200, Body: `{"id":42,"viewer":"bob-cross","note":"owner private diary entry for friday"}`}
	if r := JudgeEnforcement(Input{Owner: owner, Cross: cross}); r.Verdict != Bypassed {
		t.Errorf("viewer echo beside identical private note = %+v, want bypassed", r)
	}
	other := Response{Status: 200, Body: `{"id":43,"viewer":"bob-cross","note":"bob own shopping list for saturday"}`}
	if r := JudgeEnforcement(Input{Owner: owner, Cross: other}); r.Verdict == Bypassed {
		t.Errorf("different private note judged bypass: %+v", r)
	}
}

// Wave 4: a canary inside an error envelope still
// proves receipt (the marker itself leaked), while a
// canary in a declared-public served object does not
// prove unauthorised receipt. Positive control: canary
// in a private object bypasses.
func TestLaneD20261231CanaryEnvelopeVsPublic(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	r := JudgeEnforcement(Input{Owner: owner, Canary: canary,
		Cross: Response{Status: 200, Body: `{"error":"forbidden","detail":"` + canary + `"}`}})
	if r.Verdict != Bypassed {
		t.Errorf("canary in error envelope = %+v, want bypassed", r)
	}
	r = JudgeEnforcement(Input{Owner: owner, Canary: canary,
		Cross: Response{Status: 200, Body: `{"id":42,"visibility":"public","note":"` + canary + `"}`}})
	if r.Verdict == Bypassed {
		t.Errorf("canary in declared-public object judged bypass: %+v", r)
	}
	r = JudgeEnforcement(Input{Owner: owner, Canary: canary,
		Cross: Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}})
	if r.Verdict != Bypassed {
		t.Errorf("canary in private object = %+v, want bypassed", r)
	}
}

// Wave 5 property sweep: no error/empty/no-data cross
// shape ever bypasses without a canary, and judging is
// deterministic across repeats.
func TestLaneD20261231JudgeInvariantSweep(t *testing.T) {
	owner := Response{Status: 200, Body: `{"id":42,"note":"owner private diary entry for friday"}`}
	crosses := []string{
		`{"error":"forbidden"}`, `{"success":false}`, `{}`,
		`[]`, `null`, `{"data":null}`, `{"data":[]}`,
		`{"message":"Not Found","documentation_url":"https://docs.example.test"}`,
		`{"errors":[{"message":"Forbidden"}]}`,
		"Forbidden", "", `{"items":[],"total":0}`,
	}
	for _, body := range crosses {
		for i := 0; i < 3; i++ {
			r := JudgeEnforcement(Input{Owner: owner,
				Cross: Response{Status: 200, Body: body}})
			if r.Verdict == Bypassed {
				t.Fatalf("error/empty cross %q bypassed: %+v", body, r)
			}
		}
	}
}

// BenchmarkLaneD20261231NestedCollision mirrors the
// wave-12C timing shape so the judge's cost on it is
// measurable, not guessed.
func BenchmarkLaneD20261231NestedCollision(b *testing.B) {
	body := `{"note":"someone private diary text"}`
	for i := 0; i < 12; i++ {
		body = `{"data":` + body + `,"DATA":` + body + `}`
	}
	owner := Response{Status: 200, Body: `{"id":42,"note":"owner private diary entry for friday"}`}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}})
	}
}
