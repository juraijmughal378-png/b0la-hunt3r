package soft200

// Lane E 2026-12-23: the batch mislabelled-ID reason
// quoted the element ID verbatim (an ID can be a signed
// token), and encoded canary / owner-value spellings
// (base64, hex, percent, HTML entity) slipped past the
// proof and partial-leak scans into an enforced verdict.
// Fake secrets are assembled at runtime only.

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestLaneEBatchMislabelledIDNotEchoed(t *testing.T) {
	secret := strings.Repeat("aB3x", 8)
	res := JudgeBatch([]BatchProbe{
		{Status: 200, Elements: []BatchElement{
			{ID: secret, Foreign: false, Outcome: OutcomeReturned},
		}},
		{Status: 200, Elements: []BatchElement{
			{ID: secret, Foreign: true, Outcome: OutcomeReturned},
		}},
	})
	if res.Rule != RuleBatchMislabelled {
		t.Fatalf("rule = %q, want %q", res.Rule, RuleBatchMislabelled)
	}
	if strings.Contains(res.Reason, secret) {
		t.Errorf("reason echoes the element ID verbatim: %q", res.Reason)
	}
	if !res.ForeignLeaked {
		t.Error("ForeignLeaked lost on the mislabelled path")
	}
	// Deterministic: same input, same reason.
	again := JudgeBatch([]BatchProbe{
		{Status: 200, Elements: []BatchElement{
			{ID: secret, Foreign: true, Outcome: OutcomeReturned},
		}},
		{Status: 200, Elements: []BatchElement{
			{ID: secret, Foreign: false, Outcome: OutcomeReturned},
		}},
	})
	if again.Reason != res.Reason {
		t.Errorf("reason not deterministic across probe order: %q vs %q", res.Reason, again.Reason)
	}
}

func TestLaneEEncodedCanaryIsProof(t *testing.T) {
	canary := "canary-9f27-axq"
	owner := Response{Status: 200, Body: `{"id":1,"note":"` + canary + `"}`}
	for name, encoded := range map[string]string{
		"base64 std": base64.StdEncoding.EncodeToString([]byte(canary)),
		"base64 raw": base64.RawStdEncoding.EncodeToString([]byte(canary)),
		"base64 url": base64.URLEncoding.EncodeToString([]byte(canary)),
		"hex":        hex.EncodeToString([]byte(canary)),
		"hex upper":  strings.ToUpper(hex.EncodeToString([]byte(canary))),
	} {
		res := JudgeEnforcement(Input{
			Owner:  owner,
			Cross:  Response{Status: 200, Body: `{"error":"forbidden","ref":"` + encoded + `"}`},
			Canary: canary,
		})
		if res.Verdict != Bypassed || res.Rule != RuleCanaryMarker {
			t.Errorf("%s: verdict/rule = %s/%s, want bypassed/%s (reason %q)",
				name, res.Verdict, res.Rule, RuleCanaryMarker, res.Reason)
		}
	}
}

func TestLaneEEncodedOwnerValueInRefusal(t *testing.T) {
	owner := Response{Status: 200, Body: `{"title":"private-note-9f27","id":1}`}
	for name, crossBody := range map[string]string{
		"percent": `{"error":"denied private%2Dnote%2D9f27"}`,
		"entity":  `{"error":"denied private&#45;note&#45;9f27"}`,
	} {
		res := JudgeEnforcement(Input{
			Owner: owner,
			Cross: Response{Status: 403, Body: crossBody},
		})
		if res.Verdict != Inconclusive || res.Rule != RuleOwnerDataInRefusal {
			t.Errorf("%s: verdict/rule = %s/%s, want inconclusive/%s",
				name, res.Verdict, res.Rule, RuleOwnerDataInRefusal)
		}
	}
}
