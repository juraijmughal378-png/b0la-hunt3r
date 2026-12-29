package soft200

import "testing"

// Review 2026-12-29 (lane F): a canary split by invisible
// format characters (zero-width, soft hyphen, word
// joiner, braille blank, a combining mark) or served
// upper-cased read as inconclusive although the html /
// percent / base64 encodings already counted as proof;
// and shared:true / visibility:"shared" / access:"public"
// declarations did not downgrade like public:true does.
func TestReview20261229CanaryFormatSplitAndCase(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"zwsp":        `{"note":"canary-7f3a` + "\u200b" + `9b2c-private-marker"}`,
		"zwnj":        `{"note":"canary-7f3a` + "\u200c" + `9b2c-private-marker"}`,
		"soft hyphen": `{"note":"canary-7f3a` + "\u00ad" + `9b2c-private-marker"}`,
		"word joiner": `{"note":"canary-7f3a` + "\u2060" + `9b2c-private-marker"}`,
		"braille":     `{"note":"canary-7f3a` + "\u2800" + `9b2c-private-marker"}`,
		"combining":   `{"note":"canary-7f3a` + "\u0301" + `9b2c-private-marker"}`,
		"upper":       `{"note":"CANARY-7F3A9B2C-PRIVATE-MARKER"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed {
			t.Errorf("%s: verdict %s (%s), want bypassed", name, r.Verdict, r.Rule)
		}
	}
	// Positive control: a different marker stays unproven.
	r := JudgeEnforcement(Input{Owner: owner,
		Cross:  Response{Status: 200, Body: `{"note":"canary-00000000-private-marker"}`},
		Canary: canary})
	if r.Verdict == Bypassed {
		t.Errorf("different marker: verdict %s, want not bypassed", r.Verdict)
	}
}

func TestReview20261229SharedDeclarationsDowngrade(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"shared true":       `{"note":"` + canary + `","shared":true}`,
		"isShared":          `{"note":"` + canary + `","isShared":true}`,
		"is_shared":         `{"note":"` + canary + `","is_shared":true}`,
		"visibility shared": `{"note":"` + canary + `","visibility":"shared"}`,
		"access public":     `{"note":"` + canary + `","access":"public"}`,
		"sharedWith string": `{"note":"` + canary + `","sharedWith":"bob"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Inconclusive || r.Rule != RuleCanaryDeclaredPublic {
			t.Errorf("%s: verdict %s (%s), want inconclusive declared-public",
				name, r.Verdict, r.Rule)
		}
	}
	// Positive controls: shared:false / private stay proof.
	for name, body := range map[string]string{
		"shared false":       `{"note":"` + canary + `","shared":false}`,
		"visibility private": `{"note":"` + canary + `","visibility":"private"}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed {
			t.Errorf("%s: verdict %s (%s), want bypassed", name, r.Verdict, r.Rule)
		}
	}
}
