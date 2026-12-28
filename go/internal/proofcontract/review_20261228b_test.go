package proofcontract

import "testing"

// Review 2026-12-28 second pass (wave AA): double-encoded
// credential carriers. The parameter-name check decoded
// percent-escapes once, so %2574oken=… validated, and
// the free-text credential scan never decoded at all, so
// password%253D… in oracle.detail shipped.
func TestReview20261228bDoubleEncodedCredentialsRefused(t *testing.T) {
	for name, suffix := range map[string]string{
		"double-pct name": "?%2574oken=SUPERSECRETVALUE",
		"triple-pct name": "?%252574oken=SUPERSECRETVALUE",
		"name-carried":    "?password%253DSUPERSECRETVALUE",
	} {
		pack := review20261228Pack()
		pack.Exchanges[1].URL += suffix
		pack.Exchanges[2].URL += suffix
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: double-encoded credential parameter validated", name)
		}
	}
	for name, detail := range map[string]string{
		"double-pct assign": "saw password%253DSUPERSECRETVALUE in the trace",
		"double-pct name":   "saw pass%2577ord=SUPERSECRETVALUE in the trace",
		"entity assign":     "saw password&#61;SUPERSECRETVALUE in the trace",
		"double entity":     "saw password&#38;#61;SUPERSECRETVALUE in the trace",
		"uesc assign":       `saw password\u003dSUPERSECRETVALUE in the trace`,
		"bearer double-pct": "header Bearer%2520SUPERSECRETVALUE",
	} {
		pack := review20261228Pack()
		pack.Oracle.Detail = detail
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: double-encoded credential in detail validated", name)
		}
	}
	// Positive controls: metadata parameters and ordinary
	// prose (including percent prose) stay valid.
	pack := review20261228Pack()
	pack.Exchanges[1].URL += "?token_type=bearer&view=full"
	pack.Exchanges[2].URL += "?token_type=bearer&view=full"
	pack.Oracle.Detail = "the password policy covers 100% of accounts; header Bearer REDACTED"
	if res := Validate(pack); !res.Valid {
		t.Errorf("ordinary pack rejected: %v", res.Problems)
	}
}
