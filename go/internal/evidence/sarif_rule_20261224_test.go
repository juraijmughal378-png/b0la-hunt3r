package evidence

import "testing"

// Lane AY (2026-12-24): SARIF refuses a pack claiming
// confirmed beside a known non-confirming rule — the
// oracle downgraded/refused, so no dashboard result.
func TestPackSARIFRefusesNonConfirmingRule(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{
		"graphql_binding_mismatch", "shared-baseline",
		"function_binding_unbound", "access_refused",
	} {
		bad := pack
		bad.Contract.Oracle.Rule = rule
		if _, err := bad.SARIF(); err == nil {
			t.Errorf("rule %q beside confirmed produced SARIF", rule)
		}
	}
	if _, err := pack.SARIF(); err != nil {
		t.Fatalf("confirming pack refused: %v", err)
	}
}
