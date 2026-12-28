package readbody

import "testing"

// Review 2026-12-28 second pass: action carriers are
// tokenised (actionType names the action just as action
// does), but the other exact carriers — handler,
// function, fn, act, do — were not, so compound
// spellings naming a destructive handler slipped the
// QUERY gate.
func TestReviewCompoundHandlerCarriers(t *testing.T) {
	for _, body := range []string{
		`{"handlerName":"deleteNote"}`,
		`{"handler_name":"delete"}`,
		`{"functionName":"delete"}`,
		`{"fnName":"removeNote"}`,
		`{"actType":"delete"}`,
		`{"doType":"delete"}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("compound carrier judged safe: %s", body)
		}
	}
	// Positive controls: the same compound carriers
	// naming a read stay safe, and type stays exact-only
	// (documentType is a filter, not an action).
	for _, body := range []string{
		`{"handlerName":"searchNotes"}`,
		`{"functionName":"editor"}`,
		`{"fnName":"search"}`,
		`{"documentType":"post","action":"search"}`,
		`{"contactName":"alice"}`,
	} {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("ordinary compound carrier refused: %s", body)
		}
	}
}
