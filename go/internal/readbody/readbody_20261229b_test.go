package readbody

import "testing"

// Lane AN 2026-12-29 second pass, vocabulary: withdraw,
// redeem, checkout and subscribe/unsubscribe move money,
// consume one-time value or change membership, but neither
// destructive set knew them, so they rode a QUERY read leg
// as ordinary filter keys / action values. Claim/reserve
// are action-value verbs only (claimStatus stays a filter).
func TestReview29bMoneyAndMembershipVerbsRefused(t *testing.T) {
	for _, body := range []string{
		`{"withdraw":1}`,
		`{"redeemCoupon":1}`,
		`{"checkout":1}`,
		`{"subscribe":1}`,
		`{"unsubscribe":1}`,
		`{"action":"withdraw"}`,
		`{"action":"redeem"}`,
		`{"action":"checkout"}`,
		`{"action":"claim"}`,
		`{"action":"reserve"}`,
		`{"action":"subscribe"}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want refused", body)
		}
	}
	// Positive controls: ordinary filters and read actions
	// stay approved, known destructive spellings stay refused.
	for _, body := range []string{
		`{"claimStatus":"open"}`,
		`{"reservationStatus":"held"}`,
		`{"action":"search"}`,
		`{"query":"query { me }"}`,
	} {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = false, want approved", body)
		}
	}
	if IsSafeReadBody("QUERY", `{"action":"delete"}`) {
		t.Error("known destructive action regressed")
	}
}
