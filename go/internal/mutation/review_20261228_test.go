package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 adversarial wave B: a GraphQL
// mutation over a safe verb was classified safe/read,
// and credential fields were swapped/carried by the
// type-flip and content-type operators.
func TestReview20261228GraphQLMutationNotSafe(t *testing.T) {
	ex := models.Exchange{
		IdentityLabel: "alice", Method: "QUERY",
		URL:         "http://127.0.0.1/graphql",
		RequestBody: `{"query":"mutation { deleteUser(id: 42) }","variables":{"id":42}}`,
	}
	for _, m := range Mutate(ex, "42", "99") {
		if m.SafetyClass != SafetyDestructive || !m.RequiresAllowWrites {
			t.Errorf("GraphQL mutation variant labelled safe: %+v", m)
		}
	}
	if err := ValidatePlanEntry(PlanEntry{
		Kind: KindIDSwapAll, Method: "QUERY", URL: "http://127.0.0.1/graphql",
		Body: ex.RequestBody, SafetyClass: SafetySafe, OracleJudge: JudgeRead,
	}); err == nil {
		t.Error("hand-built safe GraphQL mutation entry validated")
	}
	// Positive control: a GraphQL query stays safe.
	q := ex
	q.RequestBody = `{"query":"query { user(id: 42) }","variables":{"id":42}}`
	for _, m := range Mutate(q, "42", "99") {
		if m.SafetyClass == SafetyDestructive {
			t.Errorf("GraphQL query variant labelled destructive: %+v", m)
		}
	}
}

func TestReview20261228CredentialFieldsNotSwappedOrCarried(t *testing.T) {
	ex := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL:         "http://127.0.0.1/users/42",
		RequestBody: `{"access_token":"42","password":42,"user_id":"42"}`,
	}
	for _, e := range IDSwapVariantPlan(ex, "42", "99") {
		if strings.Contains(e.Body, `"access_token":99`) ||
			strings.Contains(e.Body, `"access_token":"99"`) ||
			strings.Contains(e.Body, `"password":"99"`) ||
			strings.Contains(e.Body, `"password":99`) {
			t.Errorf("credential field swapped: %s", e.Body)
		}
	}
	ex2 := models.Exchange{
		IdentityLabel: "alice", Method: "PUT",
		URL:         "http://127.0.0.1/users/42",
		RequestBody: `{"session_id":"SESSSECRET","user_id":"42"}`,
	}
	for _, e := range ContentTypeSwapPlan(ex2) {
		if strings.Contains(e.Body, "SESSSECRET") {
			t.Errorf("session secret carried into plan: %s", e.Body)
		}
		for _, f := range e.Fields {
			if f == "session_id" {
				t.Errorf("session_id listed as carried field: %+v", e)
			}
		}
	}
}
