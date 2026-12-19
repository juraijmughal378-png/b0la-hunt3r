package planlint

import (
	"testing"
)

func TestPlanLintGraphQLReadLeg(t *testing.T) {
	good := `{"checks":[{"name":"gql read","kind":"read","read_url":"http://127.0.0.1:4000/graphql","read_method":"POST","read_body":"{\"query\":\"query { node { id } }\"}"}]}`
	plan, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Lint(plan) {
		if p.Severity == SeverityError {
			t.Fatalf("good plan error: %+v", p)
		}
	}
	for _, bad := range []string{
		`{"checks":[{"name":"m","kind":"read","read_url":"http://127.0.0.1:4000/graphql","read_method":"POST","read_body":"{\"query\":\"mutation { deleteDocument { id } }\"}"}]}`,
		`{"checks":[{"name":"m","kind":"read","read_url":"http://127.0.0.1:4000/graphql","read_method":"DELETE"}]}`,
		`{"checks":[{"name":"m","kind":"read","read_url":"http://127.0.0.1:4000/graphql","read_method":"POST","read_body":"{\"query\":\"query { node(id: \\\"{{marker}}\\\") { id } }\"}"}]}`,
	} {
		plan, err := Parse([]byte(bad))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, p := range Lint(plan) {
			if p.Severity == SeverityError {
				found = true
			}
		}
		if !found {
			t.Fatalf("bad plan passed lint: %s", bad)
		}
	}
}
