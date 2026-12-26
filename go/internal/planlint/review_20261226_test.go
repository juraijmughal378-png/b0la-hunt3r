package planlint

// Review 2026-12-26 adversarial pins: credential-bearing
// leg URLs, markerless-delete target binding, function
// cross-origin verify/restore legs, new destructive
// action/tunnel spellings, a QUERY body hiding an action
// beside a GraphQL envelope key, and an expect value
// reflected through verify_url.

import (
	"strings"
	"testing"
)

func TestReview20261226CredentialLegURLs(t *testing.T) {
	for _, rawURL := range []string{
		"https://lab.example/api/notes/1?access_token=sekritvalue",
		"https://lab.example/api/notes/1?api_key=sekritvalue",
		"https://lab.example/api/notes/1;session=sekritvalue",
		"https://lab.example/api/notes/1?next=/x&password=sekritvalue",
		"https://lab.example/api/notes/1?%61ccess_token=sekritvalue",
	} {
		c := validRead()
		c.ReadURL = rawURL
		problems := lintOne(t, c)
		wantProblem(t, problems, SeverityError, "credential")
		for _, p := range problems {
			if strings.Contains(p.Message, "sekritvalue") {
				t.Fatalf("credential value echoed: %+v", p)
			}
		}
	}
	// Function recorded request carrying a token query.
	f := validFunction()
	f.URL = "https://lab.example/admin/users?token=sekritvalue"
	wantProblem(t, lintOne(t, f), SeverityError, "credential")
	// Ordinary query parameters stay clean.
	c := validRead()
	c.ReadURL = "https://lab.example/api/notes/1?view=full&author_id=7&monkey=1"
	if problems := lintOne(t, c); len(problems) != 0 {
		t.Fatalf("ordinary query flagged: %+v", problems)
	}
}

func validMarkerless() Check {
	return Check{
		Name:              "delete-basket-item",
		Kind:              "markerless-delete",
		ReadURL:           "https://lab.example/rest/basket/1",
		WriteMethod:       "DELETE",
		WriteURL:          "https://lab.example/api/BasketItems/12",
		ObjectToken:       `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken:      `"BasketItem":{"id":99,"BasketId":14`,
		SecondWriteURL:    "https://lab.example/api/BasketItems/13",
		SecondObjectToken: `"BasketItem":{"id":13,"BasketId":14`,
	}
}

func TestReview20261226MarkerlessBinding(t *testing.T) {
	if problems := lintOne(t, validMarkerless()); len(problems) != 0 {
		t.Fatalf("valid markerless flagged: %+v", problems)
	}
	cases := map[string]func(*Check){
		"write cross-host": func(c *Check) {
			c.WriteURL = "https://other.example/api/BasketItems/12"
		},
		"write id not token id": func(c *Check) {
			c.WriteURL = "https://lab.example/api/BasketItems/77"
		},
		"write query carrier": func(c *Check) {
			c.WriteURL = "https://lab.example/api/BasketItems/12?id=99"
		},
		"second cross-host": func(c *Check) {
			c.SecondWriteURL = "https://other.example/api/BasketItems/13"
		},
		"second id not token id": func(c *Check) {
			c.SecondWriteURL = "https://lab.example/api/BasketItems/78"
		},
		"second query carrier": func(c *Check) {
			c.SecondWriteURL = "https://lab.example/api/BasketItems/13?id=99"
		},
		"object equals control": func(c *Check) {
			c.ControlToken = c.ObjectToken
		},
		"second equals control": func(c *Check) {
			c.SecondObjectToken = c.ControlToken
			c.SecondWriteURL = "https://lab.example/api/BasketItems/99"
		},
	}
	for name, mutate := range cases {
		c := validMarkerless()
		mutate(&c)
		if !HasErrors(lintOne(t, c)) {
			t.Errorf("%s: markerless plan accepted clean: %+v", name, lintOne(t, c))
		}
	}
}

func TestReview20261226FunctionCrossOriginLegs(t *testing.T) {
	f := validFunction()
	f.Method = "POST"
	f.VerifyURL = "https://other.example/admin/state"
	f.RestoreURL = "https://third.example/admin/reset"
	wantProblem(t, lintOne(t, f), SeverityWarning, "different origin")

	f.VerifyURL = "https://lab.example/admin/state"
	f.RestoreURL = "https://lab.example/admin/reset"
	if problems := lintOne(t, f); len(problems) != 0 {
		t.Fatalf("same-origin function flagged: %+v", problems)
	}
}

func TestReview20261226DestructiveDisguises(t *testing.T) {
	for _, rawURL := range []string{
		"https://lab.example/api/users/1/promote",
		"https://lab.example/api/users/1/impersonate",
		"https://lab.example/api/users/1/ban",
		"https://lab.example/api/notes/1/unpublish",
		"https://lab.example/api/notes/1?action=promote",
		"https://lab.example/api/notes/1?http_method_override=DELETE",
		"https://lab.example/api/notes/1?x-http-method-override=DELETE",
		"https://lab.example/api/notes/1?x_http_method_override=DELETE",
	} {
		c := validRead()
		c.ReadURL = rawURL
		wantProblem(t, lintOne(t, c), SeverityError, "destructive action")
	}
	c := validRead()
	c.ReadURL = "https://lab.example/api/notes/1/promoted-items"
	if problems := lintOne(t, c); len(problems) != 0 {
		t.Fatalf("promoted-items read flagged: %+v", problems)
	}
}

func TestReview20261226QueryBodyMixedEnvelope(t *testing.T) {
	c := validRead()
	c.ReadMethod = "QUERY"
	c.ReadBody = `{"query":"{ me { id } }","action":"delete"}`
	if !HasErrors(lintOne(t, c)) {
		t.Fatalf("QUERY mixed envelope accepted clean: %+v", lintOne(t, c))
	}
	// A plain GraphQL query envelope stays clean.
	c.ReadBody = `{"query":"query { me { id } }","variables":{"id":1}}`
	if problems := lintOne(t, c); len(problems) != 0 {
		t.Fatalf("GraphQL query envelope flagged: %+v", problems)
	}
}

func TestReview20261226ExpectReflectedInVerifyURL(t *testing.T) {
	f := validFunction()
	f.Method = "POST"
	f.VerifyURL = "https://lab.example/admin/state?q=root-note-value"
	f.RestoreURL = "https://lab.example/admin/reset"
	wantProblem(t, lintOne(t, f), SeverityError, "verify_url")

	f.VerifyURL = "https://lab.example/admin/state"
	if problems := lintOne(t, f); len(problems) != 0 {
		t.Fatalf("clean verify flagged: %+v", problems)
	}
}
