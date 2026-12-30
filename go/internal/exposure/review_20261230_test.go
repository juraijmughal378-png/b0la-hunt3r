package exposure

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"testing"
)

// Lane T wave3 2026-12-30: duplicate JSON keys were judged
// last-wins by the parser, so a real password followed by a
// masked duplicate (or a whole duplicate object branch)
// vanished — a parser differential, judged worst-first like
// jwtclaims/jwtalg already judge duplicate keys. Empty
// containers and space-grouped masks also claimed material,
// and a colon credential pair in an identity label printed
// verbatim.
func TestReview20261230DuplicateKeysWorstFirst(t *testing.T) {
	for _, body := range []string{
		`{"password":"realvalue1","password":"********"}`,
		`{"password":"********","password":"realvalue1"}`,
		`{"user":{"password":"realvalue1"},"user":{"name":"x"}}`,
		`{"user":{"name":"x"},"user":{"password":"realvalue1"}}`,
	} {
		r := ScanExchanges([]models.Exchange{defaultExchange(body)}, nil)
		found := false
		for _, f := range r.Findings {
			if f.Kind == "sensitive_field" {
				found = true
			}
		}
		if !found {
			t.Errorf("duplicate-key body %s: no sensitive_field in %+v", body, r.Findings)
		}
	}
	// An undeclared field inside a shadowed duplicate
	// branch is likewise still seen.
	r := ScanExchanges([]models.Exchange{defaultExchange(
		`{"name":{"undeclaredInner":1},"name":"x"}`)}, spec())
	found := false
	for _, f := range r.Findings {
		found = found || f.Kind == "undeclared_field" &&
			f.FieldPath == "name.undeclaredInner"
	}
	if !found {
		t.Errorf("shadowed undeclared branch: %+v", r.Findings)
	}
	// Positive controls: masked duplicates stay quiet, a
	// plain real password still fires exactly once.
	r = ScanExchanges([]models.Exchange{defaultExchange(`{"password":"********","password":"********"}`)}, nil)
	if len(r.Findings) != 0 {
		t.Errorf("masked duplicates: findings %+v, want none", r.Findings)
	}
	r = ScanExchanges([]models.Exchange{defaultExchange(`{"password":"realvalue1"}`)}, nil)
	if len(r.Findings) != 1 || r.Findings[0].Kind != "sensitive_field" {
		t.Errorf("plain password: findings %+v, want one sensitive_field", r.Findings)
	}
}

func TestReview20261230EmptyContainerNotMaterial(t *testing.T) {
	for _, body := range []string{
		`{"password":[null]}`, `{"password":[""]}`,
		`{"password":[false]}`, `{"password":{"value":""}}`,
		`{"password":"•••• ••••"}`, `{"password":[[null],{"x":false}]}`,
	} {
		r := ScanExchanges([]models.Exchange{defaultExchange(body)}, nil)
		if len(r.Findings) != 0 {
			t.Errorf("empty-material body %s: findings %+v, want none", body, r.Findings)
		}
	}
	// Positive control: a container carrying a real value
	// is still material.
	r := ScanExchanges([]models.Exchange{defaultExchange(`{"password":["realvalue1"]}`)}, nil)
	if len(r.Findings) != 1 {
		t.Errorf("container with value: findings %+v, want one", r.Findings)
	}
}

func TestReview20261230ColonCredentialPairLabelRedacted(t *testing.T) {
	r := ScanExchanges([]models.Exchange{exchange("alice password:hunter2x", "GET",
		"https://api.example.test/me", 200, `{"password":"realvalue1"}`)}, nil)
	if len(r.Findings) != 1 {
		t.Fatalf("findings %+v, want one", r.Findings)
	}
	if strings.Contains(r.Findings[0].IdentityLabel, "hunter2x") {
		t.Errorf("identity label leaked credential pair: %q", r.Findings[0].IdentityLabel)
	}
	// Positive control: an ordinary label survives.
	r = ScanExchanges([]models.Exchange{defaultExchange(`{"password":"realvalue1"}`)}, nil)
	if len(r.Findings) != 1 || r.Findings[0].IdentityLabel != "alice" {
		t.Errorf("ordinary label: %+v", r.Findings)
	}
}
