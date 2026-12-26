package ownership

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewExchange(label, method, url, respBody string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: url,
		Status: 200, ResponseBody: respBody}
}

// Wave-6 review: identity labels were neither folded nor
// redacted — a math-bold twin split one owner (fabricating a
// conflict) and secret/comma labels printed verbatim.
func TestReviewLabelFoldAndRedaction(t *testing.T) {
	m := NewOwnershipMap()
	m.Observe(reviewExchange("alice", "GET", "http://lab/api/notes/42", `{"id":42,"title":"mine"}`))
	m.Observe(reviewExchange("𝐚lice", "GET", "http://lab/api/notes/42", `{"id":42,"title":"mine"}`))
	if len(m.Conflicts()) != 0 {
		t.Fatalf("twin fabricated conflict: %v", m.Conflicts())
	}
	secret := "whsec_" + strings.Repeat("x", 24)
	m2 := NewOwnershipMap()
	m2.Observe(reviewExchange(secret, "GET", "http://lab/api/notes/43", `{"id":43,"title":"x"}`))
	m2.Observe(reviewExchange("alice,bob", "GET", "http://lab/api/notes/44", `{"id":44,"title":"y"}`))
	for _, obj := range m2.AllObjects() {
		if strings.Contains(obj.OwnerLabel, "whsec_") ||
			strings.Contains(obj.OwnerLabel, ",") {
			t.Errorf("label printed verbatim: %q", obj.OwnerLabel)
		}
	}
}

// Disguised ID field (zero-width in owner_id) was not an ID
// field, so an envelope shell counted as object content and
// identical shells marked the object shared.
func TestReviewDisguisedIDFieldShellNotShared(t *testing.T) {
	m := NewOwnershipMap()
	body := `{"id":42,"owner_id\u200b":7,"success":true}`
	m.Observe(reviewExchange("alice", "GET", "http://lab/api/notes/42", body))
	m.Observe(reviewExchange("bob", "GET", "http://lab/api/notes/42", body))
	if m.IsShared("42") {
		t.Fatal("identical shells marked shared via disguised ID field")
	}
	// Positive control: real identical content still marks shared.
	m2 := NewOwnershipMap()
	real := `{"id":42,"title":"public note","body":"hello"}`
	m2.Observe(reviewExchange("alice", "GET", "http://lab/api/notes/42", real))
	m2.Observe(reviewExchange("bob", "GET", "http://lab/api/notes/42", real))
	if !m2.IsShared("42") {
		t.Fatal("control: identical public content not marked shared")
	}
}

// Endpoint family printed secret/email-shaped segments verbatim
// and split on fullwidth route spellings.
func TestReviewEndpointFamilyHygiene(t *testing.T) {
	secret := "whsec_" + strings.Repeat("x", 24)
	fam := EndpointFamily("GET http://lab/api/"+secret+"/notes/42", "42")
	if strings.Contains(fam, "whsec_") {
		t.Errorf("secret segment in family %q", fam)
	}
	fam = EndpointFamily("GET http://lab/api/alice@intranet/notes/42", "42")
	if strings.Contains(fam, "alice@intranet") {
		t.Errorf("email segment in family %q", fam)
	}
	if EndpointFamily("GET http://lab/ａpi/notes/42", "42") !=
		EndpointFamily("GET http://lab/api/notes/42", "42") {
		t.Error("fullwidth route split the family")
	}
	// Positive control: ordinary route unchanged.
	if got := EndpointFamily("GET http://lab/api/notes/42", "42"); got != "api/notes/{id}" {
		t.Errorf("control family = %q", got)
	}
}
