package xloc

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReviewMathParamName(t *testing.T) {
	// Math-bold user_id in query vs path user id: one parameter.
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/users/7?𝐮𝐬𝐞𝐫_𝐢𝐝=9", ""),
	})
	if len(found) != 1 || found[0].Parameter != "user" {
		t.Fatalf("math param invisible: %+v", found)
	}
	// Math-bold sensitive name stays sensitive (never collected).
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/users/7?𝐭𝐨𝐤𝐞𝐧_𝐢𝐝=9", ""),
	})
	if len(found) != 0 {
		t.Fatalf("math token collected: %+v", found)
	}
	// Positive control unchanged.
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/orders/1043?order_id=1044", ""),
	})
	if len(found) != 1 {
		t.Fatalf("positive control broken: %+v", found)
	}
}

func TestReviewSecretLabelAndHandBuilt(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "alice,bob", "alice@localhost", "password=hunter2x"} {
		found := FindConflicts([]models.Exchange{
			{IdentityLabel: label, Method: "𝐆𝐄𝐓", URL: "http://127.0.0.1:3000/api/orders/1043?order_id=1044", Status: 200},
		})
		if len(found) != 1 {
			t.Fatalf("label %q: %+v", label, found)
		}
		joined := found[0].IdentityLabel + found[0].Method + found[0].Detail()
		for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2x", "𝐆𝐄𝐓"} {
			if strings.Contains(joined, leak) {
				t.Errorf("label %q leaked %q: %s", label, leak, joined)
			}
		}
	}
	// Hand-built unknown kind must not claim array-id.
	c := Conflict{Parameter: "user", Kind: "bogus",
		Locations: map[string][]string{"body": {"1", "2"}}}
	if d := c.Detail(); strings.Contains(d, "array of") {
		t.Errorf("unknown kind claimed array-id: %s", d)
	}
	// Duplicate values in hand-built locations dedupe.
	c = Conflict{Parameter: "user", Kind: KindArrayID,
		Locations: map[string][]string{"body": {"1", "1", "2"}}}
	if d := c.Detail(); strings.Contains(d, "array of 3") || strings.Count(d, "1,") > 1 {
		t.Errorf("duplicate values inflated: %s", d)
	}
}
