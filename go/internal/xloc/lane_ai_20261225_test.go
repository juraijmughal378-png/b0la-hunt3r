package xloc

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AI adversarial review, 2026-12-25. Each case was
// confirmed against the pre-fix code first.

func TestLaneAISecretValueAndSensitiveNames(t *testing.T) {
	secret := "sk-" + "abc123def456ghi789"
	got := FindConflicts([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "http://lab/orders/9?user_id=" + secret + "&user_id=42"},
	})
	for _, c := range got {
		blob := c.Detail() + c.URL + c.IdentityLabel
		for _, vs := range c.Locations {
			blob += strings.Join(vs, " ")
		}
		if strings.Contains(blob, secret) {
			t.Fatalf("secret value leaked: %q", blob)
		}
	}
	u1 := "123e4567-e89b-12d3-a456-426614174000"
	u2 := "123e4567-e89b-12d3-a456-426614174001"
	for _, name := range []string{"authorization_id", "t0ken_id", "sessi0n_id"} {
		got := FindConflicts([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET",
				URL: "http://lab/orders/9?" + name + "=" + u1 + "&" + name + "=" + u2},
		})
		if len(got) != 0 {
			t.Fatalf("%s conflicts = %+v, want none (credential name)", name, got)
		}
	}
}

func TestLaneAIDisguisedLabelAndMethod(t *testing.T) {
	got := FindConflicts([]models.Exchange{
		{IdentityLabel: "alice\U000e0061", Method: "ＧＥＴ",
			URL: "http://lab/orders/9?order_id=10"},
	})
	if len(got) != 1 {
		t.Fatalf("conflicts = %+v, want one", got)
	}
	if got[0].IdentityLabel != "alice" || got[0].Method != "GET" {
		t.Fatalf("label/method = %q/%q, want alice/GET",
			got[0].IdentityLabel, got[0].Method)
	}
	cloudKey := "AKIA" + "IOSFODNN7EXAMPLE"
	got = FindConflicts([]models.Exchange{
		{IdentityLabel: cloudKey, Method: "GET",
			URL: "http://lab/orders/9?order_id=10"},
	})
	if len(got) != 1 || strings.Contains(got[0].IdentityLabel, cloudKey) {
		t.Fatalf("cloud-key label leaked: %+v", got)
	}
}

func TestLaneAIIDLocationShapes(t *testing.T) {
	// Prefixed path ID vs query ID is one parameter.
	got := FindConflicts([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "http://lab/documents/doc-42?document_id=doc-99"},
	})
	if len(got) != 1 || got[0].Kind != KindCrossLocation {
		t.Fatalf("prefixed-ID conflict = %+v, want cross-location", got)
	}
	// A comma list under an ID name carries two values.
	got = FindConflicts([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "http://lab/orders/9?order_id=10,11"},
	})
	found := false
	for _, c := range got {
		if c.Kind == KindDuplicateParam {
			found = true
		}
	}
	if !found {
		t.Fatalf("comma-list conflicts = %+v, want duplicate-param", got)
	}
	// A bare id inside a wrapper list names the path
	// resource, like the wrapper-object spelling.
	got = FindConflicts([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST",
			URL:         "http://lab/orders/9",
			RequestBody: `{"data":[{"id":7}]}`},
	})
	if len(got) != 1 || got[0].Kind != KindCrossLocation {
		t.Fatalf("wrapper-list conflict = %+v, want cross-location", got)
	}
}
