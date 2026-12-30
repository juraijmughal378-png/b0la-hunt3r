package secondpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 (2026-12-30): missing provider prefixes leaked as
// identity labels; Family.Detail counted duplicate paths
// as distinct routes and asserted unchecked/checked claims
// its own paths did not support.
func TestReview20261230ProviderKeysAndFamilyDetail(t *testing.T) {
	for _, secret := range []string{
		"gsk_SHORTSECRET1", "xai-SHORTSECRET1", "SG.SHORTSECRET1",
		"shpat_SHORTSECRET1", "ya29.SHORTSECRET1", "r8_SHORTSECRET1",
		"pplx-SHORTSECRET1", "sq0atp-SHORTSECRET1", "hvs.SHORTSECRET1",
	} {
		families := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "https://app.test/api/orders/1001"},
			{IdentityLabel: secret, Method: "GET", Status: 200,
				URL: "https://app.test/api/orders/1001/export"},
		})
		if len(families) != 1 || len(families[0].Paths) != 1 {
			t.Fatalf("%s: families = %+v", secret, families)
		}
		joined := families[0].Detail() +
			strings.Join(families[0].Paths[0].Identities, ",")
		if strings.Contains(strings.ToLower(joined), "shortsecret1") {
			t.Fatalf("%s leaked: %q", secret, joined)
		}
	}
	// Duplicate paths are one route, not two.
	dup := Family{ObjectID: "1001", Primary: "GET /api/orders/{id}",
		Verdict: VerdictChecked,
		Paths: []SecondPath{
			{Template: "GET /api/orders/{id}/export", CheckEvidence: true},
			{Template: "GET /api/orders/{id}/export", CheckEvidence: true},
		}}
	if d := dup.Detail(); !strings.Contains(d, "named on 2 routes") {
		t.Fatalf("duplicate path double-counted: %q", d)
	}
	// Unsupported verdicts must not assert their claim.
	unchecked := Family{ObjectID: "1001", Primary: "GET /api/orders/{id}",
		Verdict: VerdictUnchecked}
	if d := unchecked.Detail(); strings.Contains(d, "at least one second path") {
		t.Fatalf("unchecked with no paths asserted: %q", d)
	}
	checked := Family{ObjectID: "1001", Primary: "GET /api/orders/{id}",
		Verdict: VerdictChecked,
		Paths:   []SecondPath{{Template: "GET /api/orders/{id}/export"}}}
	if d := checked.Detail(); strings.Contains(d, "every second path showed") {
		t.Fatalf("checked without evidence asserted: %q", d)
	}
	// Positive control: genuine unchecked still asserts.
	genuine := Family{ObjectID: "1001", Primary: "GET /api/orders/{id}",
		Verdict: VerdictUnchecked,
		Paths:   []SecondPath{{Template: "GET /api/orders/{id}/export"}}}
	if d := genuine.Detail(); !strings.Contains(d, "named on 2 routes") ||
		!strings.Contains(d, "at least one second path") {
		t.Fatalf("positive control broken: %q", d)
	}
}
