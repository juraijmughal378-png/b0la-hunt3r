package ownership

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 adversarial wave B.

func TestReview20261228SourceEndpointAndSecretIDScrubbed(t *testing.T) {
	m := NewOwnershipMap()
	learned := m.Observe(reviewExchange("alice", "GET",
		"https://user:CANARYPASS@lab/api/notes/42?access_token=CANARYTOKEN#frag",
		`{"id":42,"title":"x"}`))
	for _, obj := range append(learned, m.AllObjects()...) {
		if strings.Contains(obj.SourceEndpoint, "CANARYPASS") ||
			strings.Contains(obj.SourceEndpoint, "CANARYTOKEN") ||
			strings.Contains(obj.SourceEndpoint, "frag") {
			t.Errorf("SourceEndpoint leaks credential material: %q", obj.SourceEndpoint)
		}
	}
	m2 := NewOwnershipMap()
	m2.Observe(reviewExchange("alice", "GET", "http://lab/api/notes",
		`{"id":"whsec_CANARYCANARYCANARY","title":"x"}`))
	for _, obj := range m2.AllObjects() {
		if strings.Contains(obj.ObjectID, "CANARY") {
			t.Errorf("secret-shaped object ID stored verbatim: %q", obj.ObjectID)
		}
	}
	// Positive control: a clean endpoint/ID stays usable.
	m3 := NewOwnershipMap()
	got := m3.Observe(reviewExchange("alice", "GET",
		"http://lab/api/notes/42", `{"id":42,"title":"x"}`))
	if len(got) == 0 || m3.OwnerOf("42") != "alice" {
		t.Fatalf("clean observation broken: %+v", got)
	}
}

func TestReview20261228EncodedSlashNotSeparator(t *testing.T) {
	ids := ExtractObjectIDs(models.Exchange{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://lab/api/files/42%2F99",
	})
	for _, id := range ids {
		if id == "99" {
			t.Fatalf("phantom ID 99 extracted from %%2F segment: %v", ids)
		}
	}
	if EndpointFamily("GET https://lab/api/notes%2Fexport/42", "42") ==
		EndpointFamily("GET https://lab/api/notes/export/42", "42") {
		t.Fatal("encoded-slash route pooled with real nested route")
	}
}

func TestReview20261228StatusZeroAndRequestBodyClaimNothing(t *testing.T) {
	m := NewOwnershipMap()
	// Transport failure (status 0, no response): the
	// refused-touch rule must cover it.
	m.Observe(models.Exchange{
		IdentityLabel: "bob", Method: "GET", Status: 0,
		URL: "http://lab/api/notes/42",
	})
	if owner := m.OwnerOf("42"); owner != "" {
		t.Fatalf("status-0 touch claimed owner %q", owner)
	}
	// An ID asserted only in the request body is the
	// requester's claim, not evidence of ownership.
	m.Observe(models.Exchange{
		IdentityLabel: "bob", Method: "POST", Status: 200,
		URL: "http://lab/api/notes", RequestBody: `{"owner_id":77}`,
		ResponseBody: `{"success":true}`,
	})
	if owner := m.OwnerOf("77"); owner != "" {
		t.Fatalf("request-body ID claimed owner %q", owner)
	}
	// Positive control: response-carried ID still claims.
	m.Observe(reviewExchange("alice", "GET", "http://lab/api/notes/42",
		`{"id":42,"title":"x"}`))
	if owner := m.OwnerOf("42"); owner != "alice" {
		t.Fatalf("clean claim broken, owner = %q", owner)
	}
}

func TestReview20261228HugeExponentComparesFast(t *testing.T) {
	done := make(chan [2]bool, 1)
	go func() {
		done <- [2]bool{
			numbersEqual(json.Number("1e9999999999"), json.Number("2e9999999999")),
			numbersEqual(json.Number("1e9999999999"), json.Number("10e9999999998")),
		}
	}()
	select {
	case got := <-done:
		if got != [2]bool{false, true} {
			t.Fatalf("numbersEqual huge exponent = %v, want [false true]", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("numbersEqual materialised huge exponent")
	}
	// Positive controls: ordinary decimals still compare.
	if !numbersEqual(json.Number("1.50"), json.Number("1.5")) ||
		numbersEqual(json.Number("1.5"), json.Number("1.6")) ||
		!numbersEqual(json.Number("-0"), json.Number("0")) {
		t.Fatal("ordinary decimal comparison broken")
	}
}
