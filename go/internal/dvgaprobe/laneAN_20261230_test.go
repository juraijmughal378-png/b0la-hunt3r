package dvgaprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Lane AN (2026-12-30, wave5): cleanup honesty recount.
// A createPaste response carrying a valid id beside a
// GraphQL errors array was refused by plant() without
// registering the paste, so cleanup never deleted a
// known leftover yet CleanupVerified could report true.
// A create whose outcome is unknown (no id returned)
// likewise left cleanup claiming verified over a paste
// that may exist server-side.
func TestLaneANPlantRefusalStillCleansUpKnownID(t *testing.T) {
	ctx := context.Background()
	deletes := 0
	p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		switch {
		case strings.Contains(env.Query, "createPaste"):
			fmt.Fprint(w, `{"data":{"createPaste":{"id":7}},"errors":[{"message":"partial"}]}`)
		case strings.Contains(env.Query, "deletePaste"):
			deletes++
			fmt.Fprint(w, `{"data":{"deletePaste":{"id":7}}}`)
		default:
			fmt.Fprint(w, `{"data":{"paste":null}}`)
		}
	})
	if _, err := p.plant(ctx); err == nil {
		t.Fatal("plant accepted a create response carrying errors")
	}
	if len(p.planted) != 1 || p.planted[0].id != 7 {
		t.Fatalf("known paste id 7 not registered for cleanup: %+v", p.planted)
	}
	if !p.cleanup(ctx) || deletes != 1 {
		t.Errorf("cleanup = verified with %d deletes, want verified after deleting id 7", deletes)
	}
}

func TestLaneANPlantUnknownOutcomeCleanupUnverified(t *testing.T) {
	ctx := context.Background()
	p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"createPaste":null},"errors":[{"message":"no"}]}`)
	})
	if _, err := p.plant(ctx); err == nil {
		t.Fatal("plant accepted a create response with no id")
	}
	if p.cleanup(ctx) {
		t.Error("cleanup verified although the create outcome is unknown; a leftover may exist")
	}
	// Positive control: a healthy plant still cleans up
	// and verifies.
	fake := &wave5dDVGA{delApply: true}
	p = wave5dProbe(t, fake.handler)
	if _, err := p.plant(ctx); err != nil {
		t.Fatal(err)
	}
	if !p.cleanup(ctx) {
		t.Error("healthy plant cleanup must verify")
	}
}
