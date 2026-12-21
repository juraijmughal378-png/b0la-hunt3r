package bizflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 7: container-valued price keys, quantity
// numbers outside float64 range, and step-skip proof
// requiring another named identity's earlier step
// (the Detail text already claims exactly that).

func wave7Find(entries []Entry, verdict string) *Entry {
	for i := range entries {
		if entries[i].Verdict == verdict {
			return &entries[i]
		}
	}
	return nil
}

func TestWave7ContainerValuedPriceKey(t *testing.T) {
	for _, body := range []string{
		`{"price":{"value":5,"currency":"USD"}}`,
		`{"total":[4999]}`,
		`{"items":[{"discount":{"pct":90}}]}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://shop.example.test/api/checkout", 200, body),
		})
		if wave7Find(entries, VerdictClientPriced) == nil {
			t.Errorf("container-valued price key missed: %s -> %+v", body, entries)
		}
	}
	// A container-valued quantity is still not a number:
	// no negative-quantity shape.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"quantity":{"value":-5}}`),
	})
	if wave7Find(entries, VerdictNegativeQty) != nil {
		t.Fatalf("container quantity flagged negative: %+v", entries)
	}
}

func TestWave7QuantityBeyondFloatRange(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"quantity":-1e999}`),
	})
	e := wave7Find(entries, VerdictNegativeQty)
	if e == nil || e.Shape != "negative" {
		t.Fatalf("huge negative quantity missed: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200,
			`{"quantity":1e999}`),
	})
	if wave7Find(entries, VerdictNegativeQty) != nil {
		t.Fatalf("huge positive quantity flagged: %+v", entries)
	}
}

func TestWave7StepSkipNeedsAnotherNamedIdentity(t *testing.T) {
	// Solo trace, later step before earlier step: the
	// earlier step exists only in the same identity's
	// trace, so the "another identity" proof the Detail
	// claims does not hold — no signal.
	solo := Analyze([]models.Exchange{
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
		ex("alice", "GET", "https://shop.example.test/api/cart", 200, ``),
	})
	if e := wave7Find(solo, VerdictStepSkip); e != nil {
		t.Fatalf("solo out-of-order trace flagged skip: %+v", e)
	}
	// An unlabelled earlier step could be the same
	// person; it does not prove the chain either.
	unlabelled := Analyze([]models.Exchange{
		ex("", "GET", "https://shop.example.test/api/cart", 200, ``),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
	})
	if e := wave7Find(unlabelled, VerdictStepSkip); e != nil {
		t.Fatalf("unlabelled earlier step proved skip: %+v", e)
	}
	// Another named identity's earlier step still proves it.
	proven := Analyze([]models.Exchange{
		ex("bob", "GET", "https://shop.example.test/api/cart", 200, ``),
		ex("alice", "POST", "https://shop.example.test/api/checkout", 200, `{}`),
	})
	if e := wave7Find(proven, VerdictStepSkip); e == nil || e.Identities[0] != "alice" {
		t.Fatalf("named other-identity proof missed: %+v", proven)
	}
}
