package evidence

// Lane H 2027-01-01: a write/delete/transition class
// decision over plain GET exchanges, with no write
// evidence section, built a valid pack titled "bob
// deleted alice's private object" — the pack attested
// a destructive verb its recorded legs never showed.
// The class must be backed by write evidence or a
// state-changing recorded leg.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestLaneHWriteClassNeedsWriteEvidence(t *testing.T) {
	for _, class := range []oracle.Class{
		oracle.ClassObjectDelete, oracle.ClassObjectWrite,
		oracle.ClassStateTransition,
	} {
		in, _ := confirmedInput(t)
		in.Decision.Class = class
		if _, err := Build(in); err == nil {
			t.Errorf("class %s over GET legs built a pack, want error", class)
		}
	}
}

func TestLaneHWriteClassPositiveControls(t *testing.T) {
	// Recorded state-changing legs back the class.
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.First.Exchange.Method = "DELETE"
	in.Second.Exchange.Method = "DELETE"
	if _, err := Build(in); err != nil {
		t.Errorf("delete class with DELETE legs: %v", err)
	}
	// A tunneled leg backs it too.
	in, _ = confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.First.Exchange.URL += "?_method=DELETE"
	in.Second.Exchange.URL += "?_method=DELETE"
	if _, err := Build(in); err != nil {
		t.Errorf("delete class with tunneled legs: %v", err)
	}
	// Read class over GET legs unchanged.
	in, _ = confirmedInput(t)
	if _, err := Build(in); err != nil {
		t.Errorf("read class: %v", err)
	}
}

func TestLaneHWriteClassBothLegsMustShowVerb(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.First.Exchange.Method = "DELETE"
	// Second leg stays GET: a delete reproduced by a
	// plain read is not a reproduction.
	if _, err := Build(in); err == nil {
		t.Error("delete class with DELETE+GET legs built a pack, want error")
	}
}
