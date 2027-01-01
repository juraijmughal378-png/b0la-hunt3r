package evidence

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Review 2026-12-29 (lane U): Build derived
// writes_excluded only from POST/PUT/PATCH/DELETE in the
// three contract exchanges (plus caller WritesUsed / a
// Write record). The replay builder already judges the
// whole exchange — finding class, _method tunnels,
// GraphQL mutations, custom verbs — so a delete-via-GET,
// a GET _method=DELETE tunnel, a GET GraphQL mutation
// or a PURGE shipped a pack attesting writes_excluded
// beside a replay script warning it replays a
// state-changing write. The attestation must be derived
// with the same judge, over every recorded leg.
func TestReview20261229WritesExcludedDerivedFromWholeLegs(t *testing.T) {
	cases := map[string]func(in *Input){
		"delete class over plain GET": func(in *Input) {
			in.Decision.Class = oracle.ClassObjectDelete
		},
		"write class over plain GET": func(in *Input) {
			in.Decision.Class = oracle.ClassObjectWrite
		},
		"state-transition class over plain GET": func(in *Input) {
			in.Decision.Class = oracle.ClassStateTransition
		},
		"GET _method tunnel to DELETE": func(in *Input) {
			for _, ex := range []*models.Exchange{
				&in.Baseline, &in.First.Exchange, &in.Second.Exchange,
			} {
				ex.URL += "?_method=DELETE"
			}
		},
		"GET GraphQL mutation in query": func(in *Input) {
			q := url.QueryEscape("mutation { deleteNote(id: 1) }")
			for _, ex := range []*models.Exchange{
				&in.Baseline, &in.First.Exchange, &in.Second.Exchange,
			} {
				ex.URL += "/graphql?query=" + q
			}
		},
		"custom write verb": func(in *Input) {
			in.First.Exchange.Method = "PURGE"
			in.Second.Exchange.Method = "PURGE"
		},
		"state-changing unauthenticated control": func(in *Input) {
			in.Unauthenticated = &replay.Result{Exchange: models.Exchange{
				IdentityLabel: "unauthenticated", Method: "GET",
				URL:    in.First.Exchange.URL + "?_method=DELETE",
				Status: 200,
			}}
		},
		"function leg DELETE": func(in *Input) {
			in.Decision.Class = oracle.ClassFunctionLevel
			in.Function = &FunctionEvidence{
				AdminLabel: "alice", LowLabel: "bob",
				ProofKind: "canary_marker",
				Legs: []FunctionLeg{
					{Name: "Admin baseline", Identity: "alice",
						Method: "GET", URL: in.Baseline.URL,
						Status: 200, ProofPresent: "yes"},
					{Name: "Low-privilege (run 1)", Identity: "bob",
						Method: "DELETE", URL: in.First.Exchange.URL,
						Status: 200, ProofPresent: "yes"},
					{Name: "Unauthenticated", Identity: "unauthenticated",
						Method: "GET", URL: in.First.Exchange.URL,
						Status: 401, ProofPresent: "no"},
				},
			}
		},
	}
	for name, mutate := range cases {
		in, _ := confirmedInput(t)
		in.WritesUsed = false
		in.Write = nil
		mutate(&in)
		pack, err := Build(in)
		if err != nil {
			// Lane H 2027-01-01: a write/delete/
			// transition class over plain GET legs
			// with no write section is now refused
			// outright — stronger than deriving
			// writes_excluded=false, and the same
			// attestation guarantee this test pins.
			if strings.Contains(name, "class over plain GET") {
				continue
			}
			t.Errorf("%s: Build refused: %v", name, err)
			continue
		}
		if pack.Contract.Safety.WritesExcluded {
			t.Errorf("%s: pack attests writes_excluded over a state-changing leg", name)
		}
	}
	// Positive control: the plain read pack still attests
	// writes_excluded, and its replay carries no warning.
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !pack.Contract.Safety.WritesExcluded {
		t.Error("plain read pack no longer attests writes_excluded")
	}
	if strings.Contains(pack.ReplayScript, "WARNING: this replays a state-changing") {
		t.Error("plain read replay gained a state-changing warning")
	}
}

// Review 2026-12-29 (lane U), writer side of the
// packverify raw-marker bar: WritePack sealed a
// hand-assembled pack whose Markdown carried the raw
// marker (runtime-minted here, never a literal).
func TestReview20261229WritePackRefusesRawMarker(t *testing.T) {
	in, marker := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	// Positive control: the generated pack writes.
	if err := WritePack(filepath.Join(t.TempDir(), "clean"), pack); err != nil {
		t.Fatalf("generated pack refused: %v", err)
	}
	pack.Markdown += "\nproof: " + marker + "\n"
	err = WritePack(filepath.Join(t.TempDir(), "leaking"), pack)
	if err == nil {
		t.Fatal("WritePack sealed a report carrying the raw canary marker")
	}
	if strings.Contains(err.Error(), marker) {
		t.Errorf("refusal echoes the raw marker: %v", err)
	}
}
