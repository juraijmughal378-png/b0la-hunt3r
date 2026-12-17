package evidence

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func confirmedInput(t *testing.T) (Input, string) {
	t.Helper()
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":"note-1","body":"%s"}`, c.Marker)
	}))
	t.Cleanup(srv.Close)
	engine := replay.NewEngine(replay.Options{MinInterval: -1})
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-token"}}
	recorded := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1", Status: 200,
		ResponseBody: `{"id":"note-1","body":"` + c.Marker + `"}`}
	judge := func(res replay.Result) oracle.Decision {
		return oracle.Judge(oracle.Input{OwnerLabel: "alice", AccessedAs: "bob",
			Registry: reg, Replay: res})
	}
	first, err := engine.Replay(context.Background(), recorded, bob)
	if err != nil {
		t.Fatal(err)
	}
	second, err := engine.Replay(context.Background(), recorded, bob)
	if err != nil {
		t.Fatal(err)
	}
	decision := oracle.ConfirmTwice(judge(first), judge(second))
	if !decision.Reportable {
		t.Fatalf("setup decision not reportable: %+v", decision)
	}
	return Input{Decision: decision, Baseline: recorded, First: first, Second: second}, c.Marker
}

func TestBuildPackValidAndRedacted(t *testing.T) {
	in, marker := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if res := proofcontract.Validate(pack.Contract); !res.Valid {
		t.Fatalf("pack invalid: %v", res.Problems)
	}
	parsed, err := proofcontract.Parse(pack.ContractJSON)
	if err != nil || proofcontract.Validate(parsed).Valid != true {
		t.Fatalf("round-trip failed: %v", err)
	}
	for name, artefact := range map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown, "script": pack.ReplayScript,
	} {
		if strings.Contains(artefact, marker) {
			t.Fatalf("raw canary marker leaked into %s", name)
		}
		if strings.Contains(artefact, "bob-token") || strings.Contains(artefact, "alice-token") {
			t.Fatalf("auth token leaked into %s", name)
		}
	}
	if !strings.Contains(pack.Markdown, "CWE-639") || !strings.Contains(pack.Markdown, "## Fix") {
		t.Fatal("markdown missing CWE/fix sections")
	}
	if !strings.Contains(pack.ReplayScript, "B0LA_ACCESSED_AS_AUTH") ||
		!strings.Contains(pack.ReplayScript, "/api/notes/1") {
		t.Fatalf("replay script incomplete:\n%s", pack.ReplayScript)
	}
	if pack.Contract.Canary.MarkerSHA256 != canary.Hash(marker) {
		t.Fatal("canary hash binding wrong")
	}
}

func TestBuildRefusesNonReportable(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Decision.Reportable = false
	if _, err := Build(in); err == nil {
		t.Fatal("non-reportable decision must not produce a pack")
	}
	in2, _ := confirmedInput(t)
	in2.Decision.MarkerHash = ""
	if _, err := Build(in2); err == nil {
		t.Fatal("pack without canary hash must be refused")
	}
}

// TestBaselineBodyCountCaveat (2026-12-17): a pack built
// with zero accessed-as baseline bodies must carry the
// shared-access caveat; a positive count records that
// the downgrade was armed; an unrecorded count (nil)
// adds neither line, keeping older packs byte-stable.
func TestBaselineBodyCountCaveat(t *testing.T) {
	zero := 0
	in, _ := confirmedInput(t)
	in.BaselineBodyCount = &zero
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, "Caveat: no accessed-as baseline bodies") ||
		!strings.Contains(pack.Markdown, "--baseline-export") {
		t.Fatalf("zero-baseline pack missing caveat:\n%s", pack.Markdown)
	}

	three := 3
	in.BaselineBodyCount = &three
	pack, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, "baseline bodies judged against: 3") ||
		strings.Contains(pack.Markdown, "Caveat: no accessed-as") {
		t.Fatalf("positive-baseline pack wrong:\n%s", pack.Markdown)
	}

	in.BaselineBodyCount = nil
	pack, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack.Markdown, "baseline bodies") {
		t.Fatalf("unrecorded baseline must add no line:\n%s", pack.Markdown)
	}
}
