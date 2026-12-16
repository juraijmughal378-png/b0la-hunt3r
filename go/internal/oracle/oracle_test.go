package oracle

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func result(status int, body string) replay.Result {
	return replay.Result{
		OwnerLabel: "alice", AccessedAs: "bob",
		Exchange: models.Exchange{IdentityLabel: "bob", Method: "GET",
			URL: "http://127.0.0.1/api/notes/1", Status: status, ResponseBody: body},
	}
}

func registryWith(t *testing.T, owner string) (*canary.Registry, string) {
	t.Helper()
	r := canary.NewRegistry()
	c, err := r.MintFor(owner)
	if err != nil {
		t.Fatal(err)
	}
	return r, c.Marker
}

func TestJudgeCanaryConfirmed(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"body":"`+marker+`"}`)})
	if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
		t.Fatalf("got %+v", d)
	}
	if d.MarkerHash != canary.Hash(marker) || strings.Contains(d.Reason, marker) {
		t.Fatalf("raw marker leaked into decision: %+v", d)
	}
	if d.Reportable {
		t.Fatal("single run must not be reportable")
	}
}

func TestJudgeCanaryInErrorBodyStillLeaks(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(403, `{"error":"denied","debug":"`+marker+`"}`)})
	if d.Verdict != Confirmed {
		t.Fatalf("marker in 403 body is still a leak: %+v", d)
	}
}

func TestJudgeSharedBaselineInconclusive(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:         result(200, marker),
		BaselineBodies: []string{"bob already sees " + marker}})
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Fatalf("got %+v", d)
	}
}

func TestJudgeOwnCanaryNotProof(t *testing.T) {
	reg, bobMarker := registryWith(t, "bob")
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, bobMarker)})
	if d.Verdict == Confirmed {
		t.Fatalf("bob's own canary must not confirm: %+v", d)
	}
}

func TestJudgePrivateValue(t *testing.T) {
	pv := []PrivateValue{{Field: "email", Value: "alice-private@example.com"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay: result(200, `{"email":"alice-private@example.com"}`)})
	if d.Verdict != Confirmed || d.Rule != RulePrivateValue || d.Field != "email" {
		t.Fatalf("got %+v", d)
	}
	// Short values never confirm.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "plan", Value: "pro"}},
		Replay:        result(200, `{"plan":"pro"}`)})
	if d.Verdict == Confirmed {
		t.Fatalf("short value confirmed: %+v", d)
	}
	// Value in bob baseline: shared, inconclusive.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay:         result(200, "alice-private@example.com"),
		BaselineBodies: []string{"alice-private@example.com"}})
	if d.Verdict != Inconclusive {
		t.Fatalf("got %+v", d)
	}
}

func TestJudgeStatusRules(t *testing.T) {
	cases := []struct {
		status  int
		body    string
		verdict Verdict
	}{
		{403, `{"error":"forbidden"}`, NotConfirmed},
		{401, ``, NotConfirmed},
		{404, `not found`, NotConfirmed},
		{500, `boom`, Inconclusive},
		{302, ``, Inconclusive},
		{200, ``, Inconclusive},
		{200, `{"id":"note-1","owner":"alice","body":"public summary"}`, NotConfirmed},
		{418, `teapot`, Inconclusive},
	}
	for _, c := range cases {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Replay: result(c.status, c.body)})
		if d.Verdict != c.verdict {
			t.Errorf("status %d body %q: got %s want %s (%s)", c.status, c.body, d.Verdict, c.verdict, d.Reason)
		}
	}
	// Transport error.
	r := result(0, "")
	r.TransportErr = "connection refused"
	if d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Replay: r}); d.Verdict != Inconclusive {
		t.Fatalf("transport: %+v", d)
	}
}

func TestConfirmTwice(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	confirm := func() Decision {
		return Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, marker)})
	}
	deny := func() Decision {
		return Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(403, "forbidden")})
	}
	d := ConfirmTwice(confirm(), confirm())
	if !d.Reportable || d.Verdict != Confirmed || d.Reproductions != 2 {
		t.Fatalf("twice-confirmed not reportable: %+v", d)
	}
	if f, ok := d.Finding("/api/notes/1"); !ok || f.Reproductions != 2 {
		t.Fatalf("Finding projection failed: %+v %v", f, ok)
	}
	d = ConfirmTwice(confirm(), deny())
	if d.Reportable || d.Verdict != Inconclusive {
		t.Fatalf("unreproduced confirmation must not report: %+v", d)
	}
	if _, ok := d.Finding("/api/notes/1"); ok {
		t.Fatal("non-reportable decision produced a Finding")
	}
	d = ConfirmTwice(deny(), deny())
	if d.Verdict != NotConfirmed || d.Reportable {
		t.Fatalf("twice-denied: %+v", d)
	}
}

// End-to-end against a local lab: vulnerable endpoint
// confirms twice; defended endpoint does not.
func TestEndToEndLab(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln/notes/1", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"id":"note-1","body":"%s"}`, c.Marker)
	})
	mux.HandleFunc("/safe/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alice-token" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":"%s"}`, c.Marker)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	engine := replay.NewEngine(replay.Options{MinInterval: -1})
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-token"}}
	run := func(path string) Decision {
		res, err := engine.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + path, Status: 200,
		}, bob)
		if err != nil {
			t.Fatal(err)
		}
		return Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg, Replay: res})
	}
	if d := ConfirmTwice(run("/vuln/notes/1"), run("/vuln/notes/1")); !d.Reportable {
		t.Fatalf("vulnerable lab not confirmed twice: %+v", d)
	}
	if d := ConfirmTwice(run("/safe/notes/1"), run("/safe/notes/1")); d.Verdict != NotConfirmed {
		t.Fatalf("defended lab must be NOT_CONFIRMED: %+v", d)
	}
}

func TestJudgeNegativeControlAndPublicAccess(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	base := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"notes":[{"body":"`+marker+`"}]}`)}
	d := Judge(base)
	if d.Verdict != Confirmed || d.FieldPath != "$.notes[0].body" {
		t.Fatalf("field path: %+v", d)
	}
	// Negative control echoes marker: reflection, downgrade.
	in := base
	in.NegativeControlBody = `{"error":"object ` + marker + ` not found"}`
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Fatalf("negative control: %+v", d)
	}
	// Marker in the request itself: reflection.
	in = base
	in.Replay.Exchange.URL = "http://127.0.0.1/api/notes/1?test=" + marker
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Fatalf("reflected request marker: %+v", d)
	}
	// Visible unauthenticated: public access, not BOLA.
	in = base
	in.UnauthenticatedBody = marker
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Fatalf("public access: %+v", d)
	}
	// Controls clean: still confirmed.
	in = base
	in.NegativeControlBody = `{"error":"not found"}`
	in.UnauthenticatedBody = `{"error":"unauthenticated"}`
	if d := Judge(in); d.Verdict != Confirmed {
		t.Fatalf("clean controls must keep confirmation: %+v", d)
	}
}

func TestJudgeRefusal4xxNeedsOwnerBaseline(t *testing.T) {
	// Juice Shop live shape 2026-12-16: owner 200,
	// cross-identity 400 "Malicious activity detected".
	mk := func(ownerStatus int) Input {
		return Input{OwnerLabel: "alice", AccessedAs: "bob", OwnerStatus: ownerStatus,
			Replay: replay.Result{Exchange: models.Exchange{Status: 400,
				ResponseBody: `{"status":"error","data":"Malicious activity detected."}`}}}
	}
	if d := Judge(mk(200)); d.Verdict != NotConfirmed || d.Rule != RuleRefused {
		t.Errorf("owner 200 + cross 400 = %s/%s, want NOT_CONFIRMED/access_refused", d.Verdict, d.Rule)
	}
	if d := Judge(mk(0)); d.Verdict != Inconclusive {
		t.Errorf("unknown owner baseline + cross 400 = %s, want INCONCLUSIVE", d.Verdict)
	}
	if d := Judge(mk(400)); d.Verdict != Inconclusive {
		t.Errorf("owner also 400 (malformed request) = %s, want INCONCLUSIVE", d.Verdict)
	}
	for _, st := range []int{405, 406, 409, 410, 422} {
		in := mk(200)
		in.Replay.Exchange.Status = st
		if d := Judge(in); d.Verdict != NotConfirmed {
			t.Errorf("owner 200 + cross %d = %s, want NOT_CONFIRMED", st, d.Verdict)
		}
	}
	for _, st := range []int{408, 429, 418} {
		in := mk(200)
		in.Replay.Exchange.Status = st
		if d := Judge(in); d.Verdict != Inconclusive {
			t.Errorf("owner 200 + cross %d = %s, want INCONCLUSIVE (transient/unknown)", st, d.Verdict)
		}
	}
}
