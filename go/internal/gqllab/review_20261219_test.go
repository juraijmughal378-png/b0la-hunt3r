package gqllab

// Adversarial review tests, 2026-12-19. Failures are
// bugs to fix in source, not here.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func reviewPost(t *testing.T, base, token, query string, vars map[string]any) string {
	t.Helper()
	env, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	req, err := http.NewRequest(http.MethodPost, base+"/graphql", strings.NewReader(string(env)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The handler routes by substring, not by parsing the
// operation. In Partial mode the document resolver is
// the fixed one — but appending a "# node" comment to a
// document query reroutes it to the forgotten node
// resolver and leaks alice's marker to bob. Likewise a
// read query that merely mentions deleteDocument in a
// comment executes the delete. A lab whose routing can
// be flipped by a comment cannot honestly demonstrate
// partial-fix semantics to anyone probing it by hand.
func TestReviewCommentCannotFlipResolverRouting(t *testing.T) {
	srv, err := New(Partial)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	body := reviewPost(t, ts.URL, bobToken,
		"query($id: ID!) { document(id: $id) { id title body owner } } # node",
		map[string]any{"id": GlobalID("1")})
	if strings.Contains(body, srv.AliceMarker) {
		t.Error("document query + '# node' comment leaked alice marker in Partial mode")
	}

	srv2, err := New(Partial)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	_ = reviewPost(t, ts2.URL, bobToken,
		"query($id: ID!) { document(id: $id) { id } } # deleteDocument is a field I read about",
		map[string]any{"id": GlobalID("1")})
	// Alice's document must still exist afterwards.
	body = reviewPost(t, ts2.URL, aliceToken, qDocument, map[string]any{"id": GlobalID("1")})
	if !strings.Contains(body, srv2.AliceMarker) {
		t.Errorf("read query mentioning deleteDocument in a comment deleted alice's document; owner read now: %s", body)
	}
}

// RunProofs replants between delete runs and at the end,
// but not at the start. If the lab was touched before
// the run (a manual probe, or a previous run that
// errored mid-delete and never reached the final
// replant), the read paths judge a missing document and
// a Vulnerable lab reports NOT_CONFIRMED — a false
// "defended" result. The runner owns the lab state, so
// it must establish it before judging.
func TestReviewRunProofsReplantsBeforeJudging(t *testing.T) {
	srv, err := New(Vulnerable)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	// Alice deletes her own document before the run.
	_ = reviewPost(t, ts.URL, aliceToken, mDelete, map[string]any{"id": GlobalID("1")})

	rep, err := RunProofs(context.Background(), ts.URL, srv)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Paths {
		if p.Decision.Verdict != oracle.Confirmed {
			t.Errorf("%s: %+v, want CONFIRMED on a vulnerable lab (stale pre-run state judged instead)", p.Path, p.Decision)
		}
	}
	if rep.Delete.Decision.Verdict != oracle.Confirmed {
		t.Errorf("delete: %+v, want CONFIRMED", rep.Delete.Decision)
	}
}
