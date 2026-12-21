package gqllab

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func runMode(t *testing.T, mode Mode) (Report, *Server) {
	t.Helper()
	srv, err := New(mode)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	rep, err := RunProofs(context.Background(), ts.URL, srv)
	if err != nil {
		t.Fatal(err)
	}
	return rep, srv
}

func TestVulnerableLabConfirmsReadAndDeleteTwice(t *testing.T) {
	rep, srv := runMode(t, Vulnerable)
	if len(rep.Paths) != 14 {
		t.Fatalf("paths=%d", len(rep.Paths))
	}
	for _, p := range rep.Paths {
		if p.Decision.Verdict != oracle.Confirmed || !p.Decision.Reportable ||
			p.Decision.Class != oracle.ClassObjectRead {
			t.Errorf("%s: %+v, want reportable CONFIRMED object_read", p.Path, p.Decision)
		}
	}
	if rep.Delete.Decision.Verdict != oracle.Confirmed || !rep.Delete.Decision.Reportable ||
		rep.Delete.Decision.Class != oracle.ClassObjectDelete {
		t.Errorf("delete: %+v, want reportable CONFIRMED object_delete", rep.Delete.Decision)
	}
	if rep.Update.Decision.Verdict != oracle.Confirmed || !rep.Update.Decision.Reportable ||
		rep.Update.Decision.Class != oracle.ClassStateTransition {
		// POST mutation: the oracle classifies by
		// transport shape (state_transition), not by
		// GraphQL field name — recorded honestly.
		t.Errorf("update: %+v, want reportable CONFIRMED state_transition", rep.Update.Decision)
	}
	if !rep.CleanupOK {
		t.Error("cleanup not verified")
	}
	blob := fmt.Sprintf("%+v", rep)
	if strings.Contains(blob, srv.AliceMarker) || strings.Contains(blob, srv.BobMarker) {
		t.Fatal("raw marker leaked into report")
	}
}

func TestDefendedLabNotConfirmedEverywhere(t *testing.T) {
	rep, _ := runMode(t, Defended)
	for _, p := range rep.Paths {
		if p.Decision.Verdict != oracle.NotConfirmed || p.Decision.Reportable {
			t.Errorf("%s: %+v, want NOT_CONFIRMED", p.Path, p.Decision)
		}
	}
	if rep.Delete.Decision.Verdict != oracle.NotConfirmed {
		t.Errorf("delete: %+v, want NOT_CONFIRMED", rep.Delete.Decision)
	}
	if rep.Update.Decision.Verdict != oracle.NotConfirmed || rep.Update.Decision.Reportable {
		t.Errorf("update: %+v, want NOT_CONFIRMED", rep.Update.Decision)
	}
	if !rep.CleanupOK {
		t.Error("defended delete must leave state intact / cleanup verified")
	}
}

func TestPartialFixNodeAndDeleteStillConfirm(t *testing.T) {
	rep, _ := runMode(t, Partial)
	byPath := map[string]oracle.Decision{}
	for _, p := range rep.Paths {
		byPath[p.Path] = p.Decision
	}
	if byPath["document"].Verdict != oracle.NotConfirmed {
		t.Errorf("document (fixed): %+v", byPath["document"])
	}
	if byPath["node"].Verdict != oracle.Confirmed || !byPath["node"].Reportable {
		t.Errorf("node (forgotten): %+v", byPath["node"])
	}
	if byPath["viewer.documents"].Verdict != oracle.NotConfirmed {
		t.Errorf("viewer (fixed): %+v", byPath["viewer.documents"])
	}
	// 2026-12-20 paths: nodes/fragment/literal ride the
	// fixed resolvers; alias/batch ride forgotten node.
	for _, fixed := range []string{"nodes", "document.fragment", "document.literal", "documents.connection", "alias.document"} {
		if byPath[fixed].Verdict != oracle.NotConfirmed || byPath[fixed].Reportable {
			t.Errorf("%s (fixed in partial): %+v", fixed, byPath[fixed])
		}
	}
	for _, forgotten := range []string{"alias.node", "batch.node", "node.directive", "batch.alias.node", "search.documents", "search.wildcard"} {
		if byPath[forgotten].Verdict != oracle.Confirmed || !byPath[forgotten].Reportable {
			t.Errorf("%s (forgotten node in partial): %+v", forgotten, byPath[forgotten])
		}
	}
	if rep.Delete.Decision.Verdict != oracle.Confirmed {
		t.Errorf("delete (forgotten): %+v", rep.Delete.Decision)
	}
	if rep.Update.Decision.Verdict != oracle.Confirmed || !rep.Update.Decision.Reportable {
		t.Errorf("update (forgotten): %+v", rep.Update.Decision)
	}
}

func TestGlobalIDRoundTripAndRejects(t *testing.T) {
	id, ok := decodeGlobalID(GlobalID("42"))
	if !ok || id != "42" {
		t.Fatalf("round trip %q %v", id, ok)
	}
	for _, bad := range []string{"", "!!!", GlobalID(""), "VXNlcjox"} { // User:1
		if _, ok := decodeGlobalID(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestUnknownModeAndNonLoopbackRefused(t *testing.T) {
	if _, err := New(Mode("wide-open")); err == nil {
		t.Fatal("unknown mode accepted")
	}
	srv, err := New(Vulnerable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunProofs(context.Background(), "https://example.com", srv); err == nil {
		t.Fatal("non-loopback lab URL accepted")
	}
}

func TestLabConcurrentReadsRaceFree(t *testing.T) {
	srv, err := New(Defended)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	done := make(chan struct{}, 16)
	for i := 0; i < 16; i++ {
		go func() {
			_, _ = RunProofs(context.Background(), ts.URL, srv)
			done <- struct{}{}
		}()
	}
	for i := 0; i < 16; i++ {
		<-done
	}
}

func BenchmarkRunProofsVulnerable(b *testing.B) {
	srv, err := New(Vulnerable)
	if err != nil {
		b.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := RunProofs(context.Background(), ts.URL, srv); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzRootFieldOfNeverInventsDelete(f *testing.F) {
	f.Add("query { document { id } }")
	f.Add("query { document { id } } # deleteDocument")
	f.Add("mutation { deleteDocument { id } }")
	f.Fuzz(func(t *testing.T, q string) {
		got := rootFieldOf(q)
		// A comment/string mention must never route to
		// delete: delete routing requires the token at
		// root depth in the stripped document.
		if got == "deleteDocument" {
			doc := stripLiterals(q)
			if !strings.Contains(doc, "deleteDocument") {
				t.Fatalf("routed to delete from literal only: %q", q)
			}
		}
	})
}

func TestLabHandlerRefusals(t *testing.T) {
	srv, err := New(Defended)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cases := []struct {
		name, method, path, auth, body string
		wantStatus                     int
		wantAbsent                     string
	}{
		{"wrong path", "POST", "/api", "Bearer lab-alice-token", `{"query":"query { viewer { id } }"}`, 404, srv.AliceMarker},
		{"get method", "GET", "/graphql", "Bearer lab-alice-token", ``, 404, srv.AliceMarker},
		{"bad envelope", "POST", "/graphql", "Bearer lab-alice-token", `not json`, 400, srv.AliceMarker},
		{"empty query", "POST", "/graphql", "Bearer lab-alice-token", `{"query":""}`, 400, srv.AliceMarker},
		{"unauthenticated", "POST", "/graphql", "", `{"query":"query { node { id body } }","variables":{"id":"` + GlobalID("1") + `"}}`, 200, srv.AliceMarker},
		{"unknown field", "POST", "/graphql", "Bearer lab-bob-token", `{"query":"query { nope { id } }"}`, 200, srv.AliceMarker},
		{"missing doc", "POST", "/graphql", "Bearer lab-bob-token", `{"query":"query { node { id body } }","variables":{"id":"` + GlobalID("99") + `"}}`, 200, srv.AliceMarker},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(c.method, ts.URL+c.path, strings.NewReader(c.body))
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.wantStatus || strings.Contains(string(body), c.wantAbsent) {
			t.Errorf("%s: status=%d body=%s", c.name, resp.StatusCode, body)
		}
	}
}
