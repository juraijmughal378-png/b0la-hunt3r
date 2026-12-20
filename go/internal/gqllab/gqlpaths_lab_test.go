package gqllab

// 2026-12-20 integration: the aliased multi-path query
// gqlpaths renders from an inventory must execute
// against the controlled lab and attribute per alias —
// planner and lab are two halves of the same GraphQL
// story and were never tested against each other. In
// partial mode the document/nodes aliases come back
// null+FORBIDDEN while the node alias serves the
// victim marker: one operation, per-path verdicts.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gqlpaths"
)

func TestGQLPathsAliasedQueryAgainstLab(t *testing.T) {
	probes := []gqlpaths.Probe{
		{Kind: gqlpaths.KindDirect, Operation: "query", RootField: "document", Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: gqlpaths.KindNode, Operation: "query", RootField: "node", Endpoint: "/graphql", IDVariables: []string{"id"}},
		{Kind: gqlpaths.KindNode, Operation: "query", RootField: "nodes", Endpoint: "/graphql", IDVariables: []string{"ids"}},
		{Kind: gqlpaths.KindDeleteLike, Operation: "mutation", RootField: "deleteDocument", Endpoint: "/graphql", StateChanging: true},
	}
	q, skipped, err := gqlpaths.AliasedReadQueryFields(probes, []string{"id", "body"})
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "deleteDocument") {
		t.Fatalf("delete probe must be skipped from read query: %v", skipped)
	}
	for _, mode := range []Mode{Vulnerable, Defended, Partial} {
		srv, ts := labServer(t, mode)
		body, _ := json.Marshal(map[string]any{
			"query":     q,
			"variables": map[string]any{"id": GlobalID("1")},
		})
		_, out := postLab(t, ts, bobAuth, string(body))
		var decoded struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatalf("%s: %v (%s)", mode, err, out)
		}
		leaks := map[string]bool{}
		for alias, v := range decoded.Data {
			raw, _ := json.Marshal(v)
			leaks[alias] = strings.Contains(string(raw), srv.AliceMarker)
		}
		want := map[Mode]map[string]bool{
			Vulnerable: {"p_document": true, "p_node": true, "p_nodes": true},
			Defended:   {"p_document": false, "p_node": false, "p_nodes": false},
			Partial:    {"p_document": false, "p_node": true, "p_nodes": false},
		}[mode]
		for alias, w := range want {
			if leaks[alias] != w {
				t.Errorf("%s %s leak=%v want %v (out=%s)", mode, alias, leaks[alias], w, out)
			}
		}
		if srv.Requests["deleteDocument"] != 0 {
			t.Errorf("%s: read query executed delete", mode)
		}
	}
}
