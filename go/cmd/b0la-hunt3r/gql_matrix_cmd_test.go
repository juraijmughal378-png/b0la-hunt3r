package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gqllab"
)

// authz-matrix over the controlled GraphQL lab in
// partial mode: document read defended, node read and
// delete mutation confirmed — the partial-fix table.
func TestAuthzMatrixGraphQLPartial(t *testing.T) {
	srv, err := gqllab.New(gqllab.Partial)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	dir := t.TempDir()
	ids := filepath.Join(dir, "ids.json")
	_ = os.WriteFile(ids, []byte(`{"identities":[
		{"label":"alice","auth_headers":{"Authorization":"Bearer lab-alice-token"}},
		{"label":"bob","auth_headers":{"Authorization":"Bearer lab-bob-token"}}]}`), 0o600)
	markerFile := filepath.Join(dir, "marker.txt")
	_ = os.WriteFile(markerFile, []byte(srv.AliceMarker+"\n"), 0o600)
	gid := gqllab.GlobalID("1")
	q := func(field string) string {
		b, _ := json.Marshal(map[string]any{
			"query":     "query($id: ID!) { " + field + "(id: $id) { id body } }",
			"variables": map[string]any{"id": gid}})
		return string(b)
	}
	del, _ := json.Marshal(map[string]any{
		"query":     "mutation($id: ID!) { deleteDocument(id: $id) { id deleted } }",
		"variables": map[string]any{"id": gid}})
	plan := map[string]any{"checks": []map[string]any{
		{"name": "gql document read", "kind": "read", "read_url": ts.URL + "/graphql",
			"read_method": "POST", "read_body": q("document")},
		{"name": "gql node read", "kind": "read", "read_url": ts.URL + "/graphql",
			"read_method": "POST", "read_body": q("node")},
		{"name": "gql delete", "kind": "write", "read_url": ts.URL + "/graphql",
			"read_method": "POST", "read_body": q("node"),
			"write_method": "POST", "write_url": ts.URL + "/graphql", "write_body": string(del)},
	}}
	raw, _ := json.Marshal(plan)
	planFile := filepath.Join(dir, "plan.json")
	_ = os.WriteFile(planFile, raw, 0o600)
	code, out, errOut := runCLI("authz-matrix", "--identities", ids, "--owner", "alice",
		"--as", "bob", "--allow-writes", "--marker-file", markerFile, "--plan", planFile)
	if strings.Contains(out, srv.AliceMarker) {
		t.Fatal("raw marker in matrix output")
	}
	for _, want := range []string{"gql document read", "gql node read", "gql delete", "CONFIRMED", "NOT_CONFIRMED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q exit=%d out=%s err=%s", want, code, out, errOut)
		}
	}
	// A mutation smuggled as a read leg fails plan lint
	// before any traffic.
	bad := map[string]any{"checks": []map[string]any{
		{"name": "mutation-as-read", "kind": "read", "read_url": ts.URL + "/graphql",
			"read_method": "POST", "read_body": string(del)},
	}}
	rawBad, _ := json.Marshal(bad)
	badFile := filepath.Join(dir, "bad-plan.json")
	_ = os.WriteFile(badFile, rawBad, 0o600)
	code, _, errOut = runCLI("authz-matrix", "--identities", ids, "--owner", "alice",
		"--as", "bob", "--allow-writes", "--marker-file", markerFile, "--plan", badFile)
	if code != 2 || !strings.Contains(errOut, "read_body") {
		t.Fatalf("mutation-as-read exit=%d err=%s", code, errOut)
	}
}
