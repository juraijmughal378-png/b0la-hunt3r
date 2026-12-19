package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gqllab"
)

// verify-write against the controlled GraphQL lab:
// snapshot read is a GraphQL query over POST, write leg
// is the deleteDocument mutation as bob. Confirmed once
// (candidate) or twice depending on replant; the lab is
// not replanted between CLI runs, so exit 3 (candidate,
// cleanup verified) is the honest expectation, and a
// mutation snapshot body must be refused with exit 2.
func TestVerifyWriteGraphQLDeleteViaCLI(t *testing.T) {
	srv, err := gqllab.New(gqllab.Vulnerable)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	dir := t.TempDir()
	ids := filepath.Join(dir, "ids.json")
	if err := os.WriteFile(ids, []byte(`{"identities":[
		{"label":"alice","auth_headers":{"Authorization":"Bearer lab-alice-token"}},
		{"label":"bob","auth_headers":{"Authorization":"Bearer lab-bob-token"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(srv.AliceMarker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gid := gqllab.GlobalID("1")
	readBody := `{"query":"query($id: ID!) { node(id: $id) { id body } }","variables":{"id":"` + gid + `"}}`
	writeBody := `{"query":"mutation($id: ID!) { deleteDocument(id: $id) { id deleted } }","variables":{"id":"` + gid + `"}}`
	base := []string{"verify-write", "--identities", ids, "--owner", "alice", "--as", "bob",
		"--allow-writes", "--marker-file", markerFile,
		"--read-url", ts.URL + "/graphql", "--read-method", "POST",
		"--write-method", "POST", "--write-url", ts.URL + "/graphql", "--write-body", writeBody}
	code, out, errOut := runCLI(append(append([]string{}, base...), "--read-body", readBody)...)
	if code != 3 && code != 1 {
		t.Fatalf("graphql delete exit=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "CONFIRMED") || strings.Contains(out, srv.AliceMarker) {
		t.Fatalf("out=%s", out)
	}
	// Mutation as snapshot read: refused before traffic.
	srv.Replant()
	code, _, _ = runCLI(append(append([]string{}, base...), "--read-body", writeBody)...)
	if code != 2 {
		t.Fatalf("mutation snapshot exit=%d, want 2", code)
	}
	if code, _, _ := runCLI("verify-write", "--read-method", "DELETE"); code != 2 {
		t.Fatalf("bad read-method exit=%d, want 2", code)
	}
}
