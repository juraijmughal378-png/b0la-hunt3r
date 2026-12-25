package gqllab

// Lane F 2026-12-25: which ID forms resolve to the same
// lab document, through node(id:) and the direct field.
// The lab is a lax resolver by design (raw local ID,
// padded/unpadded base64, whitespace/newline/non-canonical
// spellings all serve — the canary marker, not the
// spelling, is what the oracle judges). The strict
// gid://lab/Document/<id> dialect now resolves too;
// another service or type must stay a null in every form,
// never a served document.

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLabGlobalIDForms20261225(t *testing.T) {
	srv, err := New(Vulnerable)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	served := []struct{ name, id string }{
		{"raw local", "1"},
		{"base64 padded", GlobalID("1")},
		{"base64 unpadded", base64.RawStdEncoding.EncodeToString([]byte("Document:1"))},
		{"gid lab", "gid://lab/Document/1"},
		{"whitespace spelling (lax resolver)", "  " + GlobalID("1") + "  "},
		{"newline spelling (lax resolver)", GlobalID("1")[:4] + "\n" + GlobalID("1")[4:]},
		{"non-canonical trailing bits (lax resolver)", "RG9jdW1lbnQ6MR=="},
	}
	refused := []struct{ name, id string }{
		{"gid other service", "gid://other/Document/1"},
		{"gid other type", "gid://lab/User/1"},
		{"base64 other type", base64.StdEncoding.EncodeToString([]byte("User:1"))},
		{"plain pair", "Document:1"},
		{"double encoded", base64.StdEncoding.EncodeToString([]byte(GlobalID("1")))},
		{"leading zero local", GlobalID("01")},
		{"gid leading zero local", "gid://lab/Document/01"},
		{"gid extra segment", "gid://lab/Document/1/extra"},
		{"signed gid", "sgid://lab/Document/1--sig"},
	}
	for _, field := range []string{"document", "node"} {
		for _, c := range served {
			if body := labRead20261225(t, ts.URL, field, c.id); !strings.Contains(body, srv.AliceMarker) {
				t.Errorf("%s %s (%q): marker absent, body=%s", field, c.name, c.id, body)
			}
		}
		for _, c := range refused {
			if body := labRead20261225(t, ts.URL, field, c.id); strings.Contains(body, srv.AliceMarker) {
				t.Errorf("%s %s (%q): marker SERVED, body=%s", field, c.name, c.id, body)
			}
		}
	}
	// nodes(ids:) bulk: gid and base64 forms of the victim
	// in one list both resolve; a foreign-service gid in
	// the same list stays null.
	body := labPost20261225(t, ts.URL,
		`query($ids: [ID!]!) { nodes(ids: $ids) { id owner } }`,
		map[string]any{"ids": []string{
			"gid://lab/Document/1", GlobalID("1"), "gid://other/Document/1"}})
	if strings.Count(body, `"owner":"alice"`) != 2 {
		t.Errorf("nodes mixed forms = %s, want exactly two alice entries", body)
	}
	// Aliased node reads: own object by gid, victim by
	// base64, one operation — both attributable.
	body = labPost20261225(t, ts.URL,
		`query($own: ID!, $victim: ID!) { mine: node(id: $own) { owner } theirs: node(id: $victim) { owner } }`,
		map[string]any{"own": "gid://lab/Document/2", "victim": GlobalID("1")})
	if !strings.Contains(body, `"mine":{"owner":"bob"}`) ||
		!strings.Contains(body, `"theirs":{"owner":"alice"}`) {
		t.Errorf("alias mixed forms = %s", body)
	}
}

func labRead20261225(t *testing.T, base, field, id string) string {
	t.Helper()
	return labPost20261225(t, base,
		`query($id: ID!) { `+field+`(id: $id) { id body owner } }`,
		map[string]any{"id": id})
}

func labPost20261225(t *testing.T, base, query string, vars map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", base+"/graphql", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bobToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
