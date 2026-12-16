package graphql

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// User:42 / User:99 / Order:42, base64 std padded.
const (
	gidUser42  = "VXNlcjo0Mg=="
	gidUser99  = "VXNlcjo5OQ=="
	gidOrder42 = "T3JkZXI6NDI="
)

func TestGlobalIDCrossServedViaBadlyNamedVariable(t *testing.T) {
	// The audit gap: the global ID rides in variables.cursor,
	// which no ID-name rule matches. Same value served to
	// both identities must still surface, loudest.
	req := gqlReq(`query($cursor: ID!) { node(id: $cursor) { id } }`,
		`{"cursor":"`+gidUser42+`"}`)
	resp := `{"data":{"node":{"id":"` + gidUser42 + `"}}}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, req, resp),
		ex("bob", "POST", gqlURL, 200, req, resp),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictGlobalIDCrossServed {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.CrossGlobalIDValues != 1 || e.GlobalIDValues != 1 ||
		len(e.GlobalIDTypes) != 1 || e.GlobalIDTypes[0] != "User" || !e.NodeField {
		t.Fatalf("global fields: %+v", e)
	}
	if strings.Contains(e.Detail(), gidUser42) || strings.Contains(e.Detail(), "42") {
		t.Fatalf("detail leaks the ID value: %s", e.Detail())
	}
}

func TestGlobalIDEncodingVariantsAreOneObject(t *testing.T) {
	// Std-padded for alice, raw for bob: same object, so
	// cross-identity serving counts even though the raw
	// strings differ.
	alice := gqlReq(`query($id: ID!) { node(id: $id) { id } }`, `{"id":"`+gidUser42+`"}`)
	bob := gqlReq(`query($id: ID!) { node(id: $id) { id } }`, `{"id":"VXNlcjo0Mg"}`)
	resp := `{"data":{"node":{"id":"x"}}}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, alice, resp),
		ex("bob", "POST", gqlURL, 200, bob, resp),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictGlobalIDCrossServed ||
		entries[0].GlobalIDValues != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNodeGlobalIDServedQuietSingleIdentity(t *testing.T) {
	req := gqlReq(`query { nodes(ids: ["`+gidUser42+`", "`+gidUser99+`"]) { id } }`, "")
	resp := `{"data":{"nodes":[{"id":"a"},{"id":"b"}]}}`
	entries := Analyze([]models.Exchange{ex("alice", "POST", gqlURL, 200, req, resp)})
	if len(entries) != 1 || entries[0].Verdict != VerdictNodeGlobalIDServed {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].GlobalIDValues != 2 || entries[0].CrossGlobalIDValues != 0 {
		t.Fatalf("counts: %+v", entries[0])
	}
}

func TestGlobalIDTypeConfusionObserved(t *testing.T) {
	// Same local ID served under User and Order prefixes.
	mk := func(gid string) models.Exchange {
		req := gqlReq(`query($id: ID!) { node(id: $id) { id } }`, `{"id":"`+gid+`"}`)
		return ex("alice", "POST", gqlURL, 200, req, `{"data":{"node":{"id":"x"}}}`)
	}
	entries := Analyze([]models.Exchange{mk(gidUser42), mk(gidOrder42)})
	if len(entries) != 1 || entries[0].Verdict != VerdictTypeConfusion {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.TypeConfusionLocals != 1 || len(e.GlobalIDTypes) != 2 {
		t.Fatalf("confusion fields: %+v", e)
	}
	if !strings.Contains(e.Detail(), "never auto-confirm") {
		t.Fatalf("detail must flag no auto-confirm: %s", e.Detail())
	}
}

func TestGlobalIDServedNonNodeAndRefusedNode(t *testing.T) {
	req := gqlReq(`query($ref: ID!) { user(ref: $ref) { id } }`, `{"ref":"`+gidUser42+`"}`)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, req, `{"data":{"user":{"id":"x"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictGlobalIDServed {
		t.Fatalf("entries = %+v", entries)
	}
	// Refused node global ID is not a served signal.
	nodeReq := gqlReq(`query($id: ID!) { node(id: $id) { id } }`, `{"id":"`+gidUser42+`"}`)
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, nodeReq,
			`{"data":{"node":null},"errors":[{"message":"forbidden"}]}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRefusedOnly {
		t.Fatalf("refused entries = %+v", entries)
	}
	if entries[0].GlobalIDValues != 1 || !entries[0].NodeField {
		t.Fatalf("refused global surface lost: %+v", entries[0])
	}
}

func TestNonGlobalBase64VariableNotHarvested(t *testing.T) {
	// A base64 cursor that does not decode to Type:local
	// must not become an ID variable.
	req := gqlReq(`query($cursor: String) { feed(cursor: $cursor) { id } }`,
		`{"cursor":"aGVsbG8td29ybGQ="}`)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, req, `{"data":{"feed":{"id":"x"}}}`),
		ex("bob", "POST", gqlURL, 200, req, `{"data":{"feed":{"id":"x"}}}`),
	})
	if len(entries) != 1 || entries[0].Verdict == VerdictGlobalIDCrossServed ||
		entries[0].Verdict == VerdictCrossIDServed || entries[0].GlobalIDValues != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
