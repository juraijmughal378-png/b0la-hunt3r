package graphql

// Lane F 2026-12-25: gid://service/Type/local IDs in the
// inventory. Before: gid/gid cross-serve was only a raw
// cross-ID signal with no type recorded, and a gid in a
// badly named variable harvested nothing. Now the gid
// dialect inventories like base64 — but the dialects are
// never equated: gid vs base64 and service vs service
// produce no cross-identity global signal.

import (
	"encoding/base64"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func gidExchange20261225(who, query, id string) models.Exchange {
	return models.Exchange{
		IdentityLabel: who, Method: "POST",
		URL: "https://example.test/graphql", Status: 200,
		RequestBody: `{"query":"` + query + `","variables":{"id":"` + id + `"}}`,
		ResponseBody: `{"data":{"node":{"id":"x","body":"y"},` +
			`"document":{"id":"x","body":"y"}}}`,
	}
}

func TestInventoryGIDCrossServed20261225(t *testing.T) {
	const node = `query($id: ID!) { node(id: $id) { id body } }`
	entries := Analyze([]models.Exchange{
		gidExchange20261225("alice", node, "gid://lab/Document/1"),
		gidExchange20261225("bob", node, "gid://lab/Document/1"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictGlobalIDCrossServed ||
		entries[0].CrossGlobalIDValues != 1 ||
		len(entries[0].GlobalIDTypes) != 1 ||
		entries[0].GlobalIDTypes[0] != "Document" {
		t.Fatalf("gid/gid = %+v, want global_id_cross_served Document", entries)
	}
}

func TestInventoryGIDNeverEquated20261225(t *testing.T) {
	const node = `query($id: ID!) { node(id: $id) { id body } }`
	padded := base64.StdEncoding.EncodeToString([]byte("Document:1"))
	for name, pair := range map[string][2]string{
		"gid vs base64":      {"gid://lab/Document/1", padded},
		"gid vs raw":         {"gid://lab/Document/1", "1"},
		"service vs service": {"gid://lab/Document/1", "gid://other/Document/1"},
		"gid type vs type":   {"gid://lab/Document/1", "gid://lab/User/1"},
	} {
		entries := Analyze([]models.Exchange{
			gidExchange20261225("alice", node, pair[0]),
			gidExchange20261225("bob", node, pair[1]),
		})
		for _, e := range entries {
			if e.CrossGlobalIDValues != 0 ||
				e.Verdict == VerdictGlobalIDCrossServed {
				t.Errorf("%s: %+v, want no cross-global signal", name, e)
			}
		}
	}
	// Type confusion across gid types is still named: the
	// same local ID served under two types.
	entries := Analyze([]models.Exchange{
		gidExchange20261225("alice", node, "gid://lab/Document/1"),
		gidExchange20261225("alice", node, "gid://lab/User/1"),
	})
	if len(entries) != 1 || entries[0].TypeConfusionLocals != 1 {
		t.Errorf("gid type confusion = %+v, want TypeConfusionLocals=1", entries)
	}
}
