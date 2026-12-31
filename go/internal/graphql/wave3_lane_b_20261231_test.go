package graphql

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave3Ex(label, body, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: "POST",
		URL: "https://api.example.test/graphql", Status: 200,
		RequestBody: body, ResponseBody: resp}
}

// Wave3 lane B: shapes a server refuses must not be
// inventoried as served — several operations with no
// operationName, a non-string operationName, and
// malformed variables each fabricated a cross-serve.
func TestWave3LaneBRefusedShapesNotServed(t *testing.T) {
	resp := `{"data":{"invoice":{"id":"42"}}}`
	multi := `{"query":"query A($id:ID!){invoice(id:$id){id}} query B($id:ID!){invoice(id:$id){id}}","variables":{"id":"42"}}`
	if got := Analyze([]models.Exchange{wave3Ex("alice", multi, resp), wave3Ex("bob", multi, resp)}); len(got) != 0 {
		t.Errorf("multi-op without operationName inventoried: %+v", got)
	}
	badName := `{"query":"query A($id:ID!){invoice(id:$id){id}}","operationName":123,"variables":{"id":"42"}}`
	if got := Analyze([]models.Exchange{wave3Ex("alice", badName, resp)}); len(got) != 0 {
		t.Errorf("non-string operationName inventoried: %+v", got)
	}
	badVars := `{"query":"query($id:ID!){invoice(id:$id){id}}","variables":"notjson"}`
	if got := Analyze([]models.Exchange{wave3Ex("alice", badVars, resp)}); len(got) != 0 {
		t.Errorf("malformed variables inventoried: %+v", got)
	}
	// Positive control: named operation still inventories.
	named := `{"query":"query A($id:ID!){invoice(id:$id){id}} query B($id:ID!){user(id:$id){id}}","operationName":"A","variables":{"id":"42"}}`
	got := Analyze([]models.Exchange{wave3Ex("alice", named, resp), wave3Ex("bob", named, resp)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Errorf("named operation = %+v, want one cross_id_served", got)
	}
}

// The same label in NFC/NFD/accent spellings is one
// identity, never a fabricated cross-serve.
func TestWave3LaneBLabelAccentFold(t *testing.T) {
	q := `{"query":"query($id:ID!){invoice(id:$id){id}}","variables":{"id":"42"}}`
	resp := `{"data":{"invoice":{"id":"42"}}}`
	got := Analyze([]models.Exchange{
		wave3Ex("alicé", q, resp), wave3Ex("alicé", q, resp), wave3Ex("alice", q, resp)})
	if len(got) != 1 || got[0].CrossIDValues != 0 || len(got[0].Identities) != 1 {
		t.Errorf("accent label spellings = %+v, want one identity, no cross", got)
	}
}

// Error payloads in non-list shapes and on 400/422 are
// refusals; persisted queries inventory their ID
// variables; enum ID arguments harvest like strings.
func TestWave3LaneBErrorShapesPersistedEnum(t *testing.T) {
	q := `{"query":"query($id:ID!){invoice(id:$id){id}}","variables":{"id":"42"}}`
	got := Analyze([]models.Exchange{wave3Ex("alice", q, `{"errors":{"message":"forbidden"}}`)})
	if len(got) != 1 || got[0].Verdict != VerdictRefusedOnly {
		t.Errorf("errors object = %+v, want refused_only", got)
	}
	e := wave3Ex("alice", q, `{"errors":[{"message":"bad"}]}`)
	e.Status = 400
	got = Analyze([]models.Exchange{e})
	if len(got) != 1 || got[0].Verdict != VerdictRefusedOnly {
		t.Errorf("400 with errors = %+v, want refused_only", got)
	}
	persisted := `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}},"variables":{"id":"42"}}`
	got = Analyze([]models.Exchange{wave3Ex("alice", persisted, `{"data":{"invoice":{"id":"42"}}}`)})
	if len(got) != 1 || got[0].Verdict != VerdictInconclusive ||
		len(got[0].IDVariables) != 1 || got[0].IDVariables[0] != "id" {
		t.Errorf("persisted = %+v, want inconclusive with id variable", got)
	}
	enumQ := `{"query":"{invoice(id:INV_42){id}}"}`
	resp := `{"data":{"invoice":{"id":"42"}}}`
	got = Analyze([]models.Exchange{wave3Ex("alice", enumQ, resp), wave3Ex("bob", enumQ, resp)})
	if len(got) != 1 || got[0].Verdict != VerdictCrossIDServed {
		t.Errorf("enum ID = %+v, want cross_id_served", got)
	}
}

// Oversized batches/documents judge nothing rather
// than expanding unboundedly or truncating.
func TestWave3LaneBBoundedInventory(t *testing.T) {
	batch := "["
	for i := 0; i < 1001; i++ {
		if i > 0 {
			batch += ","
		}
		batch += `{"query":"{me{id}}"}`
	}
	batch += "]"
	if got := Analyze([]models.Exchange{wave3Ex("alice", batch, `[]`)}); len(got) != 0 {
		t.Errorf("1001-op batch inventoried %d entries, want none", len(got))
	}
}
