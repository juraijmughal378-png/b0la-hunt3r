package globalid

// Lane H 2026-12-31: duplicate-key differentials.
// ScanBody harvested the last spelling of a duplicated
// variables key (encoding/json last-wins) although the
// graphql inventory refuses the same envelope outright;
// ScanQuery harvested both spellings of a duplicated
// argument. Neither spelling may be judged. Failing-
// first, with positive controls for the clean shapes
// and strict-spelling pins for gid/base64 variants.

import (
	"encoding/base64"
	"testing"
)

func laneHB64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func TestLaneH20261231ScanBodyDuplicateKeys(t *testing.T) {
	doc := laneHB64("Document:42")
	user := laneHB64("User:7")
	for name, body := range map[string]string{
		"duplicate variables key": `{"query":"query($ref:ID){node(id:$ref){id}}","variables":{"ref":"` + doc + `","ref":"` + user + `"}}`,
		"duplicate nested key":    `{"query":"query($ref:ID){node(id:$ref){id}}","variables":{"input":{"ref":"` + doc + `","ref":"` + user + `"}}}`,
	} {
		if refs := ScanBody(body); len(refs) != 0 {
			t.Errorf("%s: duplicate key harvested: %+v", name, refs)
		}
	}
	// Positive control: the clean envelope still harvests.
	refs := ScanBody(`{"query":"query($ref:ID){node(id:$ref){id}}","variables":{"ref":"` + doc + `"}}`)
	if len(refs) != 1 || !refs[0].IsGlobal || refs[0].Global.Type != "Document" {
		t.Errorf("clean envelope lost its harvest: %+v", refs)
	}
}

func TestLaneH20261231ScanQueryDuplicateArguments(t *testing.T) {
	doc := laneHB64("Document:42")
	user := laneHB64("User:7")
	for name, q := range map[string]string{
		"duplicate id argument":  `query{node(id:"` + doc + `",id:"` + user + `"){id}}`,
		"duplicate ids argument": `query{nodes(ids:["` + doc + `"],ids:["` + user + `"]){id}}`,
		"duplicate input field":  `query{node(input:{id:"` + doc + `",id:"` + user + `"}){id}}`,
	} {
		for _, r := range ScanQuery(q) {
			if r.IsGlobal {
				t.Errorf("%s: duplicate argument harvested a global ID: %+v", name, r)
			}
		}
	}
	// Positive control: distinct arguments still harvest.
	refs := ScanQuery(`query{node(id:"` + doc + `"){id}}`)
	if len(refs) != 1 || !refs[0].IsGlobal {
		t.Errorf("clean node argument lost: %+v", refs)
	}
}

// Strict spellings stay unrecognised, and the two
// dialects / type-case variants never share a key.
func TestLaneH20261231StrictSpellingsAndKeys(t *testing.T) {
	for _, c := range []string{
		"gid://shopify/Document/42/", "gid://shopify/Document/42?x=1",
		"gid://shopify/Document/42#frag", "gid://SHOPIFY/Document/42",
		"gid://shopify:443/Document/42", "gid://shopify/Document/%34%32",
		"sgid://shopify/Document/42", "GID://shopify/Document/42",
		" " + laneHB64("Document:42"), laneHB64("Document:42") + "\n",
		laneHB64("Document: 42"), laneHB64(" Document:42"),
	} {
		if _, ok := Decode(c); ok {
			t.Errorf("loose spelling recognised: %q", c)
		}
	}
	gid, ok1 := Decode("gid://shopify/Document/42")
	b64, ok2 := Decode(laneHB64("Document:42"))
	lower, ok3 := Decode(laneHB64("document:42"))
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("positive controls failed: %v %v %v", ok1, ok2, ok3)
	}
	if gid.Key() == b64.Key() {
		t.Error("gid and base64 dialects share a key")
	}
	if b64.Key() == lower.Key() {
		t.Error("type-case variants share a key")
	}
	// UUID local case is the one canonicalisation.
	upper, _ := Decode(laneHB64("Document:550E8400-E29B-41D4-A716-446655440000"))
	lowerUUID, _ := Decode(laneHB64("Document:550e8400-e29b-41d4-a716-446655440000"))
	if upper.Key() != lowerUUID.Key() {
		t.Error("UUID case variants split a key")
	}
}

// Duplicate variable definitions with different defaults
// are the same differential as duplicate arguments:
// neither default may be harvested. A cyclic variables
// structure stays bounded.
func TestLaneH20261231DuplicateVariableDefaults(t *testing.T) {
	doc := laneHB64("Document:42")
	user := laneHB64("User:7")
	q := `query($ref:ID="` + doc + `",$ref:ID="` + user + `"){node(id:$ref){id}}`
	for _, r := range ScanQuery(q) {
		if r.IsGlobal {
			t.Errorf("duplicate variable default harvested: %+v", r)
		}
	}
	// Positive control: one definition still harvests.
	refs := ScanQuery(`query($ref:ID="` + doc + `"){node(id:$ref){id}}`)
	found := false
	for _, r := range refs {
		if r.IsGlobal && r.Global.Type == "Document" {
			found = true
		}
	}
	if !found {
		t.Errorf("single variable default lost: %+v", refs)
	}
	cyc := map[string]any{}
	cyc["self"] = cyc
	cyc["ref"] = doc
	if refs := CollectFromVariables(cyc); len(refs) > 512 {
		t.Errorf("cyclic variables unbounded: %d refs", len(refs))
	}
}

// Malformed JSON must terminate: the duplicate-key walk
// once looped forever on "[\\x00" (fuzz-found, lane H).
func TestLaneH20261231ScanBodyMalformedTerminates(t *testing.T) {
	for _, body := range []string{
		"[\x00", "[{", `{"variables":`, `{"variables":{"ref":`,
		"[[[[", `{"a":[}`, "\x00",
	} {
		if refs := ScanBody(body); len(refs) != 0 {
			t.Errorf("malformed %q harvested: %+v", body, refs)
		}
	}
}

// Encode/Decode round-trips preserve type, local ID and
// key across alphabets, padding and dialects; swaps
// never auto-confirm.
func TestLaneH20261231RoundTripAndSwapHonesty(t *testing.T) {
	for _, alphabet := range []string{AlphabetStd, AlphabetURL} {
		for _, padded := range []bool{true, false} {
			enc, ok := Encode("Document", "42", alphabet, padded)
			if !ok {
				t.Fatalf("Encode %s padded=%v refused", alphabet, padded)
			}
			g, ok := Decode(enc)
			if !ok || g.Type != "Document" || g.LocalID != "42" {
				t.Errorf("round-trip %s padded=%v: %+v", alphabet, padded, g)
			}
		}
	}
	gid, ok := EncodeGID("shopify", "Document", "42")
	if !ok {
		t.Fatal("EncodeGID refused")
	}
	if g, ok := Decode(gid); !ok || g.Service != "shopify" {
		t.Errorf("gid round-trip: %+v", g)
	}
	for _, swap := range GenerateSwaps(gid, "43", []string{"User", "Document"}) {
		if swap.AutoConfirm {
			t.Errorf("swap auto-confirms: %+v", swap)
		}
	}
}

// Deeply nested malformed JSON terminates without
// unbounded recursion blow-up.
func TestLaneH20261231DeepNestingTerminates(t *testing.T) {
	body := ""
	for i := 0; i < 10000; i++ {
		body += "["
	}
	if refs := ScanBody(body); len(refs) != 0 {
		t.Errorf("deep nesting harvested: %+v", refs)
	}
}
