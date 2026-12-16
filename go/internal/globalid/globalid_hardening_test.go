package globalid

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Hardening wave 17 (2026-12-16).

func hardeningGID(plain string) string {
	return base64.StdEncoding.EncodeToString([]byte(plain))
}

func TestHardeningCollectCycleAndDepthTerminate(t *testing.T) {
	cyclic := map[string]any{"userId": "42"}
	cyclic["self"] = cyclic
	refs := CollectFromVariables(cyclic)
	found := false
	for _, r := range refs {
		if r.Value == "42" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cyclic variables lost the id ref: %+v", refs)
	}
	deep := map[string]any{"userId": "7"}
	cur := deep
	for i := 0; i < 5000; i++ {
		next := map[string]any{}
		cur["nest"] = next
		cur = next
	}
	_ = CollectFromVariables(deep) // must terminate
}

func TestHardeningCollectIntegerIDTypes(t *testing.T) {
	refs := CollectFromVariables(map[string]any{
		"userId": int64(42), "orderId": int(7), "tenantId": uint64(9),
		"score": int64(100),
	})
	vals := map[string]bool{}
	for _, r := range refs {
		vals[r.Value] = true
	}
	for _, want := range []string{"42", "7", "9"} {
		if !vals[want] {
			t.Errorf("integer id %s not collected: %+v", want, refs)
		}
	}
	if vals["100"] {
		t.Errorf("non-id integer collected: %+v", refs)
	}
}

func TestHardeningScanQueryVariableDefaultsAndBlockStrings(t *testing.T) {
	gid := hardeningGID("User:42")
	q := `query($id: ID = "` + gid + `", $cursor: String = "` + hardeningGID("Post:9") + `") { node(id: $id) { id } }`
	refs := ScanQuery(q)
	vals := map[string]bool{}
	for _, r := range refs {
		vals[r.Value] = true
	}
	if !vals[gid] {
		t.Errorf("variable default global id missed: %+v", refs)
	}
	// A block string is description text, not executable query:
	// a node() shape inside it must not inventory.
	q2 := "\"\"\" node(id: \"" + gid + "\") # not a comment\n\"\"\" query { viewer { id } }"
	for _, r := range ScanQuery(q2) {
		if r.Value == gid {
			t.Errorf("block-string content inventoried as a reference: %+v", r)
		}
	}
}

func TestHardeningScanBodyTrailingGarbageAndBadVariables(t *testing.T) {
	gid := hardeningGID("User:42")
	body := `{"query":"{ node(id: \"` + gid + `\") { id } }","variables":{}} trailing`
	if refs := ScanBody(body); refs != nil {
		t.Errorf("trailing garbage after envelope accepted: %+v", refs)
	}
	// A non-object variables value must not blind the query scan.
	body2 := `{"query":"{ node(id: \"` + gid + `\") { id } }","variables":"oops"}`
	found := false
	for _, r := range ScanBody(body2) {
		if r.Value == gid {
			found = true
		}
	}
	if !found {
		t.Errorf("bad variables blinded query references")
	}
}

func TestHardeningIDNameAndShapeBoundaries(t *testing.T) {
	for _, name := range []string{"ID", "Id", "IDS", "Ids"} {
		if !IsIDName(name) {
			t.Errorf("%q should be an ID name", name)
		}
	}
	for _, plain := range []string{"User.:42", "User-:42"} {
		if _, ok := Decode(hardeningGID(plain)); ok {
			t.Errorf("Decode(%q) accepted a degenerate shape", plain)
		}
	}
	if _, ok := Decode(hardeningGID("User:tenant:42")); !ok {
		t.Errorf("colon-bearing local id rejected")
	}
}

func TestHardeningHugeInputs(t *testing.T) {
	if _, ok := Decode(strings.Repeat("QQ", 100000)); ok {
		t.Errorf("huge candidate decoded")
	}
	q := "{ node(id: \"" + hardeningGID("User:1") + "\") { id } } " + strings.Repeat("# pad\n", 300000)
	if refs := ScanQuery(q); len(refs) == 0 {
		t.Errorf("reference before huge padding missed")
	}
}
