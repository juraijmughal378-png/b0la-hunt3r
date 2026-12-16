package globalid

import (
	"encoding/base64"
	"strings"
	"testing"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestDecodeStdPaddedNumeric(t *testing.T) {
	g, ok := Decode("VXNlcjo0Mg==") // User:42
	if !ok || g.Type != "User" || g.LocalID != "42" || g.Kind != LocalNumeric ||
		g.Alphabet != AlphabetStd || !g.Padded || g.Nested {
		t.Fatalf("got %+v ok=%v", g, ok)
	}
}

func TestDecodeURLUnpaddedUUID(t *testing.T) {
	raw := "VXNlcjo1NTBlODQwMC1lMjliLTQxZDQtYTcxNi00NDY2NTU0NDAwMDA"
	g, ok := Decode(raw)
	if !ok || g.Kind != LocalUUID || g.Padded ||
		g.LocalID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("got %+v ok=%v", g, ok)
	}
	// Same object, padded std spelling: one Key.
	other, ok := Decode(b64("User:550E8400-E29B-41D4-A716-446655440000"))
	if !ok || other.Key() != g.Key() {
		t.Fatalf("uuid key mismatch: %+v vs %+v", other, g)
	}
}

func TestDecodeAlphabetsAndPaddingPreserved(t *testing.T) {
	// Local ID chosen so std and url alphabets differ.
	plain := "Note:~"
	std := base64.StdEncoding.EncodeToString([]byte(plain))
	url := base64.URLEncoding.EncodeToString([]byte(plain))
	// ~ is valid local; > is not, so use a decodable pair instead.
	plain = "Note:~"
	std = base64.StdEncoding.EncodeToString([]byte(plain))
	url = base64.RawURLEncoding.EncodeToString([]byte(plain))
	gs, ok1 := Decode(std)
	gu, ok2 := Decode(url)
	if !ok1 || !ok2 || gs.Alphabet != AlphabetStd || gu.Alphabet != AlphabetURL || gu.Padded {
		t.Fatalf("std=%+v/%v url=%+v/%v", gs, ok1, gu, ok2)
	}
	if v, ok := gu.WithLocal("~~"); !ok || strings.ContainsAny(v, "+/=") {
		t.Fatalf("url re-encode leaked std alphabet/padding: %q %v", v, ok)
	}
	if v, ok := gs.WithLocal("99"); !ok || v != base64.RawStdEncoding.EncodeToString([]byte("Note:99")) {
		t.Fatalf("std re-encode: %q %v", v, ok)
	}
}

func TestDecodeRejectsNonGlobal(t *testing.T) {
	cases := map[string]string{
		"empty":            "",
		"too short":        "VXk=",
		"plain type id":    "User:42",
		"plain numeric":    "42",
		"invalid chars":    "VXNlcjo0Mg==!",
		"whitespace":       " VXNlcjo0Mg== ",
		"inner space":      "VXNs cjo0Mg==",
		"bad padding len":  "VXNlcjo0Mg=",
		"excess padding":   "VXNlcjo0Mg===",
		"pad then data":    "VXNl=jo0Mg==",
		"unpadded mod1":    "VXNlcjo0M",
		"mixed alphabets":  "VXNlcjo+/w-_",
		"no colon decoded": b64("justastring"),
		"numeric type":     b64("12:34"),
		"empty local":      b64("User:"),
		"empty type":       b64(":42"),
		"prose decoded":    b64("User: hello world"),
		"json decoded":     b64(`{"id":42}`),
		"unicode type":     b64("Usér:42"),
		"unicode local":    b64("User:café"),
		"control local":    b64("User:4\x002"),
		"double encoded":   b64(b64("User:42")),
		"non-canonical":    "VXNlcjo0Mh==", // trailing bits set
		"huge":             strings.Repeat("QQ", MaxCandidateLen),
		"long type":        b64(strings.Repeat("A", MaxTypeLen+1) + ":42"),
		"long local":       b64("User:" + strings.Repeat("9", MaxLocalLen+1)),
	}
	for name, in := range cases {
		if g, ok := Decode(in); ok {
			t.Errorf("%s: Decode(%q) = %+v, want reject", name, in, g)
		}
	}
}

func TestDecodeTypeWithColonInLocal(t *testing.T) {
	g, ok := Decode(b64("User:tenant:42"))
	if !ok || g.Type != "User" || g.LocalID != "tenant:42" || g.Kind != LocalOpaque {
		t.Fatalf("got %+v ok=%v", g, ok)
	}
	if v, ok := g.WithLocal("tenant:99"); !ok || v != b64("User:tenant:99") {
		t.Fatalf("re-encode: %q %v", v, ok)
	}
}

func TestDecodeNestedFlaggedNotUnwrapped(t *testing.T) {
	inner := b64("Order:7")
	g, ok := Decode(b64("User:" + inner))
	if !ok || !g.Nested || g.LocalID != inner {
		t.Fatalf("got %+v ok=%v", g, ok)
	}
}

func TestEncodeRejectsUnrecognisable(t *testing.T) {
	for _, tc := range [][4]any{
		{"", "42", AlphabetStd, true},
		{"User", "", AlphabetStd, true},
		{"12", "42", AlphabetStd, true},
		{"User", "a b", AlphabetStd, true},
		{"User", "42", "bogus", true},
	} {
		if v, ok := Encode(tc[0].(string), tc[1].(string), tc[2].(string), tc[3].(bool)); ok {
			t.Errorf("Encode%v = %q, want reject", tc, v)
		}
	}
	// Round trip: everything Encode mints, Decode accepts.
	for _, alphabet := range []string{AlphabetStd, AlphabetURL} {
		for _, padded := range []bool{true, false} {
			v, ok := Encode("app.User", "42", alphabet, padded)
			if !ok {
				t.Fatalf("Encode %s/%v failed", alphabet, padded)
			}
			g, ok := Decode(v)
			// Alphabet may report std for a URL spelling
			// that uses no URL-only characters.
			if !ok || g.Type != "app.User" || g.LocalID != "42" || g.Padded != padded {
				t.Fatalf("round trip %q -> %+v %v", v, g, ok)
			}
		}
	}
}

func TestGenerateSwapsSameType(t *testing.T) {
	cands := GenerateSwaps("VXNlcjo0Mg==", "99", nil)
	if len(cands) != 1 || cands[0].Kind != SwapSameType ||
		cands[0].Value != "VXNlcjo5OQ==" || cands[0].TypeConfusion ||
		cands[0].AutoConfirm {
		t.Fatalf("got %+v", cands)
	}
	// Victim given as a global ID of the same type.
	cands = GenerateSwaps("VXNlcjo0Mg==", b64("User:99"), nil)
	if len(cands) != 1 || cands[0].Kind != SwapSameType || cands[0].Value != "VXNlcjo5OQ==" {
		t.Fatalf("global victim: %+v", cands)
	}
	// Same object: no candidate.
	if c := GenerateSwaps("VXNlcjo0Mg==", "42", nil); len(c) != 0 {
		t.Fatalf("same object: %+v", c)
	}
	if c := GenerateSwaps("not-a-global-id!!", "99", []string{"Order"}); c != nil {
		t.Fatalf("non-global original: %+v", c)
	}
}

func TestGenerateSwapsTypeConfusionFlagged(t *testing.T) {
	cands := GenerateSwaps("VXNlcjo0Mg==", b64("Order:99"), []string{"Order", "Note", "User", "Order", "bad type!"})
	// victim type-confusion + Note + Order variants; User
	// (own type) and duplicates/invalid dropped, sorted.
	if len(cands) != 3 {
		t.Fatalf("got %+v", cands)
	}
	for _, c := range cands {
		if !c.TypeConfusion || c.Kind != SwapTypeConfusion || c.AutoConfirm {
			t.Errorf("unflagged confusion candidate: %+v", c)
		}
		if g, ok := Decode(c.Value); !ok || g.Type != c.Type || g.LocalID != c.LocalID {
			t.Errorf("candidate value does not decode to its claim: %+v", c)
		}
	}
	if cands[1].Type != "Note" || cands[2].Type != "Order" {
		t.Fatalf("confusion types not sorted: %+v", cands)
	}
}

func TestScanQueryNodeShapes(t *testing.T) {
	q := `query { node(id: "VXNlcjo0Mg==") { id } nodes(ids: ["Tm90ZTo3", "VXNlcjo5OQ=="]) { id } }`
	refs := ScanQuery(q)
	if len(refs) != 3 {
		t.Fatalf("got %+v", refs)
	}
	for _, r := range refs {
		if !r.IsNodeField || !r.IsGlobal {
			t.Errorf("node ref not recognised: %+v", r)
		}
	}
	if refs[0].Global.Type != "User" || refs[1].Global.Type != "Note" {
		t.Fatalf("types: %+v", refs)
	}
}

func TestScanQueryVariableAndAliasedAndComment(t *testing.T) {
	q := "# node(id: \"VXNlcjo5OQ==\") in a comment\n" +
		`query Q($id: ID!) { me: node(id: $id) { id } user(ref: "VXNlcjo0Mg==") { id } plain(cursor: "abc") { id } }`
	refs := ScanQuery(q)
	if len(refs) != 2 {
		t.Fatalf("got %+v", refs)
	}
	if refs[0].Variable != "id" || !refs[0].IsNodeField || refs[0].Value != "" {
		t.Errorf("variable ref: %+v", refs[0])
	}
	// Global value under a non-ID argument name is caught.
	if refs[1].Argument != "ref" || !refs[1].IsGlobal || refs[1].IsNodeField {
		t.Errorf("ref-arg global: %+v", refs[1])
	}
}

func TestScanBodyResolvesVariablesAnyName(t *testing.T) {
	body := `{"query":"query Q($cursor: ID!) { node(id: $cursor) { id } }","variables":{"cursor":"VXNlcjo0Mg==","other":"hello"}}`
	refs := ScanBody(body)
	found := false
	for _, r := range refs {
		if r.IsNodeField && r.IsGlobal && r.Global.Type == "User" && r.Path == "variables.cursor" {
			found = true
		}
		if r.Value == "hello" {
			t.Errorf("non-id non-global variable harvested: %+v", r)
		}
	}
	if !found {
		t.Fatalf("node global via cursor variable not resolved: %+v", refs)
	}
}

func TestScanBodyNodesListAndBatch(t *testing.T) {
	body := `[{"query":"query { nodes(ids: $ids) { id } }","variables":{"ids":["Tm90ZTo3","VXNlcjo0Mg=="]}},` +
		`{"query":"query { user(id: 42) { id } }","variables":{}}]`
	refs := ScanBody(body)
	var nodeGlobals, numeric int
	for _, r := range refs {
		if r.IsNodeField && r.IsGlobal {
			nodeGlobals++
			if !strings.HasPrefix(r.Path, "[0].variables.ids[") {
				t.Errorf("batch path: %+v", r)
			}
		}
		if r.Value == "42" && !r.IsGlobal {
			numeric++
		}
	}
	if nodeGlobals != 2 || numeric != 1 {
		t.Fatalf("nodeGlobals=%d numeric=%d refs=%+v", nodeGlobals, numeric, refs)
	}
}

func TestScanBodyNonGraphQLAndAdversarial(t *testing.T) {
	for _, body := range []string{
		"", "not json", `{"userId":42}`, `[]`,
		strings.Repeat("x", 5<<20),
		`{"query":"{ node(id: \"` + strings.Repeat("A", 100000) + `\") { id } }","variables":{}}`,
	} {
		refs := ScanBody(body) // must not panic or hang
		for _, r := range refs {
			if r.IsGlobal && len(r.Value) > MaxCandidateLen {
				t.Errorf("oversized global accepted: %d chars", len(r.Value))
			}
		}
	}
	if refs := ScanBody(`{"userId":42}`); refs != nil {
		t.Fatalf("non-GraphQL body: %+v", refs)
	}
}

func TestCollectFromVariablesNestedDeterministic(t *testing.T) {
	vars := map[string]any{
		"input": map[string]any{"ref": "VXNlcjo0Mg==", "userId": "7"},
		"ids":   []any{"Tm90ZTo3", "plain"},
		"valid": "VXNlcjo5OQ==", // not an ID name, but global-valued
		"grid":  "not-an-id",
	}
	refs := CollectFromVariables(vars)
	var paths []string
	for _, r := range refs {
		paths = append(paths, r.Path)
	}
	want := []string{"variables.ids[0]", "variables.ids[1]", "variables.input.ref", "variables.input.userId", "variables.valid"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("paths=%v want %v (refs %+v)", paths, want, refs)
	}
}

func TestIsIDNameBoundaries(t *testing.T) {
	for _, name := range []string{"id", "userId", "user_id", "userID", "ids", "nodeIds", "uuid"} {
		if !IsIDName(name) {
			t.Errorf("%q should be an ID name", name)
		}
	}
	for _, name := range []string{"valid", "grid", "cursor", "ref", "identity"} {
		if IsIDName(name) {
			t.Errorf("%q should not be an ID name", name)
		}
	}
}
