package globalid

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Lane N (2026-12-23): degenerate Type:local shapes were
// accepted (separator-only locals, "_" type, doubled type
// separators), and ScanBody ignored operationName, so an
// unselected operation's / unspread fragment's global ID
// inventoried as if it executed. Double-encoding and
// alphabet mixing pins included.
func TestLaneNDegenerateShapesRejected(t *testing.T) {
	for _, plain := range []string{
		"User:====", "User::", "User:..", "User:-",
		"_:1", "__:1", "Us..er:42", "Us.-er:42", "Us-.er:42",
	} {
		if g, ok := Decode(b64(plain)); ok {
			t.Errorf("Decode(%q) = %+v, want reject", plain, g)
		}
		if v, ok := Encode(strings.SplitN(plain, ":", 2)[0], strings.SplitN(plain, ":", 2)[1], AlphabetStd, true); ok {
			t.Errorf("Encode(%q) = %q, want reject", plain, v)
		}
	}
	for _, plain := range []string{"app.User:42", "_User:42", "User:tenant:42", "User:-42", "my-type:42"} {
		if _, ok := Decode(b64(plain)); !ok {
			t.Errorf("Decode(%q) rejected, want accept", plain)
		}
	}
}

func TestLaneNDoubleEncodingAndAlphabetMixing(t *testing.T) {
	inner := b64("User:42")
	for _, cand := range []string{
		b64(inner), b64(b64(inner)),
		base64.URLEncoding.EncodeToString([]byte(inner)),
	} {
		if g, ok := Decode(cand); ok {
			t.Errorf("double-encoded %q decoded as %+v", cand, g)
		}
	}
	// Plain whose std spelling uses '+' and '/', url uses
	// '-' and '_': swapping one char across alphabets mixes.
	std := base64.StdEncoding.EncodeToString([]byte("User:>>>???"))
	url := base64.URLEncoding.EncodeToString([]byte("User:>>>???"))
	if !strings.ContainsAny(std, "+/") || !strings.ContainsAny(url, "-_") {
		t.Fatalf("fixture std=%s url=%s", std, url)
	}
	mixed1 := strings.Replace(std, "/", "_", 1) // '+' with '_'
	mixed2 := strings.Replace(std, "+", "-", 1) // '-' with '/'
	for _, cand := range []string{mixed1, mixed2} {
		if g, ok := Decode(cand); ok {
			t.Errorf("mixed-alphabet %q decoded as %+v", cand, g)
		}
	}
	// Each pure alphabet still decodes to the same key when
	// the local shape is valid.
	plain := "Note:~"
	gs, ok1 := Decode(base64.StdEncoding.EncodeToString([]byte(plain)))
	gu, ok2 := Decode(base64.URLEncoding.EncodeToString([]byte(plain)))
	if !ok1 || !ok2 || gs.Key() != gu.Key() {
		t.Errorf("pure alphabets: %+v/%v %+v/%v", gs, ok1, gu, ok2)
	}
}

func TestLaneNScanBodyOperationSelection(t *testing.T) {
	gid, ok := Encode("Invoice", "2", AlphabetStd, true)
	if !ok {
		t.Fatal("encode")
	}
	body := func(query, opName string) string {
		m := map[string]any{"query": query}
		if opName != "" {
			m["operationName"] = opName
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	// Unselected operation's global ID must not inventory.
	refs := ScanBody(body(`query A { node(id: "x") { id } } query B { node(id: "`+gid+`") { id } }`, "A"))
	for _, r := range refs {
		if r.Value == gid {
			t.Fatalf("unselected operation inventoried: %+v", refs)
		}
	}
	// Selected operation's does.
	refs = ScanBody(body(`query A { node(id: "x") { id } } query B { node(id: "`+gid+`") { id } }`, "B"))
	found := false
	for _, r := range refs {
		if r.Value == gid && r.IsGlobal {
			found = true
		}
	}
	if !found {
		t.Fatalf("selected operation missed: %+v", refs)
	}
	// Unknown operationName executes nothing.
	refs = ScanBody(body(`query A { node(id: "`+gid+`") { id } }`, "Nope"))
	for _, r := range refs {
		if r.Value == gid {
			t.Fatalf("unknown operationName inventoried: %+v", refs)
		}
	}
	// Unspread fragment excluded, spread fragment included.
	refs = ScanBody(body(`query { invoice(id: "1") { id } } fragment F on Query { node(id: "`+gid+`") { id } }`, ""))
	for _, r := range refs {
		if r.Value == gid {
			t.Fatalf("unspread fragment inventoried: %+v", refs)
		}
	}
	refs = ScanBody(body(`query { ...F } fragment F on Query { node(id: "`+gid+`") { id } }`, ""))
	found = false
	for _, r := range refs {
		if r.Value == gid {
			found = true
		}
	}
	if !found {
		t.Fatalf("spread fragment missed: %+v", refs)
	}
	// Batch: operationName honoured per envelope.
	batch := "[" + body(`query A { node(id: "x") { id } } query B { node(id: "`+gid+`") { id } }`, "A") +
		"," + body(`query { node(id: "`+gid+`") { id } }`, "") + "]"
	refs = ScanBody(batch)
	count := 0
	for _, r := range refs {
		if r.Value == gid {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("batch gid refs = %d (%+v), want 1", count, refs)
	}
}
