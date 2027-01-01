package oracle

import (
	"encoding/hex"
	"testing"
)

// Adversarial lane 2026-12-28 regressions.

// The 2026-12-27 substring fix only bound the raw/decoded
// occurrence: an encoded spelling of a LONGER value still
// contains the encoded spelling of the private value as a
// prefix (hex/percent are bytewise), and raw occurrences
// glued by a hyphen, underscore or a non-ASCII letter were
// still treated as the whole value.
func TestReview20261228PrivateValueEncodedAndGluedSubstring(t *testing.T) {
	pv := []PrivateValue{{Field: "fullName", Value: "Alice Smith"}}
	bodies := []string{
		`{"fullName":"` + hex.EncodeToString([]byte("Alice Smithson")) + `"}`,
		`{"fullName":"Alice%20Smithson"}`,
		`{"fullName":"Alice Smith-Jones"}`,
		`{"fullName":"Alice Smith_Jones"}`,
		"{\"fullName\":\"Alice Smithé\"}",
	}
	for _, body := range bodies {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			PrivateValues: pv, Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Fatalf("longer glued value confirmed: %s -> %+v", body, d)
		}
	}
	// A needle starting with a non-ASCII letter glued on the left.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "fullName", Value: "Émile Zola"}},
		Replay:        result(200, `{"fullName":"xÉmile Zola"}`)})
	if d.Verdict == Confirmed {
		t.Fatalf("left-glued unicode value confirmed: %+v", d)
	}
	// Positive controls: exact, possessive, sentence-final and
	// whole-value hex spellings still confirm.
	for _, body := range []string{
		`{"fullName":"Alice Smith"}`,
		`{"note":"Alice Smith's note"}`,
		`{"note":"owner is Alice Smith."}`,
		`{"fullName":"` + hex.EncodeToString([]byte("Alice Smith")) + `"}`,
		`{"fullName":"Alice%20Smith"}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			PrivateValues: pv, Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Fatalf("genuine private value must still confirm: %s -> %+v", body, d)
		}
	}
}

// CanonicalHash learned UseNumber on 2026-12-27, but the
// object-id extraction still went through float64: the
// neighbour snowflake id rounded to the canary id, so the
// JudgeWrite wrong-object guard passed and a post-state
// naming a different object confirmed as an alteration.
func TestReview20261228SnowflakeObjectIDNotNeighbour(t *testing.T) {
	_, marker := registryWith(t, "alice")
	pre := SnapshotFrom(result(200,
		`{"id":9007199254740992,"body":"`+marker+`"}`), marker)
	post := SnapshotFrom(result(200,
		`{"id":9007199254740993,"body":"someone else"}`), marker)
	if pre.ObjectID != "9007199254740992" || post.ObjectID != "9007199254740993" {
		t.Fatalf("snowflake ids collapsed: pre=%q post=%q", pre.ObjectID, post.ObjectID)
	}
	writeRes := result(200, `{}`)
	writeRes.Exchange.Method = "PUT" // recorded verb binds the claim (lane H)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "PUT", Pre: pre, Write: writeRes, Post: post})
	if d.Verdict == Confirmed {
		t.Fatalf("neighbour-object post-state confirmed: %+v", d)
	}
	// Positive control: same snowflake id, marker stripped.
	postSame := SnapshotFrom(result(200,
		`{"id":9007199254740992,"body":"pwned"}`), marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "PUT", Pre: pre, Write: writeRes, Post: postSame})
	if d.Verdict != Confirmed {
		t.Fatalf("genuine same-object alteration must confirm: %+v", d)
	}
	// Field-stripped read: neighbour id is not the owner's object.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		ObjectID: "9007199254740992",
		Replay:   result(200, `{"id":9007199254740993}`)})
	if d.Class == ClassFieldStripped {
		t.Fatalf("neighbour id judged field-stripped read of owner object: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		ObjectID: "9007199254740992",
		Replay:   result(200, `{"id":9007199254740992}`)})
	if d.Class != ClassFieldStripped {
		t.Fatalf("exact snowflake id must still judge field-stripped: %+v", d)
	}
}

// BindObjectURL drops credential query parameters so a
// rotating credential neither breaks the binding nor is
// hashed into evidence — but only the snake_case spellings.
// The camelCase/joined spellings the GraphQL binder already
// treats as credentials (accessToken, clientSecret, ...)
// bound literally here.
func TestReview20261228BoundURLCredentialSpellings(t *testing.T) {
	for _, param := range []string{
		"accessToken", "authToken", "refreshToken", "idToken",
		"client_secret", "clientSecret", "userPassword",
		"private_key", "x_api_key", "passwd",
	} {
		a, err := BindObjectURL("https://api.test/notes/12?" + param + "=AAA111")
		if err != nil {
			t.Fatal(err)
		}
		b, err := BindObjectURL("https://api.test/notes/12?" + param + "=BBB222")
		if err != nil {
			t.Fatal(err)
		}
		if a.Hash != b.Hash {
			t.Fatalf("rotating %s broke object binding", param)
		}
	}
	// Controls: a different object still differs, and an
	// id-prefixed secret names the object and still binds.
	a, _ := BindObjectURL("https://api.test/notes/12?accessToken=AAA111")
	other, _ := BindObjectURL("https://api.test/notes/13?accessToken=AAA111")
	if a.Hash == other.Hash {
		t.Fatal("different objects bound identical")
	}
	s1, _ := BindObjectURL("https://api.test/notes/12?idSecret=AAA111")
	s2, _ := BindObjectURL("https://api.test/notes/12?idSecret=BBB222")
	if s1.Hash == s2.Hash {
		t.Fatal("idSecret must still bind as object identity")
	}
}

// JudgeWrite treats a soft delete as a delete and refuses an
// already-soft-deleted pre-state; JudgeMarkerlessDelete did
// neither: a post-state still listing the object with
// deleted_at set judged NOT_CONFIRMED (false enforced), and
// a pre-state already soft-deleted could confirm when the
// row later vanished.
func TestReview20261228MarkerlessSoftDelete(t *testing.T) {
	base := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
		PreStatus:    200, WriteStatus: 200, WriteBody: `{}`, PostStatus: 200,
		PreBody: `[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":99,"BasketId":14}}]`,
	}
	// Post: object row survives but is soft-deleted.
	in := base
	in.PostBody = `[{"BasketItem":{"id":12,"BasketId":14,"deleted_at":"2026-12-28T10:00:00Z"}},{"BasketItem":{"id":99,"BasketId":14}}]`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Confirmed {
		t.Fatalf("soft-deleted post-state must confirm delete: %+v", d)
	}
	// Pre already soft-deleted, post gone: proves nothing about B.
	in = base
	in.PreBody = `[{"BasketItem":{"id":12,"BasketId":14,"deleted_at":"2026-12-27T10:00:00Z"}},{"BasketItem":{"id":99,"BasketId":14}}]`
	in.PostBody = `[{"BasketItem":{"id":99,"BasketId":14}}]`
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Fatalf("already-soft-deleted pre-state confirmed: %+v", d)
	}
	// Control soft-deleted in post: owner view changed, unattributed.
	in = base
	in.PostBody = `[{"BasketItem":{"id":99,"BasketId":14,"is_deleted":true}}]`
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Fatalf("soft-deleted control confirmed: %+v", d)
	}
	// Positive controls: plain gone confirms, plain intact does not.
	in = base
	in.PostBody = `[{"BasketItem":{"id":99,"BasketId":14}}]`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Confirmed {
		t.Fatalf("plain delete must still confirm: %+v", d)
	}
	in.PostBody = base.PreBody
	if d := JudgeMarkerlessDelete(in); d.Verdict != NotConfirmed {
		t.Fatalf("intact object must still judge not confirmed: %+v", d)
	}
	// deleted_at null is not a soft delete.
	in.PostBody = `[{"BasketItem":{"id":12,"BasketId":14,"deleted_at":null}},{"BasketItem":{"id":99,"BasketId":14}}]`
	if d := JudgeMarkerlessDelete(in); d.Verdict != NotConfirmed {
		t.Fatalf("deleted_at null judged deleted: %+v", d)
	}
}
