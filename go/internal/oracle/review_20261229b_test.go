package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Lane V second pass (2026-12-29): parser-ambiguous JSON
// (duplicate keys — first-wins vs last-wins readers
// disagree — and trailing data after the first document)
// must never confirm. The sharing declaration a
// first-wins reader sees must not be hidden by a later
// duplicate spelling, and a second document must not be
// silently ignored.

func TestReview20261229bDuplicateKeysNeverConfirm(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	bodies := map[string]string{
		// First-wins readers see a public object.
		"dup visibility public first": `{"visibility":"public","visibility":"private","body":"` + marker + `"}`,
		// Escaped spelling of the same key is the same key.
		"dup visibility escaped": `{"visibilit\u0079":"public","visibility":"private","body":"` + marker + `"}`,
		// First-wins readers see bob as a sharee.
		"dup shared_with first": `{"shared_with":["bob"],"shared_with":[],"body":"` + marker + `"}`,
		// Duplicate nested in the marker object.
		"dup nested": `{"data":{"is_public":true,"is_public":false,"body":"` + marker + `"}}`,
		// Any duplicate makes the document ambiguous, even
		// on an unrelated field: which object was served
		// depends on the reader.
		"dup unrelated": `{"id":1,"id":2,"body":"` + marker + `"}`,
		// Trailing second document declaring the object
		// public / shared must not be ignored.
		"trailing public doc":  `{"body":"` + marker + `"} {"visibility":"public"}`,
		"trailing garbage":     `{"body":"` + marker + `"} garbage`,
		"trailing second list": `[{"body":"` + marker + `"}] [{"shared_with":["bob"]}]`,
		// A BOM must not hide the public declaration
		// behind it from the sharing parse.
		"BOM public": "\ufeff" + `{"visibility":"public","body":"` + marker + `"}`,

		"BOM after space public": " \ufeff" + `{"visibility":"public","body":"` + marker + `"}`,
		// Unicode-spelled sharing keys/values are the
		// declaration a reader sees.
		"ZWSP visibility key":   `{"visibility\u200b":"public","body":"` + marker + `"}`,
		"fullwidth visibility":  `{"ｖｉｓｉｂｉｌｉｔｙ":"public","body":"` + marker + `"}`,
		"fullwidth public word": `{"visibility":"ｐｕｂｌｉｃ","body":"` + marker + `"}`,
		"ZWSP shared_with key":  `{"shared_with\u200b":["bob"],"body":"` + marker + `"}`,
	}
	for name, body := range bodies {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Errorf("%s: parser-ambiguous body confirmed: %+v", name, d)
		}
		if pub, shared := SharingGrantsForNeedle(body, marker, "bob"); !pub && !shared {
			t.Errorf("%s: SharingGrantsForNeedle = (%v,%v), want a downgrade", name, pub, shared)
		}
	}
	// Private-value branch, same bar.
	pv := []PrivateValue{{Field: "email", Value: "alice-private@example.com"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay: result(200, `{"visibility":"public","visibility":"private","email":"alice-private@example.com"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("private value in duplicate-key body confirmed: %+v", d)
	}
	// Positive controls: clean private confirms, clean
	// public downgrades, non-JSON marker body confirms.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"visibility":"private","body":"`+marker+`"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("clean private body no longer confirms: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"visibility":"public","body":"`+marker+`"}`)})
	if d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Errorf("clean public body: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `<html>`+marker+`</html>`)})
	if d.Verdict != Confirmed {
		t.Errorf("non-JSON marker body no longer confirms: %+v", d)
	}
}

func TestReview20261229bExtractAndHashAmbiguous(t *testing.T) {
	// Duplicate email keys: which value is the owner's
	// depends on the reader, so neither is extracted.
	if got := ExtractPrivateValues(`{"email":"alice-private@example.com","email":"bob@example.com"}`); len(got) != 0 {
		t.Errorf("duplicate-key extraction = %+v, want none", got)
	}
	if got := ExtractPrivateValues(`{"user":{"email":"alice-private@example.com","emai\u006c":"x@example.com"}}`); len(got) != 0 {
		t.Errorf("nested duplicate-key extraction = %+v, want none", got)
	}
	// Positive control.
	got := ExtractPrivateValues(`{"email":"alice-private@example.com"}`)
	if len(got) != 1 || got[0].Value != "alice-private@example.com" {
		t.Errorf("clean extraction = %+v", got)
	}
	// CanonicalHash: bodies differing only in the first
	// duplicate value are different states to a
	// first-wins reader; they must not hash equal.
	a := CanonicalHash(`{"id":"obj-1","state":"pending","state":"approved"}`)
	b := CanonicalHash(`{"id":"obj-1","state":"approved","state":"approved"}`)
	if a == b {
		t.Error("duplicate-key bodies differing in first value hash equal")
	}
	// Positive control: key order alone still hashes equal.
	if CanonicalHash(`{"a":1,"b":2}`) != CanonicalHash(`{"b":2,"a":1}`) {
		t.Error("clean key-order variants no longer hash equal")
	}
}

func TestReview20261229bWriteAndMarkerlessAmbiguous(t *testing.T) {
	marker, _ := canary.Mint()
	// Owner pre-state declares public first, private
	// second: a delete of it proves nothing.
	pre := snap(200, `{"id":"obj-1","visibility":"public","visibility":"private","body":"`+marker+`"}`, marker)
	post := snap(404, `{"error":"not found"}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
	if d.Verdict == Confirmed {
		t.Errorf("duplicate-key pre-state delete confirmed: %+v", d)
	}
	if !strings.Contains(strings.ToLower(d.Reason), "duplicat") &&
		!strings.Contains(strings.ToLower(d.Reason), "ambiguous") &&
		!strings.Contains(strings.ToLower(d.Reason), "public") {
		t.Errorf("reason does not name the ambiguity: %q", d.Reason)
	}
	// Ambiguous post-state (duplicate soft-delete flag)
	// cannot prove the object was deleted by bob.
	pre = snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	post = snap(200, `{"id":"obj-1","deleted":true,"deleted":false}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
	if d.Verdict == Confirmed {
		t.Errorf("duplicate-key post-state delete confirmed: %+v", d)
	}
	// Positive control: clean delete still confirms.
	post = snap(404, `{"error":"not found"}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
	if d.Verdict != Confirmed {
		t.Errorf("clean delete no longer confirms: %+v", d)
	}

	// Markerless: object already soft-deleted under the
	// first duplicate spelling in the owner pre-state.
	in := markerlessInput()
	in.PreBody = `{"data":{"Products":[{"BasketItem":{"id":12,"BasketId":14,"deleted":true,"deleted":false}},{"BasketItem":{"id":13,"BasketId":14}}]}}`
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Errorf("markerless duplicate deleted-flag pre-state confirmed: %+v", d)
	}
	// Positive control.
	if d := JudgeMarkerlessDelete(markerlessInput()); d.Verdict != Confirmed {
		t.Errorf("clean markerless delete no longer confirms: %+v", d)
	}
}
