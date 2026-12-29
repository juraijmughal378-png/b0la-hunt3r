package dvgaprobe

// Second pass 2026-12-29 (lane AL): duplicate keys via
// case variants. The duplicate-key scan compares keys
// exactly, but the envelope is decoded into a struct and
// encoding/json matches struct fields case-insensitively,
// so {"data":{...null...},"Data":{...marker...}} decoded
// last-wins and manufactured a paste the exact-key
// envelope had refused, and a lone "Data" key was read
// as the GraphQL data member. GraphQL response keys are
// exact; a case variant is not the data member.

import "testing"

func TestLaneAL20261229bCaseVariantEnvelopeKeysRefused(t *testing.T) {
	for name, body := range map[string]string{
		"data then Data": `{"data":{"paste":null},"Data":{"paste":{"id":1,"content":"MARKER","public":false}}}`,
		"Data then data": `{"Data":{"paste":{"id":1,"content":"MARKER","public":false}},"data":{"paste":null}}`,
		"lone Data":      `{"Data":{"paste":{"id":1,"content":"MARKER","public":false}}}`,
		"errors variant": `{"data":{"paste":{"id":1,"content":"MARKER","public":false}},"errors":[],"Errors":[{"message":"x"}]}`,
		"lone Errors":    `{"data":{"paste":null},"Errors":[{"message":"x"}]}`,
	} {
		obj, _, _, ok := parsePasteFull(body, "paste")
		if ok {
			t.Errorf("%s: case-variant envelope judged ok, obj=%+v", name, obj)
		}
		if _, _, _, ok := parsePasteListFull(body); ok && name != "errors variant" && name != "lone Errors" {
			// List shape shares the envelope guard; the
			// errors-only bodies are judged by the paste
			// path above either way.
			t.Errorf("%s: case-variant envelope judged ok by list parser", name)
		}
	}
}

func TestLaneAL20261229bExactEnvelopeControls(t *testing.T) {
	obj, state, errs, ok := parsePasteFull(
		`{"data":{"paste":{"id":1,"content":"MARKER","public":false}},"errors":[]}`, "paste")
	if !ok || state != pastePresent || errs || obj == nil || obj.Content != "MARKER" {
		t.Errorf("exact envelope broke: obj=%+v state=%v errs=%v ok=%v", obj, state, errs, ok)
	}
	// Case-distinct keys INSIDE data are field aliases,
	// not envelope duplicates: an extra "Paste" alias
	// beside the exact field must not refuse the body.
	obj, state, _, ok = parsePasteFull(
		`{"data":{"paste":{"id":1,"content":"MARKER","public":false},"Paste":null}}`, "paste")
	if !ok || state != pastePresent || obj == nil || obj.Content != "MARKER" {
		t.Errorf("case-distinct alias refused: obj=%+v state=%v ok=%v", obj, state, ok)
	}
	// Explicit null still judges as explicit null.
	_, state, _, ok = parsePasteFull(`{"data":{"paste":null}}`, "paste")
	if !ok || state != pasteNull {
		t.Errorf("explicit null broke: state=%v ok=%v", state, ok)
	}
}
