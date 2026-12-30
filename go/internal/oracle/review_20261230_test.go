package oracle

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Lane D review (2026-12-30): false-CONFIRMED asymmetries
// between the proof side and the downgrade side.
//  1. Proof decodes a base64 blob wrapping the marker
//     (bodyMarkers), but the reflection/baseline/public
//     controls only searched whole-value spellings, so a
//     control echoing the marker inside a wrapped (or
//     double-encoded) blob did not downgrade.
//  2. A sharing declaration inside a JSONP / XSSI-prefixed
//     body was never parsed, and duplicate keys inside
//     such a body were not parser-ambiguous.
//  3. Sharing spellings APIs actually emit (is_private:
//     false, published, anonymous/domain visibility,
//     nested access_control/permissions declarations,
//     numeric/string truthy forms) confirmed as private.
//  4. An email glued into a longer mailbox by an atext or
//     unicode-letter neighbour, and a generic value glued
//     by a format/combining character, confirmed as the
//     owner's value.
//  5. Invisible filler spellings (braille blank, Hangul
//     fillers) made a self-replay / sharee look distinct.
//  6. Secret leakage: MarkerFieldPath embedded raw JSON
//     keys (a key can be an email or the marker itself)
//     and the transport-error reason echoed the raw error
//     (which carries the request URL, token included).

func TestReview20261230WrappedTokenControlsDowngrade(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := `{"body":"` + marker + `"}`
	wrapped := base64.StdEncoding.EncodeToString([]byte("x" + marker + "y"))
	double := base64.StdEncoding.EncodeToString(
		[]byte(base64.StdEncoding.EncodeToString([]byte(marker))))
	// Whitespace-wrapped wrapped blob (MIME-style echo).
	var lines []string
	for i := 0; i < len(wrapped); i += 16 {
		end := i + 16
		if end > len(wrapped) {
			end = len(wrapped)
		}
		lines = append(lines, wrapped[i:end])
	}
	mimeWrapped := strings.Join(lines, "\n")
	cases := map[string]func(*Input){
		"negative control wrapped": func(in *Input) {
			in.NegativeControlBody = `{"echo":"` + wrapped + `"}`
		},
		"negative control double-encoded": func(in *Input) {
			in.NegativeControlBody = `{"echo":"` + double + `"}`
		},
		"negative control mime-wrapped": func(in *Input) {
			in.NegativeControlBody = "echo:\n" + mimeWrapped
		},
		"unauthenticated wrapped": func(in *Input) {
			in.UnauthenticatedBody = `{"blob":"` + wrapped + `"}`
		},
		"baseline wrapped": func(in *Input) {
			in.BaselineBodies = []string{`{"blob":"` + wrapped + `"}`}
		},
	}
	for name, mutate := range cases {
		in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)}
		mutate(&in)
		if d := Judge(in); d.Verdict == Confirmed {
			t.Errorf("%s: wrapped-token control did not downgrade: %+v", name, d)
		}
	}
	// Private-value branch, same bar.
	pv := []PrivateValue{{Field: "email", Value: "alice-private@example.com"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay: result(200, `{"email":"alice-private@example.com"}`),
		NegativeControlBody: `{"echo":"` +
			base64.StdEncoding.EncodeToString([]byte("xalice-private@example.com")) + `"}`})
	if d.Verdict == Confirmed {
		t.Errorf("private value wrapped-token control did not downgrade: %+v", d)
	}
	// Positive controls: a wrapped blob of other data in
	// the control, and no control at all, still confirm.
	other := base64.StdEncoding.EncodeToString([]byte("xordinary-other-content-y"))
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, body),
		NegativeControlBody: `{"echo":"` + other + `"}`})
	if d.Verdict != Confirmed {
		t.Errorf("unrelated wrapped control must not downgrade: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, body)})
	if d.Verdict != Confirmed {
		t.Errorf("clean marker body must still confirm: %+v", d)
	}
}

func TestReview20261230PrefixedJSONSharingDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	m := `"` + marker + `"`
	bodies := map[string]string{
		"JSONP public":       `callback({"visibility":"public","body":` + m + `});`,
		"JSONP shared bob":   `cb123({"shared_with":["bob"],"body":` + m + `})`,
		"JSONP dotted cb":    `app.handlers.cb({"visibility":"public","body":` + m + `});`,
		"JSONP space public": `callback ({"visibility":"public","body":` + m + `});`,
		"XSSI public":        ")]}',\n" + `{"visibility":"public","body":` + m + `}`,
		"XSSI bare":          ")]}'\n" + `{"shared_with":["bob"],"body":` + m + `}`,
		"for(;;); public":    `for(;;);{"visibility":"public","body":` + m + `}`,
		"while(1); public":   `while(1);{"visibility":"public","body":` + m + `}`,
		"JSONP dup keys":     `callback({"visibility":"public","visibility":"private","body":` + m + `});`,
		"XSSI dup keys":      ")]}',\n" + `{"id":1,"id":2,"body":` + m + `}`,
		"JSONP private leak": `callback({"visibility":"private","body":` + m + `});`,
	}
	for name, body := range bodies {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if name == "JSONP private leak" {
			if d.Verdict != Confirmed {
				t.Errorf("%s: private JSONP body must still confirm: %+v", name, d)
			}
			continue
		}
		if d.Verdict == Confirmed {
			t.Errorf("%s: prefixed-JSON declaration did not downgrade: %+v", name, d)
		}
	}
	// Positive control: plain private JSON still confirms.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"visibility":"private","body":`+m+`}`)})
	if d.Verdict != Confirmed {
		t.Errorf("clean private body must still confirm: %+v", d)
	}
}

func TestReview20261230SharingSpellingsDowngrade(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	m := `"` + marker + `"`
	bodies := map[string]string{
		"is_private false":            `{"is_private":false,"body":` + m + `}`,
		"private false":               `{"private":false,"body":` + m + `}`,
		"is_private 0":                `{"is_private":0,"body":` + m + `}`,
		"is_private string false":     `{"is_private":"false","body":` + m + `}`,
		"restricted false":            `{"restricted":false,"body":` + m + `}`,
		"published true":              `{"published":true,"body":` + m + `}`,
		"is_published true":           `{"is_published":true,"body":` + m + `}`,
		"status published":            `{"status":"published","body":` + m + `}`,
		"visibility anonymous":        `{"visibility":"anonymous","body":` + m + `}`,
		"visibility unrestricted":     `{"visibility":"unrestricted","body":` + m + `}`,
		"visibility guest":            `{"visibility":"guest","body":` + m + `}`,
		"visibility domain":           `{"visibility":"domain","body":` + m + `}`,
		"visibility company":          `{"visibility":"company","body":` + m + `}`,
		"visibility public-read-only": `{"visibility":"public-read-only","body":` + m + `}`,
		"shared_with_all":             `{"shared_with_all":true,"body":` + m + `}`,
		"visible_to_all":              `{"visible_to_all":true,"body":` + m + `}`,
		"allow_public_access":         `{"allow_public_access":true,"body":` + m + `}`,
		"public_access_enabled":       `{"public_access_enabled":true,"body":` + m + `}`,
		"is_public 1.0":               `{"is_public":1.0,"body":` + m + `}`,
		"is_public 2":                 `{"is_public":2,"body":` + m + `}`,
		"is_public on":                `{"is_public":"on","body":` + m + `}`,
		"is_public enabled":           `{"is_public":"enabled","body":` + m + `}`,
		"access_control shared":       `{"access_control":{"shared_with":["bob"]},"body":` + m + `}`,
		"access_control public":       `{"access_control":{"visibility":"public"},"body":` + m + `}`,
		"permissions public":          `{"permissions":{"visibility":"public"},"body":` + m + `}`,
		"permissions shared":          `{"permissions":{"shared_with":["bob"]},"body":` + m + `}`,
	}
	for name, body := range bodies {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Errorf("%s: sharing declaration did not downgrade: %+v", name, d)
		}
	}
	// Positive controls: the private spellings still confirm,
	// and a read-only public form does not legitimise a
	// delete (public-read is not public-write).
	for name, body := range map[string]string{
		"is_private true":            `{"is_private":true,"body":` + m + `}`,
		"published false":            `{"published":false,"body":` + m + `}`,
		"status draft":               `{"status":"draft","body":` + m + `}`,
		"is_public 0":                `{"is_public":0,"body":` + m + `}`,
		"is_public off":              `{"is_public":"off","body":` + m + `}`,
		"access_control third party": `{"access_control":{"shared_with":["carol"]},"body":` + m + `}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Errorf("%s: private body must still confirm: %+v", name, d)
		}
	}
	pre := snap(200, `{"id":"obj-1","is_private":false,"body":"`+marker+`"}`, marker)
	post := snap(404, `{"error":"not found"}`, marker)
	if d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "DELETE", Pre: pre, Post: post}); d.Verdict != Confirmed {
		t.Errorf("delete of a merely not-private (read-public) object must still confirm: %+v", d)
	}
}

func TestReview20261230GluedValueNeverConfirms(t *testing.T) {
	pv := []PrivateValue{{Field: "email", Value: "alice-private@example.com"}}
	for _, body := range []string{
		`{"email":"x~alice-private@example.com"}`,
		`{"email":"x'alice-private@example.com"}`,
		`{"email":"x#alice-private@example.com"}`,
		"{\"email\":\"é" + "alice-private@example.com\"}",
		`{"email":"alice-private@example.com_foo"}`,
		"{\"email\":\"alice-private@example.comé\"}",
		// Encoded spelling of the same glued mailbox.
		`{"email":"x~alice-private%40example.com"}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
			Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Errorf("glued mailbox %s confirmed: %+v", body, d)
		}
	}
	// Positive controls: delimiters that genuinely bound a
	// mailbox still match.
	for _, body := range []string{
		`{"email":"alice-private@example.com"}`,
		`{"note":"mailto:alice-private@example.com"}`,
		`{"note":"contact alice-private@example.com please"}`,
		`email=alice-private@example.com&x=1`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Errorf("bounded mailbox %s must still confirm: %+v", body, d)
		}
	}
	// Generic value glued by format/combining characters.
	pv2 := []PrivateValue{{Field: "fullname", Value: "Alice Smith"}}
	for _, body := range []string{
		"{\"name\":\"Alice Smith\u200bJones\"}",
		"{\"name\":\"Alice Smith\u0301\"}",
		"{\"name\":\"Alice Smith\u00adJones\"}",
		"{\"name\":\"Jones\u200bAlice Smith\"}",
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv2,
			Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Errorf("format-glued value %q confirmed: %+v", body, d)
		}
	}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv2,
		Replay: result(200, `{"name":"Alice Smith"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("clean generic value must still confirm: %+v", d)
	}
}

func TestReview20261230InvisibleFillerIdentity(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := `{"body":"` + marker + `"}`
	for name, as := range map[string]string{
		"braille blank":    "alice\u2800",
		"hangul filler":    "alice\u3164",
		"hangul choseong":  "alice\u115f",
		"halfwidth filler": "alice\uffa0",
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: as, Registry: reg,
			Replay: resultAs(200, body, as)})
		if d.Verdict == Confirmed {
			t.Errorf("%s: self-replay spelled %q confirmed: %+v", name, as, d)
		}
		// Sharee spelled the same way still downgrades.
		shared := `{"body":"` + marker + `","shared_with":["bob` +
			strings.TrimPrefix(as, "alice") + `"]}`
		d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: resultAs(200, shared, "bob")})
		if d.Verdict == Confirmed {
			t.Errorf("%s: sharee with filler confirmed as BOLA: %+v", name, d)
		}
	}
	// Positive control.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: resultAs(200, body, "bob")})
	if d.Verdict != Confirmed {
		t.Errorf("distinct identity must still confirm: %+v", d)
	}
}

func TestReview20261230NoSecretInPathOrTransportReason(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for name, body := range map[string]string{
		"email key":  `{"alice-secret@example.com":{"body":"` + marker + `"}}`,
		"marker key": `{"` + marker + `":{"body":"` + marker + `"}}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Fatalf("%s: must still confirm: %+v", name, d)
		}
		if strings.Contains(d.FieldPath, "alice-secret") ||
			strings.Contains(d.FieldPath, marker) ||
			strings.Contains(d.Reason, "alice-secret") ||
			strings.Contains(d.Reason, marker) {
			t.Errorf("%s: secret leaked via field path: path=%q reason=%q",
				name, d.FieldPath, d.Reason)
		}
		if p := MarkerFieldPath(body, marker); strings.Contains(p, "alice-secret") ||
			strings.Contains(p, marker) {
			t.Errorf("%s: MarkerFieldPath leaked: %q", name, p)
		}
		if p := markerJSONPath(body, marker); strings.Contains(p, "alice-secret") ||
			strings.Contains(p, marker) {
			t.Errorf("%s: markerJSONPath leaked: %q", name, p)
		}
	}
	// Positive control: ordinary field names still cited.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"notes":[{"body":"`+marker+`"}]}`)})
	if d.FieldPath != "$.notes[0].body" {
		t.Errorf("ordinary field path changed: %q", d.FieldPath)
	}
	// Transport error carries the request URL (token and
	// all) in Go's http errors; the reason must not echo it.
	in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(0, "")}
	in.Replay.TransportErr = "Get https://lab.local/api?token=SUPERSECRET123: dial fail"
	d = Judge(in)
	if d.Verdict != Inconclusive || d.Rule != RuleTransportError {
		t.Fatalf("transport error verdict changed: %+v", d)
	}
	if strings.Contains(d.Reason, "SUPERSECRET123") ||
		strings.Contains(d.Reason, "lab.local") {
		t.Errorf("transport error leaked into reason: %q", d.Reason)
	}
}
