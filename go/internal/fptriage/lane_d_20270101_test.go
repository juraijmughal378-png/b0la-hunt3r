package fptriage

import (
	"encoding/base32"
	"encoding/json"
	"strings"
	"testing"
)

// Lane D 2027-01-01: LINK and UNLINK (Rack method
// override verbs) and PURGE (cache eviction) are
// state-changing methods, but Build rejected a case
// naming one outright, so a marker-proven leak on such a
// replay could not even be triaged. They must classify
// exactly like DELETE: confirmed on marker proof,
// state_changing set, public readability no excuse, and
// an empty success inconclusive rather than redacted.
func TestLaneDLinkUnlinkPurgeCases(t *testing.T) {
	for _, method := range []string{"LINK", "UNLINK", "PURGE"} {
		mk := func(atk Response, vis string) Input {
			return Input{Cases: []Case{{
				ID: "c1", Method: method, Path: "/orders/101",
				Owner: "alice", Attacker: "bob", Visibility: vis,
				PrivateMarkers: []string{"alice-private-note-xyz"},
				OwnerResponse: Response{Status: 200,
					Body: `{"note":"alice-private-note-xyz"}`},
				AttackerResp: atk,
			}}}
		}
		rep, err := Build(mk(Response{Status: 200,
			Body: `{"note":"alice-private-note-xyz"}`}, "public"), Options{})
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		row := rep.Rows[0]
		if row.Verdict != "confirmed_leak" || !row.StateChanging ||
			rep.StateChanging != 1 {
			t.Fatalf("%s public marker leak: %+v counts %+v", method, row, rep)
		}
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Fatalf("%s report roundtrip: %v", method, err)
		}
		rep, err = Build(mk(Response{Status: 204, Body: ""}, ""), Options{})
		if err != nil {
			t.Fatalf("%s empty: %v", method, err)
		}
		if rep.Rows[0].Verdict != "inconclusive" {
			t.Fatalf("%s empty success: %+v, want inconclusive",
				method, rep.Rows[0])
		}
	}
	// Positive control: an unlisted method is still
	// rejected rather than silently classified.
	in := Input{Cases: []Case{{
		ID: "c1", Method: "TRACE", Path: "/orders/101",
		Owner: "alice", Attacker: "bob",
		PrivateMarkers: []string{"alice-private-note-xyz"},
		OwnerResponse: Response{Status: 200,
			Body: `{"note":"alice-private-note-xyz"}`},
		AttackerResp: Response{Status: 200, Body: `{}`},
	}}}
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("TRACE case accepted")
	}
}

// A base32 rendering of the private marker in the
// attacker record is the same disclosure as the
// base64/hex renderings already searched.
func TestLaneDBase32Marker(t *testing.T) {
	marker := "alice-private-note-xyz"
	for _, form := range []string{
		base32.StdEncoding.EncodeToString([]byte(marker)),
		base32.StdEncoding.WithPadding(base32.NoPadding).
			EncodeToString([]byte(marker)),
		strings.ToLower(base32.StdEncoding.EncodeToString([]byte(marker))),
		base32.HexEncoding.EncodeToString([]byte(marker)),
	} {
		rep, err := Build(Input{Cases: []Case{{
			ID: "c1", Method: "GET", Path: "/orders/101",
			Owner: "alice", Attacker: "bob",
			PrivateMarkers: []string{marker},
			OwnerResponse:  Response{Status: 200, Body: `{"note":"` + marker + `"}`},
			AttackerResp:   Response{Status: 200, Body: `{"note":"` + form + `"}`},
		}}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Rows[0].Verdict != "confirmed_leak" {
			t.Errorf("base32 form %q: %+v, want confirmed_leak", form, rep.Rows[0])
		}
	}
}

// QUERY is a safe read verb; a case naming it was
// rejected outright instead of triaged as a read.
func TestLaneDQueryCase(t *testing.T) {
	rep, err := Build(Input{Cases: []Case{{
		ID: "c1", Method: "QUERY", Path: "/orders/101",
		Owner: "alice", Attacker: "bob",
		PrivateMarkers: []string{"alice-private-note-xyz"},
		OwnerResponse: Response{Status: 200,
			Body: `{"note":"alice-private-note-xyz"}`},
		AttackerResp: Response{Status: 200,
			Body: `{"note":"alice-private-note-xyz"}`},
	}}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].Verdict != "confirmed_leak" || rep.Rows[0].StateChanging {
		t.Fatalf("QUERY marker leak: %+v", rep.Rows[0])
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("QUERY report roundtrip: %v", err)
	}
}
