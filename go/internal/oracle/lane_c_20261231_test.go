package oracle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Lane C (2026-12-31): link-sharing boolean spellings and
// CSS-escape marker rendering. anyone_with_link:true is
// the Google-Drive-style declaration that anyone holding
// the link may read; it confirmed as a private leak while
// link_sharing_enabled downgraded. A CSS-escaped marker
// (\62 = 'b') is how a style block carries the same text.

func TestLaneCAnyoneWithLinkDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for _, decl := range []string{
		`"anyone_with_link":true`,
		`"anyoneWithLink":"yes"`,
		`"link_access_enabled":true`,
		`"share_link_enabled":1`,
	} {
		body := `{"note":"` + marker + `",` + decl + `}`
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Errorf("%s: confirmed despite link sharing: %+v", decl, d)
		}
	}
	// Controls: link sharing off, and no declaration, confirm.
	for _, decl := range []string{`"anyone_with_link":false`, `"visibility":"private"`} {
		body := `{"note":"` + marker + `",` + decl + `}`
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Errorf("control %s: got %+v", decl, d)
		}
	}
}

func TestLaneCCSSescapedMarkerSymmetry(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	// \62<space> is the CSS escape for 'b', the marker's
	// first letter; the rest is literal.
	escaped := `\62 ` + marker[1:]
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"note":"`+escaped+`"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("CSS-escaped marker in replay: got %+v", d)
	}
	// Same spelling in a control must downgrade a plain leak.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `{"note":"`+marker+`"}`),
		UnauthenticatedBody: `{"note":"` + escaped + `"}`})
	if d.Verdict == Confirmed {
		t.Errorf("CSS-escaped marker in unauthenticated control did not downgrade: %+v", d)
	}
	// Negative control: a CSS escape for a different letter
	// is not the marker.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"note":"\63 `+marker[1:]+`"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("negative control confirmed: %+v", d)
	}
}

// Positive controls for the shapes probed this lane:
// compatibility identity spellings stay same-identity and
// soft-200 bodies never confirm.
func TestLaneCIdentityAndSoft200Controls(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := `{"note":"` + marker + `"}`
	for _, as := range []string{"𝐚lice", "ⓐlice", "alice\u0301", "alice\ufe0f", "alice。"} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: as, Registry: reg,
			Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Errorf("self spelling %q confirmed", as)
		}
	}
	for _, b := range []string{`{"error":"session expired"}`, `{"data":null,"success":true}`} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, b), OwnerStatus: 200})
		if d.Verdict == Confirmed {
			t.Errorf("soft-200 %q confirmed", b)
		}
	}
}

// A bodyless status (1xx/204/304) recorded with a body is
// an inconsistent evidence record: inconclusive however
// strong the marker, while a 403 error body still leaks.
// (FuzzJudgeProofPlacement's invariant expects confirmation
// at any valid status and fails on status 130 for this
// reason; the guard is intentional, the invariant is stale.)
func TestLaneCBodylessStatusWithBodyInconclusive(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for _, status := range []int{100, 130, 204, 304} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(status, `{"note":"`+marker+`"}`)})
		if d.Verdict != Inconclusive {
			t.Errorf("status %d with body: got %+v", status, d)
		}
	}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(403, `{"error":"`+marker+`"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("403 control: got %+v", d)
	}
}

// Link sharing also downgrades a write/delete, and a
// duplicate-key pre-state cannot be a write baseline.
func TestLaneCWriteSharingAndDuplicatePreState(t *testing.T) {
	marker, _ := canary.Mint()
	post := snap(404, `{"error":"not found"}`, marker)
	for name, preBody := range map[string]string{
		"anyone_with_link": `{"id":"obj-1","body":"` + marker + `","anyone_with_link":true}`,
		"duplicate_keys":   `{"id":"obj-1","body":"` + marker + `","body":"public"}`,
	} {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: snap(200, preBody, marker), Post: post})
		if d.Verdict == Confirmed {
			t.Errorf("%s write confirmed: %+v", name, d)
		}
	}
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker), Post: post})
	if d.Verdict != Confirmed {
		t.Errorf("private delete control: %+v", d)
	}
}
