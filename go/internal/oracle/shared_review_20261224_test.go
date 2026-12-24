package oracle

// Adversarial review (2026-12-24, lane AX) of shared.go
// sharing-declaration logic: sibling vs ancestor, encoded
// spellings, denied veto, everyone/public forms, nested
// arrays, case folding.
//
// Holes reproduced before the fix:
//   - False downgrade (write): an explicitly read-only
//     public form (visibility public_read / anyone_can_view,
//     viewers:["everyone"], everyone-as-viewer entry)
//     downgraded a DELETE, while a named viewer deleting
//     correctly confirmed — public-read is not public-write.
//   - False downgrade: capability arrays took the max, so
//     permissions {"bob":["deny","read"]} granted read and
//     ["revoked","editor"] granted write; entry bounds
//     spelled permissions/scopes/can_edit:false/expired
//     date/active:false were ignored entirely.
//   - False CONFIRMED: numeric sharee ids above 2^53 lost
//     precision through float64 (snowflake ids), a sharing
//     ancestor after >100k sibling nodes was never reached,
//     a unicode case-variant needle did not bind its
//     declaration, and common spellings (readers/writers,
//     viewer_ids, shared_with_user_ids, granted_to,
//     uid/subject entries, "@bob"/"users/bob" names,
//     space-separated lists, nested sharing/access object)
//     were not recognised.

import (
	"strings"
	"testing"
)

const axMarker = "b0la-canary-ax-123"

func axGrants(body, accessed string) (bool, bool) {
	return SharingGrantsForNeedle(body, axMarker, accessed)
}

func TestSharedReviewAncestorVsSibling(t *testing.T) {
	// Public/shared sibling in the same list does not
	// downgrade the marker object.
	for _, body := range []string{
		`{"items":[{"body":"` + axMarker + `"},{"body":"x","shared_with":["bob"]}]}`,
		`{"items":[{"body":"` + axMarker + `"},{"body":"x","visibility":"public"}]}`,
		`{"body":"` + axMarker + `","child":{"shared_with":["bob"]}}`,
		`{"body":"` + axMarker + `","shared_with":["carol"]}`,
		`{"body":"` + axMarker + `","visibility":"shared","is_shared":true}`,
		`{"body":"` + axMarker + `","shared_with":[{"username":"carol","role":"editor"}]}`,
	} {
		if pub, shared := axGrants(body, "bob"); pub || shared {
			t.Errorf("sibling/third-party %q: public=%v shared=%v, want neither", body, pub, shared)
		}
	}
	// Ancestor at any depth, nested arrays, wrapper shapes.
	for _, body := range []string{
		`{"shared_with":["bob"],"doc":{"body":"` + axMarker + `"}}`,
		`{"items":[[[{"body":"` + axMarker + `","shared_with":[[["bob"]]]}]]]}`,
		`{"body":"` + axMarker + `","collaborators":{"data":[{"username":"bob"}]}}`,
		`{"body":"` + axMarker + `","shared_with":{"users":["bob"]}}`,
		`{"body":"` + axMarker + `","sharing":{"shared_with":["bob"]}}`,
		`{"body":"` + axMarker + `","access":{"visibility":"public"}}`,
	} {
		if pub, shared := axGrants(body, "bob"); !pub && !shared {
			t.Errorf("ancestor %q: want grant", body)
		}
	}
}

func TestSharedReviewCaseAndEncoding(t *testing.T) {
	for _, body := range []string{
		`{"body":"` + axMarker + `","Shared_With":["BOB"]}`,
		`{"body":"` + axMarker + `","shared-with":[" Bob "]}`,
		`{"body":"` + axMarker + `","VISIBILITY":"PUBLIC"}`,
		`{"body":"` + axMarker + `","shared_with":["b\u006fb"]}`,
		`{"body":"` + axMarker + `","shared\u005fwith":["bob"]}`,
		`{"body":"B0LA-CANARY-AX-123","shared_with":["bob"]}`,
	} {
		if pub, shared := axGrants(body, "bob"); !pub && !shared {
			t.Errorf("case/encoding %q: want grant", body)
		}
	}
	if pub, shared := axGrants(
		`{"body":"`+axMarker+`","shared_with":["bob"]}`, " BoB "); !shared || pub {
		t.Errorf("accessed case/space: public=%v shared=%v", pub, shared)
	}
	// Unicode case-variant needle binds its declaration.
	if _, shared := SharingGrantsForNeedle(
		`{"body":"CAFÉ-SECRET-9","shared_with":["bob"]}`,
		"café-secret-9", "bob"); !shared {
		t.Error("unicode fold needle: want shared")
	}
}

func TestSharedReviewDeniedVeto(t *testing.T) {
	for _, body := range []string{
		`{"body":"` + axMarker + `","shared_with":["bob"],"denied_users":["BOB"]}`,
		`{"body":"` + axMarker + `","visibility":"public","blocked_users":["*"]}`,
		`{"body":"` + axMarker + `","shared_with":["everyone"],"denied_users":["everyone"]}`,
		`{"body":"` + axMarker + `","permissions":{"bob":["deny","read"]}}`,
		`{"body":"` + axMarker + `","permissions":{"bob":["revoked","editor"]}}`,
		`{"body":"` + axMarker + `","collaborators":[{"username":"bob","role":"editor","status":"revoked"}]}`,
		`{"body":"` + axMarker + `","collaborators":[{"username":"bob","active":false}]}`,
		`{"body":"` + axMarker + `","collaborators":[{"username":"bob","expires_at":"2020-01-01T00:00:00Z"}]}`,
	} {
		if pub, shared := axGrants(body, "bob"); pub || shared {
			t.Errorf("denied veto %q: public=%v shared=%v, want neither", body, pub, shared)
		}
	}
	// Denying someone else does not veto bob.
	if _, shared := axGrants(
		`{"body":"`+axMarker+`","shared_with":["bob"],"denied_users":["carol"]}`,
		"bob"); !shared {
		t.Error("deny carol: want bob shared")
	}
}

func TestSharedReviewPublicReadIsNotPublicWrite(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	// Explicitly read-only public forms: read downgrades,
	// delete still confirms.
	for _, decl := range []string{
		`"visibility":"public_read"`,
		`"visibility":"anyone_can_view"`,
		`"visibility":"anyone_can_read"`,
		`"visibility":"world_readable"`,
		`"viewers":["everyone"]`,
		`"can_view":["*"]`,
		`"collaborators":[{"username":"everyone","role":"viewer"}]`,
		`"permissions":{"everyone":"read"}`,
	} {
		body := `{"id":"1","body":"` + marker + `",` + decl + `}`
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Inconclusive {
			t.Errorf("public-read read %q: got %s/%s, want INCONCLUSIVE", decl, d.Verdict, d.Rule)
		}
		pre := laneASnap(200, body, marker)
		if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Confirmed {
			t.Errorf("public-read delete %q: got %s/%s, want CONFIRMED", decl, d.Verdict, d.Rule)
		}
		if pub, _ := SharingWriteGrants(body, "bob"); pub {
			t.Errorf("public-read write grants %q: want no public write", decl)
		}
	}
	// Unstated/edit public forms still downgrade a delete
	// (conservative: capability unstated).
	for _, decl := range []string{
		`"visibility":"public"`,
		`"visibility":"anyone_can_edit"`,
		`"is_public":true`,
		`"shared_with":["everyone"]`,
		`"editors":["everyone"]`,
	} {
		body := `{"id":"1","body":"` + marker + `",` + decl + `}`
		pre := laneASnap(200, body, marker)
		if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Inconclusive {
			t.Errorf("public delete %q: got %s/%s, want INCONCLUSIVE", decl, d.Verdict, d.Rule)
		}
	}
}

func TestSharedReviewEntryBounds(t *testing.T) {
	_, marker := registryWith(t, "alice")
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	// Read-bounded entry spellings: read legitimate,
	// delete confirms.
	for _, decl := range []string{
		`"collaborators":[{"username":"bob","permissions":["read"]}]`,
		`"collaborators":[{"username":"bob","scopes":["read"]}]`,
		`"collaborators":[{"username":"bob","can_edit":false}]`,
		`"collaborators":[{"username":"bob","can_delete":false,"role":"editor"}]`,
		`"permissions":{"bob":["read"]}`,
	} {
		body := `{"id":"1","body":"` + marker + `",` + decl + `}`
		pre := laneASnap(200, body, marker)
		if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Confirmed {
			t.Errorf("read-bounded delete %q: got %s/%s, want CONFIRMED", decl, d.Verdict, d.Rule)
		}
	}
	// Write-capable array still downgrades.
	body := `{"id":"1","body":"` + marker + `","permissions":{"bob":["read","delete"]}}`
	pre := laneASnap(200, body, marker)
	if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Inconclusive {
		t.Errorf("read+delete permissions: got %s/%s, want INCONCLUSIVE", d.Verdict, d.Rule)
	}
}

func TestSharedReviewSpellings(t *testing.T) {
	for _, body := range []string{
		`{"body":"` + axMarker + `","readers":["bob"]}`,
		`{"body":"` + axMarker + `","writers":["bob"]}`,
		`{"body":"` + axMarker + `","viewer_ids":["bob"]}`,
		`{"body":"` + axMarker + `","editor_ids":["bob"]}`,
		`{"body":"` + axMarker + `","can_view_users":["bob"]}`,
		`{"body":"` + axMarker + `","shared_with_user_ids":["bob"]}`,
		`{"body":"` + axMarker + `","granted_to":["bob"]}`,
		`{"body":"` + axMarker + `","collaborators":[{"uid":"bob"}]}`,
		`{"body":"` + axMarker + `","acl":[{"subject":"bob","effect":"allow"}]}`,
		`{"body":"` + axMarker + `","shared_with":["@bob"]}`,
		`{"body":"` + axMarker + `","shared_with":["users/bob"]}`,
		`{"body":"` + axMarker + `","shared_with":"bob carol"}`,
		`{"body":"` + axMarker + `","visibility":"public_access"}`,
		`{"body":"` + axMarker + `","is_publicly_accessible":true}`,
	} {
		if pub, shared := axGrants(body, "bob"); !pub && !shared {
			t.Errorf("spelling %q: want grant", body)
		}
	}
	// Email sharee does not bind a bare label (different
	// identity until proven otherwise).
	if _, shared := axGrants(
		`{"body":"`+axMarker+`","shared_with":["bob@example.com"]}`, "bob"); shared {
		t.Error("email sharee bound bare label")
	}
}

func TestSharedReviewNumericIDPrecision(t *testing.T) {
	// Snowflake id above 2^53: float64 rounding must not
	// lose (or invent) the sharee.
	body := `{"body":"` + axMarker + `","shared_with":[9007199254740993]}`
	if _, shared := axGrants(body, "9007199254740993"); !shared {
		t.Error("snowflake sharee: want shared")
	}
	if _, shared := axGrants(body, "9007199254740992"); shared {
		t.Error("rounded neighbour id bound as sharee")
	}
	entry := `{"body":"` + axMarker + `","collaborators":[{"user_id":9007199254740993}]}`
	if _, shared := axGrants(entry, "9007199254740993"); !shared {
		t.Error("snowflake entry id: want shared")
	}
}

func TestSharedReviewLargeBodyAncestorReached(t *testing.T) {
	// >100k sibling nodes before the marker object must
	// not exhaust the walk before its declaration.
	var b strings.Builder
	b.WriteString(`{"pad":[`)
	for i := 0; i < 120000; i++ {
		b.WriteString("0,")
	}
	b.WriteString(`0],"doc":{"body":"` + axMarker + `","shared_with":["bob"]}}`)
	if _, shared := axGrants(b.String(), "bob"); !shared {
		t.Error("large body: ancestor declaration not reached")
	}
}
