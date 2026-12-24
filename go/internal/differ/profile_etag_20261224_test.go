package differ

import "testing"

// ETag gap (2026-12-24, Lane S): etag fields and HTML meta
// etag rotated unmasked in the profiles (held-out probing).
//
// Verdict: MASK narrowly in the profiles, KEEP in
// ProfileAuto/base Diff.
//
// An ETag is a content validator, so this is not the
// request-ID class: a differing ETag can be the only signal
// that a representation changed. Three facts bound the risk
// enough for the triage profiles, and only there:
//
//   - soft200's proof-grade identicalPrivateBody already
//     masks etag (volatileKeys): an identical private body
//     with a rotating ETag is the same body for proof. The
//     profiles make the weaker triage claim, so keeping the
//     ETag there while masking it in proof was backwards.
//   - Beside an otherwise identical body, ETag rotation is
//     routine noise (weak mtime/size validators, per-request
//     random validators, CDN revalidation tags) and was a
//     held-out false-different source in every format.
//   - The base Diff/ProfileAuto path is unchanged: etag
//     stays identifier/integrity signal there
//     (isContentShapeSnake), so a caller who needs the
//     version signal still has it. Profile equality remains
//     triage only, never proof.
//
// The mask is name+shape, like pagination cursors: an exact
// etag-named field (etag, ETag, e_tag, *_etag) whose value
// is validator-shaped — quoted strong/weak form or an
// opaque token. Plain words, emails, canaries, numbers
// (a numeric ETag is a version counter), null/bool/empty
// and containers stay visible. Weak vs strong is preserved
// (W/<etag> vs <etag>): a validator-type change is state,
// not rotation. Residual false-equal, stated plainly: a
// summary item whose only change is its ETag version
// compares equal under a profile; use ProfileAuto when the
// version itself is the signal.

func TestETag20261224JSON(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"strong quoted etag rotates beside identical body",
			`{"id":42,"owner":"alice","balance":1250,"etag":"\"686897696a7c876b7e\""}`,
			`{"id":42,"owner":"alice","balance":1250,"etag":"\"1234567890abcdef\""}`},
		{"weak etag rotates",
			`{"id":42,"owner":"alice","etag":"W/\"same-1\""}`,
			`{"id":42,"owner":"alice","etag":"W/\"other-2\""}`},
		{"unquoted opaque token etag rotates (hex hash form)",
			`{"id":42,"owner":"alice","etag":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
			`{"id":42,"owner":"alice","etag":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`},
		{"name spellings ETag and resource_etag",
			`{"id":42,"owner":"alice","ETag":"\"abc123\"","resource_etag":"W/\"def456\""}`,
			`{"id":42,"owner":"alice","ETag":"\"xyz789\"","resource_etag":"W/\"uvw012\""}`},
		{"nested etag in list items",
			`{"items":[{"id":1,"etag":"\"aaa111\""},{"id":2,"etag":"\"bbb222\""}]}`,
			`{"items":[{"id":1,"etag":"\"ccc333\""},{"id":2,"etag":"\"ddd444\""}]}`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}

	different := []struct{ name, a, b string }{
		// Private controls: the same rotation beside a
		// changed owner/balance must stay different.
		{"owner differs beside etag rotation",
			`{"id":42,"owner":"alice","etag":"\"abc123\""}`,
			`{"id":42,"owner":"bob","etag":"\"xyz789\""}`},
		{"balance differs beside etag rotation",
			`{"id":42,"owner":"alice","balance":1250,"etag":"W/\"same-1\""}`,
			`{"id":42,"owner":"alice","balance":9750,"etag":"W/\"other-2\""}`},
		// Classification is by field name, never value
		// shape: an etag-shaped value under owner/title
		// is content.
		{"etag-shaped value under owner key",
			`{"id":42,"owner":"\"686897696a7c876b7e\"","etag":"\"abc123\""}`,
			`{"id":42,"owner":"\"1234567890abcdef\"","etag":"\"xyz789\""}`},
		{"etag-shaped value under title key",
			`{"id":42,"title":"W/\"same-1\""}`,
			`{"id":42,"title":"W/\"other-2\""}`},
		// Weak vs strong is validator state, not rotation.
		{"weak vs strong etag",
			`{"id":42,"owner":"alice","etag":"W/\"same-1\""}`,
			`{"id":42,"owner":"alice","etag":"\"same-1\""}`},
		// Non-validator values under an etag name stay.
		{"plain word etag stays",
			`{"id":42,"etag":"alice"}`,
			`{"id":42,"etag":"bob"}`},
		{"quoted plain word etag stays",
			`{"id":42,"etag":"\"alice\""}`,
			`{"id":42,"etag":"\"bob\""}`},
		{"email etag stays",
			`{"id":42,"etag":"alice@example.invalid"}`,
			`{"id":42,"etag":"bob@example.invalid"}`},
		{"canary etag stays",
			`{"id":42,"etag":"b0la-canary-aaa111"}`,
			`{"id":42,"etag":"b0la-canary-bbb222"}`},
		{"numeric etag is a version counter and stays",
			`{"id":42,"etag":123456}`,
			`{"id":42,"etag":123457}`},
		{"numeric string etag stays",
			`{"id":42,"etag":"123456"}`,
			`{"id":42,"etag":"123457"}`},
		{"short version etag stays",
			`{"id":42,"etag":"v3"}`,
			`{"id":42,"etag":"v4"}`},
		// States and presence are never erased.
		{"absent etag vs present",
			`{"id":42,"owner":"alice"}`,
			`{"id":42,"owner":"alice","etag":"\"abc123\""}`},
		{"empty etag vs present",
			`{"id":42,"etag":""}`,
			`{"id":42,"etag":"\"abc123\""}`},
		{"null etag vs present",
			`{"id":42,"etag":null}`,
			`{"id":42,"etag":"\"abc123\""}`},
		{"bool etag vs present",
			`{"id":42,"etag":true}`,
			`{"id":42,"etag":"\"abc123\""}`},
		// A container under an etag name is recursed
		// into, never collapsed wholesale.
		{"etag container with private note stays",
			`{"id":42,"etag":{"note":"alice private balance 1250"}}`,
			`{"id":42,"etag":{"note":"bob private balance 9750"}}`},
		// Look-alike names are content.
		{"etag_value stays content",
			`{"id":42,"etag_value":"\"abc123\""}`,
			`{"id":42,"etag_value":"\"xyz789\""}`},
		{"myetag stays content",
			`{"id":42,"myetag":"\"abc123\""}`,
			`{"id":42,"myetag":"\"xyz789\""}`},
		// Checksum/hash neighbours do not join: only the
		// validator name masks.
		{"checksum stays content",
			`{"id":42,"checksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
			`{"id":42,"checksum":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`},
	}
	for _, tc := range different {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileJSON, tc.a))
		}
	}
}

// ProfileAuto/base Diff keep the ETag as integrity signal:
// the profile mask must not leak into the evidence path.
func TestETag20261224AutoKeepsETag(t *testing.T) {
	a := `{"id":42,"owner":"alice","etag":"\"686897696a7c876b7e\""}`
	b := `{"id":42,"owner":"alice","etag":"\"1234567890abcdef\""}`
	if Diff(a, b).Equal {
		t.Error("base Diff masked etag rotation; want different")
	}
	if DiffAs(ProfileAuto, a, b).Equal {
		t.Error("ProfileAuto masked etag rotation; want different")
	}
}

func TestETag20261224OtherFormats(t *testing.T) {
	equal := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		{"HTML meta etag rotates",
			ProfileHTML,
			`<head><meta name="etag" content="W/&quot;same-1&quot;"></head><body><p>Alice balance: 1250 credits</p></body>`,
			`<head><meta name="etag" content="W/&quot;other-2&quot;"></head><body><p>Alice balance: 1250 credits</p></body>`},
		{"HTML meta etag content before name",
			ProfileHTML,
			`<head><meta content="&quot;abc123&quot;" name="etag"></head><body>Alice</body>`,
			`<head><meta content="&quot;xyz789&quot;" name="etag"></head><body>Alice</body>`},
		{"form etag rotates",
			ProfileForm,
			`id=42&owner=alice&etag=W%2F%22same-1%22`,
			`id=42&owner=alice&etag=W%2F%22other-2%22`},
		{"XML etag leaf rotates",
			ProfileXML,
			`<doc><id>42</id><owner>alice</owner><etag>W/"same-1"</etag></doc>`,
			`<doc><id>42</id><owner>alice</owner><etag>W/"other-2"</etag></doc>`},
		{"XML etag attribute rotates",
			ProfileXML,
			`<doc id="42" etag="&quot;abc123&quot;"><owner>alice</owner></doc>`,
			`<doc id="42" etag="&quot;xyz789&quot;"><owner>alice</owner></doc>`},
		{"text etag assignment rotates",
			ProfileText,
			`Alice private balance is 1250 credits, etag: W/"same-1"`,
			`Alice private balance is 1250 credits, etag: W/"other-2"`},
	}
	for _, tc := range equal {
		if !DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(tc.profile, tc.a),
				NormalizeBodyAs(tc.profile, tc.b))
		}
	}

	different := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		{"HTML balance differs beside meta etag rotation",
			ProfileHTML,
			`<head><meta name="etag" content="W/&quot;same-1&quot;"></head><body><p>Alice balance: 1250 credits</p></body>`,
			`<head><meta name="etag" content="W/&quot;other-2&quot;"></head><body><p>Alice balance: 9750 credits</p></body>`},
		{"HTML meta etag absent vs present",
			ProfileHTML,
			`<head></head><body>Alice</body>`,
			`<head><meta name="etag" content="W/&quot;same-1&quot;"></head><body>Alice</body>`},
		{"HTML meta description is not etag",
			ProfileHTML,
			`<head><meta name="description" content="W/&quot;same-1&quot;"></head><body>Alice</body>`,
			`<head><meta name="description" content="W/&quot;other-2&quot;"></head><body>Alice</body>`},
		{"HTML weak vs strong meta etag",
			ProfileHTML,
			`<head><meta name="etag" content="W/&quot;same-1&quot;"></head><body>Alice</body>`,
			`<head><meta name="etag" content="&quot;same-1&quot;"></head><body>Alice</body>`},
		{"form balance differs beside etag rotation",
			ProfileForm,
			`id=42&balance=1250&etag=W%2F%22same-1%22`,
			`id=42&balance=9750&etag=W%2F%22other-2%22`},
		{"form plain word etag stays",
			ProfileForm,
			`id=42&etag=alice`,
			`id=42&etag=bob`},
		{"form empty etag vs present",
			ProfileForm,
			`id=42&etag=`,
			`id=42&etag=W%2F%22same-1%22`},
		{"XML owner differs beside etag rotation",
			ProfileXML,
			`<doc><owner>alice</owner><etag>W/"same-1"</etag></doc>`,
			`<doc><owner>bob</owner><etag>W/"other-2"</etag></doc>`},
		{"XML plain word etag leaf stays",
			ProfileXML,
			`<doc><etag>alice</etag></doc>`,
			`<doc><etag>bob</etag></doc>`},
		{"text balance differs beside etag rotation",
			ProfileText,
			`Alice private balance is 1250 credits, etag: W/"same-1"`,
			`Alice private balance is 9750 credits, etag: W/"other-2"`},
		{"text plain word etag stays",
			ProfileText,
			`Alice page, etag: alice`,
			`Alice page, etag: bob`},
		{"text canary etag stays",
			ProfileText,
			`Alice page, etag: b0la-canary-aaa111`,
			`Alice page, etag: b0la-canary-bbb222`},
	}
	for _, tc := range different {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(tc.profile, tc.a))
		}
	}
}
