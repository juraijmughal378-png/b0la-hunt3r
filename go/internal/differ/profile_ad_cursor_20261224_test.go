package differ

import (
	"strings"
	"testing"
)

// Lane J (2026-12-24): ad containers must not collapse over
// private-shaped content (the Lane G false-equal), creative
// rotation must still compare equal, and opaque pagination
// cursors mask only under a cursor name with a cursor shape.

func TestAdContainerPrivateContentStaysDifferent(t *testing.T) {
	cases := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		// The exact Lane G false-equal pair.
		{"json sponsored note private balance", ProfileJSON,
			`{"sponsored_content":{"note":"alice private balance 1250"}}`,
			`{"sponsored_content":{"note":"bob private balance 9750"}}`},
		{"html ad-slot private balance", ProfileHTML,
			`<div class="ad-slot">Alice private balance 1250</div>`,
			`<div class="ad-slot">Bob private balance 9750</div>`},
		// Same hiding places, other private shapes.
		{"json ad creative private balance", ProfileJSON,
			`{"ad":{"creative":"alice private balance 1250"}}`,
			`{"ad":{"creative":"bob private balance 9750"}}`},
		{"json sponsored scalar private balance", ProfileJSON,
			`{"sponsored_content":"alice private balance 1250"}`,
			`{"sponsored_content":"bob private balance 9750"}`},
		{"json ad owner beside creative rotation", ProfileJSON,
			`{"ad":{"owner":"alice","creative":"Shoes"}}`,
			`{"ad":{"owner":"bob","creative":"Cars"}}`},
		{"json ad email beside creative rotation", ProfileJSON,
			`{"ad":{"email":"alice@example.invalid","creative":"Shoes"}}`,
			`{"ad":{"email":"bob@example.invalid","creative":"Cars"}}`},
		{"json ad balance field", ProfileJSON,
			`{"ad":{"balance":1250,"creative":"Shoes"}}`,
			`{"ad":{"balance":9750,"creative":"Cars"}}`},
		{"json ad bare number", ProfileJSON,
			`{"ad":1250}`, `{"ad":9750}`},
		{"json ad unrecognised key is not trusted", ProfileJSON,
			`{"ad":{"note":"Trail shoes"}}`,
			`{"ad":{"note":"City bikes"}}`},
		{"json ad array with private element", ProfileJSON,
			`{"advertisements":[{"creative":"Shoes"},{"note":"alice private balance 1250"}]}`,
			`{"advertisements":[{"creative":"Cars"},{"note":"bob private balance 9750"}]}`},
		{"html ad-slot email", ProfileHTML,
			`<div class="ad-slot">alice@example.invalid</div>`,
			`<div class="ad-slot">bob@example.invalid</div>`},
		{"html ad-slot bare number", ProfileHTML,
			`<div class="ad-slot">Alice 1250</div>`,
			`<div class="ad-slot">Bob 9750</div>`},
		{"form sponsored private balance", ProfileForm,
			`id=1&sponsored_content=alice+private+balance+1250`,
			`id=1&sponsored_content=bob+private+balance+9750`},
		{"xml ad private balance", ProfileXML,
			`<response><ad>alice private balance 1250</ad></response>`,
			`<response><ad>bob private balance 9750</ad></response>`},
		// Canary inside an ad container: rescued before,
		// still rescued, in every shape.
		{"json canary in sponsored note", ProfileJSON,
			`{"sponsored_content":{"note":"b0la-canary-0123456789abcdef0123456789abcdef"}}`,
			`{"sponsored_content":{"note":"Trail shoes"}}`},
		{"json canary in ad creative vs other canary", ProfileJSON,
			`{"ad":{"creative":"b0la-canary-0123456789abcdef0123456789abcdef"}}`,
			`{"ad":{"creative":"b0la-canary-fedcba9876543210fedcba9876543210"}}`},
		{"html canary in ad-slot", ProfileHTML,
			`<div class="ad-slot">b0la-canary-0123456789abcdef0123456789abcdef</div>`,
			`<div class="ad-slot">Trail shoes</div>`},
		{"html canary in ad-slot vs other canary", ProfileHTML,
			`<div class="ad-slot">b0la-canary-0123456789abcdef0123456789abcdef</div>`,
			`<div class="ad-slot">b0la-canary-fedcba9876543210fedcba9876543210</div>`},
	}
	for _, tc := range cases {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: private content inside ad container compared equal\n a=%s\n b=%s\n na=%s\n nb=%s",
				tc.name, tc.a, tc.b,
				NormalizeBodyAs(tc.profile, tc.a),
				NormalizeBodyAs(tc.profile, tc.b))
		}
	}
}

func TestAdCreativeRotationStillEqual(t *testing.T) {
	cases := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		{"json creative price percent size", ProfileJSON,
			`{"id":1,"ad":{"creative":"Trail shoes $49, 50% off","size":"300x250","slot":3}}`,
			`{"id":1,"ad":{"creative":"City bikes $79, 30% off","size":"728x90","slot":7}}`},
		{"json sponsored headline", ProfileJSON,
			`{"id":1,"sponsored_content":{"headline":"Cheap flights"}}`,
			`{"id":1,"sponsored_content":{"headline":"Hotel deals"}}`},
		{"json ad count rotation", ProfileJSON,
			`{"id":1,"advertisements":[{"creative":"Shoes"}]}`,
			`{"id":1,"advertisements":[{"creative":"Cars"},{"creative":"Hats"}]}`},
		{"json ad metadata ids and urls", ProfileJSON,
			`{"id":1,"ad":{"creative_id":"cr-111","click_url":"https://ads.example.invalid/c?i=111","image_url":"https://cdn.example.invalid/111.png"}}`,
			`{"id":1,"ad":{"creative_id":"cr-222","click_url":"https://ads.example.invalid/c?i=222","image_url":"https://cdn.example.invalid/222.png"}}`},
		{"html ad-slot price rotation", ProfileHTML,
			`<body><p>Alice private list</p><div class="ad-slot">Trail shoes $49</div></body>`,
			`<body><p>Alice private list</p><div class="ad-slot">City bikes $79</div></body>`},
		{"html ad-slot link creative", ProfileHTML,
			`<body><p>Alice private list</p><div class="ad-slot"><a href="https://ads.example.invalid/c?i=111">Trail shoes</a></div></body>`,
			`<body><p>Alice private list</p><div class="ad-slot"><a href="https://ads.example.invalid/c?i=222">City bikes</a></div></body>`},
		{"form sponsored creative", ProfileForm,
			`id=1&sponsored_content=shoes-creative`,
			`id=1&sponsored_content=bikes-creative`},
		{"xml ad creative", ProfileXML,
			`<response><note>alice diary</note><ad>Trail shoes sale</ad></response>`,
			`<response><note>alice diary</note><ad>City bikes sale</ad></response>`},
	}
	for _, tc := range cases {
		if !DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: ad creative rotation compared different\n na=%s\n nb=%s",
				tc.name,
				NormalizeBodyAs(tc.profile, tc.a),
				NormalizeBodyAs(tc.profile, tc.b))
		}
	}
}

func TestPaginationCursorMasking(t *testing.T) {
	equal := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		{"json next_cursor base64", ProfileJSON,
			`{"owner":"alice","next_cursor":"Y3Vyc29yOjEwMA"}`,
			`{"owner":"alice","next_cursor":"Y3Vyc29yOjIwMA"}`},
		{"json end_cursor nested page_info", ProfileJSON,
			`{"owner":"alice","page_info":{"has_next_page":true,"end_cursor":"Y3Vyc29yOjEwMA=="}}`,
			`{"owner":"alice","page_info":{"has_next_page":true,"end_cursor":"Y3Vyc29yOjIwMA=="}}`},
		{"json endCursor camel", ProfileJSON,
			`{"owner":"alice","endCursor":"Y3Vyc29yOjEwMA"}`,
			`{"owner":"alice","endCursor":"Y3Vyc29yOjIwMA"}`},
		{"json cursor numeric offset", ProfileJSON,
			`{"owner":"alice","cursor":100}`,
			`{"owner":"alice","cursor":200}`},
		{"form next_cursor base64", ProfileForm,
			`owner=alice&next_cursor=Y3Vyc29yOjEwMA`,
			`owner=alice&next_cursor=Y3Vyc29yOjIwMA`},
		{"text next_cursor assignment", ProfileText,
			`alice private list next_cursor=Y3Vyc29yOjEwMA`,
			`alice private list next_cursor=Y3Vyc29yOjIwMA`},
		{"html href cursor", ProfileHTML,
			`<body><p>Alice private list</p><a rel="next" href="/items?cursor=Y3Vyc29yOjEwMA">Next</a></body>`,
			`<body><p>Alice private list</p><a rel="next" href="/items?cursor=Y3Vyc29yOjIwMA">Next</a></body>`},
		{"html hidden input cursor", ProfileHTML,
			`<body><p>Alice private list</p><input type="hidden" name="next_cursor" value="Y3Vyc29yOjEwMA"></body>`,
			`<body><p>Alice private list</p><input type="hidden" name="next_cursor" value="Y3Vyc29yOjIwMA"></body>`},
		{"xml next_cursor leaf", ProfileXML,
			`<response><owner>alice</owner><next_cursor>Y3Vyc29yOjEwMA</next_cursor></response>`,
			`<response><owner>alice</owner><next_cursor>Y3Vyc29yOjIwMA</next_cursor></response>`},
		{"xml cursor attribute", ProfileXML,
			`<response owner="alice" next_cursor="Y3Vyc29yOjEwMA"/>`,
			`<response owner="alice" next_cursor="Y3Vyc29yOjIwMA"/>`},
	}
	for _, tc := range equal {
		if !DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: cursor rotation compared different\n na=%s\n nb=%s",
				tc.name,
				NormalizeBodyAs(tc.profile, tc.a),
				NormalizeBodyAs(tc.profile, tc.b))
		}
	}

	different := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		// Owner differs beside an identical (or rotating)
		// cursor: the cursor mask must not merge owners.
		{"json owner beside same cursor", ProfileJSON,
			`{"owner":"alice","next_cursor":"Y3Vyc29yOjEwMA"}`,
			`{"owner":"bob","next_cursor":"Y3Vyc29yOjEwMA"}`},
		{"json owner beside rotating cursor", ProfileJSON,
			`{"owner":"alice","next_cursor":"Y3Vyc29yOjEwMA"}`,
			`{"owner":"bob","next_cursor":"Y3Vyc29yOjIwMA"}`},
		{"form owner beside same cursor", ProfileForm,
			`owner=alice&next_cursor=Y3Vyc29yOjEwMA`,
			`owner=bob&next_cursor=Y3Vyc29yOjEwMA`},
		{"text owner beside same cursor", ProfileText,
			`alice private list next_cursor=Y3Vyc29yOjEwMA`,
			`bob private list next_cursor=Y3Vyc29yOjEwMA`},
		{"html owner beside same cursor href", ProfileHTML,
			`<body><p>Alice private list</p><a href="/items?cursor=Y3Vyc29yOjEwMA">Next</a></body>`,
			`<body><p>Bob private list</p><a href="/items?cursor=Y3Vyc29yOjEwMA">Next</a></body>`},
		// A cursor-named field holding an email is not a
		// cursor: the email stays signal in every format.
		{"json cursor holding email", ProfileJSON,
			`{"next_cursor":"alice@example.invalid"}`,
			`{"next_cursor":"bob@example.invalid"}`},
		{"form cursor holding email", ProfileForm,
			`next_cursor=alice%40example.invalid`,
			`next_cursor=bob%40example.invalid`},
		{"text cursor holding email", ProfileText,
			`next_cursor=alice@example.invalid`,
			`next_cursor=bob@example.invalid`},
		{"html href cursor holding email", ProfileHTML,
			`<a href="/items?cursor=alice@example.invalid">Next</a>`,
			`<a href="/items?cursor=bob@example.invalid">Next</a>`},
		{"xml cursor leaf holding email", ProfileXML,
			`<response><next_cursor>alice@example.invalid</next_cursor></response>`,
			`<response><next_cursor>bob@example.invalid</next_cursor></response>`},
		// Bare cursor-shaped values with no cursor name are
		// never masked by this rule.
		{"json bare base64 value", ProfileJSON,
			`{"note":"Y3Vyc29yOjEwMA"}`,
			`{"note":"Y3Vyc29yOjIwMA"}`},
		{"text bare base64 value", ProfileText,
			`alice private list Y3Vyc29yOjEwMA`,
			`alice private list Y3Vyc29yOjIwMA`},
		// Cursor-ish names that are content, and values
		// that are not opaque tokens.
		{"json cursor_notes is content", ProfileJSON,
			`{"cursor_notes":"Y3Vyc29yOjEwMA"}`,
			`{"cursor_notes":"Y3Vyc29yOjIwMA"}`},
		{"text cursor_notes is content", ProfileText,
			`cursor_notes=Y3Vyc29yOjEwMA`,
			`cursor_notes=Y3Vyc29yOjIwMA`},
		{"json cursor short plain word", ProfileJSON,
			`{"cursor":"alice"}`,
			`{"cursor":"bob"}`},
		{"json cursor container owner", ProfileJSON,
			`{"next_cursor":{"owner":"alice"}}`,
			`{"next_cursor":{"owner":"bob"}}`},
		{"json cursor canary", ProfileJSON,
			`{"next_cursor":"b0la-canary-0123456789abcdef0123456789abcdef"}`,
			`{"next_cursor":"Y3Vyc29yOjEwMA"}`},
	}
	for _, tc := range different {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: compared equal, must stay different\n na=%s\n nb=%s",
				tc.name,
				NormalizeBodyAs(tc.profile, tc.a),
				NormalizeBodyAs(tc.profile, tc.b))
		}
	}

	if got := NormalizeBodyAs(ProfileJSON,
		`{"next_cursor":"Y3Vyc29yOjEwMA"}`); !strings.Contains(got, MaskCursor) {
		t.Errorf("cursor placeholder missing from rendering: %s", got)
	}
	if got := NormalizeBodyAs(ProfileJSON,
		`{"sponsored_content":{"note":"alice private balance 1250"}}`); !strings.Contains(got, "alice private balance 1250") {
		t.Errorf("private ad-container content not preserved in rendering: %s", got)
	}
}
