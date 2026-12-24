package differ

import (
	"strings"
	"testing"
)

// HTML inside JSON string values (2026-12-24, Lane T):
// {"body_html":"<div class=\"ad-slot\">…rotating…</div>
// <p>Alice balance 1250</p>"} — the JSON profile treated the
// string as plain content, so ad rotation, utm parameters,
// attribute order and entity spellings inside embedded HTML
// manufactured differences (held-out probing; week5 audit).
//
// Verdict: MASK narrowly — apply the HTML profile's markup
// masks inside a JSON string only when the string is
// demonstrably HTML, and only in ProfileJSON.
//
// "Demonstrably HTML" is a value-shape gate, checked on the
// HTML tokeniser's tokens (so tags inside comments and
// script/style/textarea/title/pre content never count):
// a matched start/end pair of a known HTML element, or a
// void/self-closing known element carrying attributes.
// A plain string that merely contains < and > ("a < b"),
// an unclosed tag, a bare <br>, a custom element, a
// script-only snippet, and entity-escaped markup
// ("&lt;div class=&quot;ad-slot&quot;&gt;…", which renders
// as text, not markup) all stay content — in particular
// the text-profile masks (relative times, request-ID
// assignments) do not leak into ordinary JSON strings.
//
// The fragment pass reuses the HTML masks with their
// existing guards (ad-slot content still refuses
// private-shaped text, canaries are preserved, absent vs
// present stays distinct), but deliberately omits
// normalizeText's UUID/ISO/long-hex shape masking: an
// object ID or timestamp embedded in body_html is signal
// in a JSON body, as in the XML profile. The full HTML
// profile keeps its shape masking; ProfileAuto/base Diff
// are unchanged.
//
// Field context refuses the mask where the field name
// already carries stronger semantics: ID-shaped and
// content-shape fields (owner_id, file_hash), session/
// secret/volatile fields (the base normaliser owns those),
// and owner/private-token fields (owner_html, private_html
// — the same refusal the cursor and experiment guards use).
//
// Residual false-equal, stated plainly: plain creative
// prose with no private marker inside an ad-slot element
// in a JSON string collapses, exactly as in the HTML
// profile and ad containers; relative-time/utm/request-ID
// rotation inside demonstrable HTML masks even under a
// content field. Private text, emails, bare balances and
// canaries inside the HTML stay differences. Profile
// equality remains triage only, never proof.

func TestHTMLInJSON20261224Equal(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"ad-slot rotation beside identical private text",
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes now</div><p>Alice balance 1250</p>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy hats today</div><p>Alice balance 1250</p>"}`},
		{"utm rotation in href beside identical owner text",
			`{"id":42,"content_html":"<a href=\"/doc?utm_source=news\">Alice document</a>"}`,
			`{"id":42,"content_html":"<a href=\"/doc?utm_source=mail\">Alice document</a>"}`},
		{"attribute order and tag case",
			`{"id":42,"body_html":"<DIV CLASS=\"card\" ID=\"main\">Alice</DIV>"}`,
			`{"id":42,"body_html":"<div id=\"main\" class=\"card\">Alice</div>"}`},
		{"entity spelling in text node",
			`{"id":42,"body_html":"<p>Alice &amp; Bob</p>"}`,
			`{"id":42,"body_html":"<p>Alice & Bob</p>"}`},
		{"text-node whitespace",
			`{"id":42,"body_html":"<p>Alice   Smith</p>"}`,
			`{"id":42,"body_html":"<p>Alice Smith</p>"}`},
		{"data-ad attribute rotation",
			`{"id":42,"body_html":"<div data-ad-client=\"ca-111\" data-ad-slot=\"222\">Alice</div>"}`,
			`{"id":42,"body_html":"<div data-ad-client=\"ca-333\" data-ad-slot=\"444\">Alice</div>"}`},
		{"a/b variant attribute rotation beside identical balance",
			`{"id":42,"body_html":"<div data-ab-test-variant=\"control\">Alice balance 1250</div>"}`,
			`{"id":42,"body_html":"<div data-ab-test-variant=\"treatment\">Alice balance 1250</div>"}`},
		{"void img asset version rotation",
			`{"id":42,"body_html":"<p>Alice</p><img src=\"/app.png?v=1\">"}`,
			`{"id":42,"body_html":"<p>Alice</p><img src=\"/app.png?v=2\">"}`},
		{"void-only fragment: img asset version",
			`{"id":42,"body_html":"<img src=\"/app.png?v=1\" alt=\"Alice\">"}`,
			`{"id":42,"body_html":"<img src=\"/app.png?v=2\" alt=\"Alice\">"}`},
		{"meta etag rotation",
			`{"id":42,"body_html":"<meta name=\"etag\" content=\"W/&quot;abc123&quot;\"><p>Alice</p>"}`,
			`{"id":42,"body_html":"<meta name=\"etag\" content=\"W/&quot;xyz789&quot;\"><p>Alice</p>"}`},
		{"relative time inside demonstrable HTML",
			`{"id":42,"body_html":"<p>Alice posted 2 minutes ago</p>"}`,
			`{"id":42,"body_html":"<p>Alice posted 5 minutes ago</p>"}`},
		{"html string in array items",
			`{"id":42,"items":["<div class=\"ad-slot\">Buy shoes</div><p>Alice</p>"]}`,
			`{"id":42,"items":["<div class=\"ad-slot\">Buy hats</div><p>Alice</p>"]}`},
		{"html string nested in object",
			`{"id":42,"article":{"body_html":"<div class=\"ad-slot\">Buy shoes</div><p>Alice</p>"}}`,
			`{"id":42,"article":{"body_html":"<div class=\"ad-slot\">Buy hats</div><p>Alice</p>"}}`},
		{"same canary beside ad rotation",
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div><p>b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy hats</div><p>b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p>"}`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}
	// The canary survives the fragment pass verbatim.
	got := NormalizeBodyAs(ProfileJSON,
		`{"body_html":"<div class=\"ad-slot\">Buy shoes</div><p>b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p>"}`)
	if !strings.Contains(got, "b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Errorf("canary not preserved in normalised output: %s", got)
	}
}

func TestHTMLInJSON20261224Different(t *testing.T) {
	different := []struct{ name, a, b string }{
		// Private controls: rotation beside changed private
		// text must stay different.
		{"owner and balance differ beside ad rotation",
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div><p>Alice balance 1250</p>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy hats</div><p>Bob balance 9750</p>"}`},
		{"private text inside ad-slot stays",
			`{"id":42,"body_html":"<div class=\"ad-slot\">Alice private balance 1250</div>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Bob private balance 9750</div>"}`},
		{"email inside ad-slot stays",
			`{"id":42,"body_html":"<div class=\"ad-slot\">alice@example.invalid</div>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">bob@example.invalid</div>"}`},
		{"bare balance number inside ad-slot stays",
			`{"id":42,"body_html":"<div class=\"ad-slot\">1250</div>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">9750</div>"}`},
		{"canary inside ad-slot stays, canary vs canary",
			`{"id":42,"body_html":"<div class=\"ad-slot\">b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</div>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">b0la-canary-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</div>"}`},
		{"different canary beside ad rotation",
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div><p>b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p>"}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy hats</div><p>b0la-canary-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</p>"}`},
		{"owner text differs beside utm rotation",
			`{"id":42,"body_html":"<a href=\"/doc?utm_source=news\">Alice document</a>"}`,
			`{"id":42,"body_html":"<a href=\"/doc?utm_source=mail\">Bob document</a>"}`},
		// Object-ID / timestamp signal inside HTML-in-JSON
		// is kept (no UUID/ISO/long-hex shape masking).
		{"uuid in href stays",
			`{"id":42,"body_html":"<a href=\"/docs/550e8400-e29b-41d4-a716-446655440000\">document</a>"}`,
			`{"id":42,"body_html":"<a href=\"/docs/550e8400-e29b-41d4-a716-446655440001\">document</a>"}`},
		{"embedded ISO timestamp stays",
			`{"id":42,"body_html":"<p>posted 2026-12-24T10:15:00Z</p>"}`,
			`{"id":42,"body_html":"<p>posted 2026-12-24T11:15:00Z</p>"}`},
		{"long hex in text stays",
			`{"id":42,"body_html":"<p>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p>"}`,
			`{"id":42,"body_html":"<p>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</p>"}`},
		// Not demonstrably HTML: content, and the text
		// masks do not leak in.
		{"plain string with angle brackets stays, relative time unmasked",
			`{"id":42,"note":"a < b and c > d, posted 2 minutes ago"}`,
			`{"id":42,"note":"a < b and c > d, posted 5 minutes ago"}`},
		{"unclosed tag stays",
			`{"id":42,"note":"<div>posted 2 minutes ago"}`,
			`{"id":42,"note":"<div>posted 5 minutes ago"}`},
		{"bare br does not demonstrate HTML",
			`{"id":42,"note":"posted 2 minutes ago<br>Alice"}`,
			`{"id":42,"note":"posted 5 minutes ago<br>Alice"}`},
		{"custom element only stays",
			`{"id":42,"body_html":"<my-widget class=\"ad-slot\">Buy shoes</my-widget>"}`,
			`{"id":42,"body_html":"<my-widget class=\"ad-slot\">Buy hats</my-widget>"}`},
		{"script-only snippet stays",
			`{"id":42,"snippet":"<script>showAd('<div class=\"ad-slot\">Buy shoes</div>')</script>"}`,
			`{"id":42,"snippet":"<script>showAd('<div class=\"ad-slot\">Buy hats</div>')</script>"}`},
		{"tags inside comment only stay",
			`{"id":42,"note":"<!-- <div class=\"ad-slot\">Buy shoes</div> -->"}`,
			`{"id":42,"note":"<!-- <div class=\"ad-slot\">Buy hats</div> -->"}`},
		{"entity-escaped markup is text, stays",
			`{"id":42,"body_html":"&lt;div class=&quot;ad-slot&quot;&gt;Buy shoes&lt;/div&gt;"}`,
			`{"id":42,"body_html":"&lt;div class=&quot;ad-slot&quot;&gt;Buy hats&lt;/div&gt;"}`},
		{"escaped private text inside real HTML stays",
			`{"id":42,"body_html":"<p>&lt;alice@example.invalid&gt;</p>"}`,
			`{"id":42,"body_html":"<p>&lt;bob@example.invalid&gt;</p>"}`},
		// Field-context refusals.
		{"id-shaped field refuses",
			`{"id":42,"owner_id":"<div class=\"ad-slot\">Buy shoes</div>"}`,
			`{"id":42,"owner_id":"<div class=\"ad-slot\">Buy hats</div>"}`},
		{"content-shape field refuses",
			`{"id":42,"file_hash":"<div class=\"ad-slot\">Buy shoes</div>"}`,
			`{"id":42,"file_hash":"<div class=\"ad-slot\">Buy hats</div>"}`},
		{"owner-token field refuses",
			`{"id":42,"owner_html":"<div class=\"ad-slot\">Buy shoes</div>"}`,
			`{"id":42,"owner_html":"<div class=\"ad-slot\">Buy hats</div>"}`},
		{"private-token field refuses",
			`{"id":42,"private_html":"<div class=\"ad-slot\">Buy shoes</div>"}`,
			`{"id":42,"private_html":"<div class=\"ad-slot\">Buy hats</div>"}`},
		// States and presence are never erased.
		{"absent body_html vs present",
			`{"id":42}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div>"}`},
		{"empty body_html vs present",
			`{"id":42,"body_html":""}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div>"}`},
		{"null body_html vs present",
			`{"id":42,"body_html":null}`,
			`{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div>"}`},
	}
	for _, tc := range different {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileJSON, tc.a))
		}
	}
}

func TestHTMLInJSON20261224ProfileBoundaries(t *testing.T) {
	// ProfileAuto/base Diff unchanged: ad rotation inside a
	// JSON string is still a difference there.
	a := `{"id":42,"body_html":"<div class=\"ad-slot\">Buy shoes</div><p>Alice</p>"}`
	b := `{"id":42,"body_html":"<div class=\"ad-slot\">Buy hats</div><p>Alice</p>"}`
	if Diff(a, b).Equal || DiffAs(ProfileAuto, a, b).Equal {
		t.Errorf("ProfileAuto must keep HTML-in-JSON rotation as a difference")
	}
	// The full HTML profile keeps its UUID shape masking;
	// only the JSON fragment pass omits it.
	ha := `<a href="/docs/550e8400-e29b-41d4-a716-446655440000">document</a>`
	hb := `<a href="/docs/550e8400-e29b-41d4-a716-446655440001">document</a>`
	if !DiffAs(ProfileHTML, ha, hb).Equal {
		t.Errorf("HTML profile UUID shape masking changed: %s vs %s",
			NormalizeBodyAs(ProfileHTML, ha), NormalizeBodyAs(ProfileHTML, hb))
	}
}
