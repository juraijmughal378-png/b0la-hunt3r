package differ

import (
	"strings"
	"testing"
)

// Profile gaps from held-out probing (2026-12-24, Lane N).
// Three rotating classes were weighed for masking against
// the false-equal danger, and the verdicts differ per gap:
//
//  1. JSON feature-flag bools ({"feature_flags":
//     {"new_checkout":true}} flipped) — KEEP, no mask. A
//     flag bool is state, and between two identities it is
//     exactly the BFLA/entitlement signal: premium_export,
//     admin_panel or can_delete_users true for one identity
//     and false for the other is the finding, not noise.
//     Even an innocuous-looking flag (dark_mode) is a user
//     preference. No name rule separates a rotating bucket
//     assignment (feature_flag_bucket, already masked) from
//     an entitlement, so the bool stays. The assignment
//     spellings keep masking; only the state does not.
//  2. banner_ad{creative} and bare sponsored{headline}
//     objects — MASK, narrowly, through the existing
//     ad-container guard (Lane J): only ad-shaped fields
//     collapse, private-shaped copy (canary, email,
//     private/account vocabulary, a bare non-ad number)
//     and unrecognised fields stay visible, and
//     bool/null/empty/number states are preserved.
//     banner_ad is an exact compound ad label, so it joins
//     isAdKey; bare banner stays content. sponsored joins
//     ONLY as a JSON object container — the object shape
//     resolves the bool-flag ambiguity that keeps bare
//     sponsored out of isAdKey, so sponsored:true/false
//     and sponsored:"alice" (a sponsor identity) stay
//     signal. promoted{headline} is deliberately not
//     generalised from this one held-out shape.
//  3. Unkeyed display timestamps ("24 Dec 2026, 10:15
//     PKT", "10:15:22", "12/24/2026 10:15 AM") — KEEP
//     unkeyed, MASK only keyword-bound. Bare, the same
//     spelling is an appointment, a clinic slot, a meeting
//     or a private schedule, and masking it would erase
//     exactly that difference between identities. Bound to
//     generated/rendered/server time/current time it is
//     the rendering clock, the same class as the existing
//     keyword-bound durations. Appointment/meeting/expiry/
//     updated/posted labels are content labels and keep
//     their times. Invalid calendar/clock spellings keep.
//
// Profile equality is triage only, never proof. The
// "different" cases are the private controls: the same
// noise rotating beside a changed owner/balance/canary,
// and look-alike names, states and labels that must stay
// content.

func TestProfileGaps20261224FeatureFlagBoolsKept(t *testing.T) {
	// The assignment spellings already mask (contrast pin):
	// a bucket/variant is a rotating assignment, not state.
	equal := []struct{ name, a, b string }{
		{"feature_flag_bucket assignment rotates",
			`{"id":42,"owner":"alice","feature_flag_bucket":17}`,
			`{"id":42,"owner":"alice","feature_flag_bucket":83}`},
		{"feature_flags variant child rotates",
			`{"id":42,"owner":"alice","feature_flags":{"variant":"control"}}`,
			`{"id":42,"owner":"alice","feature_flags":{"variant":"treatment"}}`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}

	different := []struct{ name, a, b string }{
		// The held-out shape itself.
		{"feature_flags new_checkout bool flips",
			`{"id":42,"owner":"alice","feature_flags":{"new_checkout":true}}`,
			`{"id":42,"owner":"alice","feature_flags":{"new_checkout":false}}`},
		// Entitlement/BFLA-shaped flags: true for one
		// identity, false for the other is the finding.
		{"feature_flags premium_export entitlement flips",
			`{"id":42,"feature_flags":{"premium_export":true}}`,
			`{"id":42,"feature_flags":{"premium_export":false}}`},
		{"feature_flags admin_panel entitlement flips",
			`{"id":42,"feature_flags":{"admin_panel":true}}`,
			`{"id":42,"feature_flags":{"admin_panel":false}}`},
		{"feature_flags can_delete_users entitlement flips",
			`{"id":42,"feature_flags":{"can_delete_users":true}}`,
			`{"id":42,"feature_flags":{"can_delete_users":false}}`},
		// Even an innocuous flag is a user preference.
		{"feature_flags dark_mode preference flips",
			`{"id":42,"owner":"alice","feature_flags":{"dark_mode":true}}`,
			`{"id":42,"owner":"alice","feature_flags":{"dark_mode":false}}`},
		// Spelling variants classify alike — and keep alike.
		{"featureFlags camelCase bool flips",
			`{"id":42,"featureFlags":{"newCheckout":true}}`,
			`{"id":42,"featureFlags":{"newCheckout":false}}`},
		{"FEATURE-FLAGS bool flips",
			`{"id":42,"FEATURE-FLAGS":{"beta_access":true}}`,
			`{"id":42,"FEATURE-FLAGS":{"beta_access":false}}`},
		// Nested under a user object: still entitlement.
		{"user feature_flags premium flips",
			`{"id":42,"user":{"name":"alice","feature_flags":{"premium":true}}}`,
			`{"id":42,"user":{"name":"alice","feature_flags":{"premium":false}}}`},
		// A/B and experiment containers do not rescue a bool.
		{"ab_test bool flips",
			`{"id":42,"ab_test":{"new_checkout":true}}`,
			`{"id":42,"ab_test":{"new_checkout":false}}`},
		{"experiment bool flips",
			`{"id":42,"experiment":{"enabled":true}}`,
			`{"id":42,"experiment":{"enabled":false}}`},
		// Flag state as a string is the same signal.
		{"feature_flags string state flips",
			`{"id":42,"feature_flags":{"new_checkout":"enabled"}}`,
			`{"id":42,"feature_flags":{"new_checkout":"disabled"}}`},
		// Presence and null are state, never rotation.
		{"absent feature flag vs present true",
			`{"id":42,"owner":"alice","feature_flags":{}}`,
			`{"id":42,"owner":"alice","feature_flags":{"new_checkout":true}}`},
		{"null feature flag vs true",
			`{"id":42,"feature_flags":{"new_checkout":null}}`,
			`{"id":42,"feature_flags":{"new_checkout":true}}`},
		{"absent feature_flags vs present",
			`{"id":42,"owner":"alice"}`,
			`{"id":42,"owner":"alice","feature_flags":{"new_checkout":true}}`},
		// A flag flip beside a rotating bucket assignment:
		// the bucket masks, the entitlement still differs.
		{"flag flip beside bucket rotation",
			`{"id":42,"feature_flag_bucket":17,"feature_flags":{"premium_export":true}}`,
			`{"id":42,"feature_flag_bucket":83,"feature_flags":{"premium_export":false}}`},
	}
	for _, tc := range different {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileJSON, tc.a))
		}
	}
}

func TestProfileGaps20261224BannerAdAndSponsoredObject(t *testing.T) {
	equal := []struct{ name, a, b string }{
		// The held-out shapes.
		{"banner_ad creative rotates",
			`{"id":42,"owner":"alice","banner_ad":{"creative":"Trail shoes","slot":3}}`,
			`{"id":42,"owner":"alice","banner_ad":{"creative":"City bikes","slot":7}}`},
		{"sponsored headline object rotates",
			`{"id":42,"owner":"alice","sponsored":{"headline":"Cheap flights"}}`,
			`{"id":42,"owner":"alice","sponsored":{"headline":"Hotel deals"}}`},
		// Spelling variants of the exact compound label.
		{"bannerAd and banner-ad spellings rotate",
			`{"id":42,"owner":"alice","bannerAd":{"creative":"Trail shoes"}}`,
			`{"id":42,"owner":"alice","bannerAd":{"creative":"City bikes"}}`},
		{"BANNER_AD spelling rotates",
			`{"id":42,"owner":"alice","BANNER_AD":{"creative":"Trail shoes"}}`,
			`{"id":42,"owner":"alice","BANNER_AD":{"creative":"City bikes"}}`},
		{"banner_ads plural creative rotates",
			`{"id":42,"owner":"alice","banner_ads":{"creative":"Trail shoes"}}`,
			`{"id":42,"owner":"alice","banner_ads":{"creative":"City bikes"}}`},
		// A banner_ad string is creative copy under the same
		// exact label, guarded like ad:"…" already is.
		{"banner_ad string creative rotates",
			`{"id":42,"owner":"alice","banner_ad":"Trail shoes sale"}`,
			`{"id":42,"owner":"alice","banner_ad":"City bikes sale"}`},
		// Ad-shaped metadata inside sponsored collapses with
		// the headline; presence of the container is kept.
		{"sponsored headline and click_url rotate",
			`{"id":42,"owner":"alice","sponsored":{"headline":"Cheap flights","click_url":"https://ads.example.invalid/a"}}`,
			`{"id":42,"owner":"alice","sponsored":{"headline":"Hotel deals","click_url":"https://ads.example.invalid/b"}}`},
		{"sponsored object nested in items rotates",
			`{"id":42,"items":[{"sku":"pen","sponsored":{"headline":"Cheap flights"}}]}`,
			`{"id":42,"items":[{"sku":"pen","sponsored":{"headline":"Hotel deals"}}]}`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}

	// banner_ad reaches the form profile through the shared
	// field classification, under the same content guard;
	// a bare sponsored form field stays content.
	if !DiffAs(ProfileForm,
		"id=42&owner=alice&banner_ad=Trail+shoes",
		"id=42&owner=alice&banner_ad=City+bikes").Equal {
		t.Errorf("form banner_ad: want equal, got %s vs %s",
			NormalizeBodyAs(ProfileForm, "id=42&owner=alice&banner_ad=Trail+shoes"),
			NormalizeBodyAs(ProfileForm, "id=42&owner=alice&banner_ad=City+bikes"))
	}

	different := []struct{ name, a, b string }{
		// Private controls: rotation beside a changed
		// owner/balance must still differ.
		{"banner_ad rotation beside different owner",
			`{"id":42,"owner":"alice","banner_ad":{"creative":"Trail shoes"}}`,
			`{"id":42,"owner":"bob","banner_ad":{"creative":"City bikes"}}`},
		{"sponsored rotation beside different balance",
			`{"id":42,"balance":1250,"sponsored":{"headline":"Cheap flights"}}`,
			`{"id":42,"balance":9750,"sponsored":{"headline":"Hotel deals"}}`},
		// Private-shaped copy inside the new labels stays
		// visible (the Lane J guard, reused not weakened).
		{"banner_ad creative is a private balance",
			`{"id":42,"banner_ad":{"creative":"alice private balance 1250"}}`,
			`{"id":42,"banner_ad":{"creative":"bob private balance 9750"}}`},
		{"sponsored headline is a private balance",
			`{"id":42,"sponsored":{"headline":"alice private balance 1250"}}`,
			`{"id":42,"sponsored":{"headline":"bob private balance 9750"}}`},
		{"banner_ad creative is an email",
			`{"id":42,"banner_ad":{"creative":"alice@example.invalid"}}`,
			`{"id":42,"banner_ad":{"creative":"bob@example.invalid"}}`},
		{"sponsored headline carries a canary",
			`{"id":42,"sponsored":{"headline":"b0la-canary-` + strings.Repeat("a", 32) + `"}}`,
			`{"id":42,"sponsored":{"headline":"b0la-canary-` + strings.Repeat("b", 32) + `"}}`},
		{"banner_ad creative carries a canary",
			`{"id":42,"banner_ad":{"creative":"b0la-canary-` + strings.Repeat("a", 32) + `"}}`,
			`{"id":42,"banner_ad":{"creative":"b0la-canary-` + strings.Repeat("b", 32) + `"}}`},
		{"sponsored headline is a bare number",
			`{"id":42,"sponsored":{"headline":"1250"}}`,
			`{"id":42,"sponsored":{"headline":"9750"}}`},
		// Unrecognised fields inside the container are not
		// trusted as ad content.
		{"banner_ad note field is preserved",
			`{"id":42,"banner_ad":{"creative":"Trail shoes","note":"alice diary"}}`,
			`{"id":42,"banner_ad":{"creative":"City bikes","note":"bob diary"}}`},
		{"sponsored owner field is preserved",
			`{"id":42,"sponsored":{"headline":"Cheap flights","owner":"alice"}}`,
			`{"id":42,"sponsored":{"headline":"Hotel deals","owner":"bob"}}`},
		// States are preserved, exactly as for ad itself.
		{"banner_ad bool is state",
			`{"id":42,"banner_ad":true}`, `{"id":42,"banner_ad":false}`},
		{"sponsored bool is state",
			`{"id":42,"sponsored":true}`, `{"id":42,"sponsored":false}`},
		{"sponsored string is a sponsor identity",
			`{"id":42,"sponsored":"alice"}`, `{"id":42,"sponsored":"bob"}`},
		{"banner_ad bare number is substantive",
			`{"id":42,"banner_ad":1250}`, `{"id":42,"banner_ad":9750}`},
		{"sponsored bare number is substantive",
			`{"id":42,"sponsored":1250}`, `{"id":42,"sponsored":9750}`},
		{"absent banner_ad vs present",
			`{"id":42,"owner":"alice"}`,
			`{"id":42,"owner":"alice","banner_ad":{"creative":"Trail shoes"}}`},
		{"absent sponsored vs present object",
			`{"id":42,"owner":"alice"}`,
			`{"id":42,"owner":"alice","sponsored":{"headline":"Cheap flights"}}`},
		{"null banner_ad vs present",
			`{"id":42,"banner_ad":null}`,
			`{"id":42,"banner_ad":{"creative":"Trail shoes"}}`},
		{"null sponsored vs present object",
			`{"id":42,"sponsored":null}`,
			`{"id":42,"sponsored":{"headline":"Cheap flights"}}`},
		{"empty banner_ad string vs creative",
			`{"id":42,"banner_ad":""}`,
			`{"id":42,"banner_ad":"Trail shoes"}`},
		{"empty sponsored headline vs present",
			`{"id":42,"sponsored":{"headline":""}}`,
			`{"id":42,"sponsored":{"headline":"Cheap flights"}}`},
		// Look-alike labels stay content: bare banner is a
		// profile/announcement banner, and a suffixed or
		// prefixed label is about the ad, not the ad.
		{"bare banner creative is content",
			`{"id":42,"banner":{"creative":"alice announcement"}}`,
			`{"id":42,"banner":{"creative":"bob announcement"}}`},
		{"banner_ad_owner is content",
			`{"id":42,"banner_ad_owner":"alice"}`,
			`{"id":42,"banner_ad_owner":"bob"}`},
		{"my_banner_ad is content",
			`{"id":42,"my_banner_ad":{"creative":"alice note"}}`,
			`{"id":42,"my_banner_ad":{"creative":"bob note"}}`},
		{"banner_ad_notes is content",
			`{"id":42,"banner_ad_notes":"alice note"}`,
			`{"id":42,"banner_ad_notes":"bob note"}`},
		// Not generalised: promoted objects and sponsored
		// arrays keep rotating until their own evidence.
		{"promoted headline object is not generalised",
			`{"id":42,"promoted":{"headline":"Cheap flights"}}`,
			`{"id":42,"promoted":{"headline":"Hotel deals"}}`},
		{"sponsored array is not generalised",
			`{"id":42,"sponsored":[{"headline":"Cheap flights"}]}`,
			`{"id":42,"sponsored":[{"headline":"Hotel deals"}]}`},
	}
	for _, tc := range different {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileJSON, tc.a))
		}
	}

	// Form/XML scope pins: sponsored stays a content field
	// in form bodies, and the XML leaf list does not gain
	// banner_ad from this JSON-shaped gap.
	if DiffAs(ProfileForm,
		"id=42&sponsored=alice", "id=42&sponsored=bob").Equal {
		t.Error("form sponsored: want different, got equal")
	}
	if DiffAs(ProfileXML,
		`<response><id>42</id><banner_ad>Trail shoes</banner_ad></response>`,
		`<response><id>42</id><banner_ad>City bikes</banner_ad></response>`).Equal {
		t.Error("xml banner_ad leaf: want different, got equal")
	}
}

func TestProfileGaps20261224DisplayTimestamps(t *testing.T) {
	equal := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		// Keyword-bound: the label proves a rendering clock.
		{"text generated at display date-time rotates",
			ProfileText,
			"Alice private export. Generated at 24 Dec 2026, 10:15 PKT",
			"Alice private export. Generated at 25 Dec 2026, 11:42 PKT"},
		{"text server time bare clock rotates",
			ProfileText,
			"Alice private page. Server time: 10:15:22",
			"Alice private page. Server time: 10:16:03"},
		{"text current time slash date-time rotates",
			ProfileText,
			"Alice private page. Current time: 12/24/2026 10:15 AM",
			"Alice private page. Current time: 12/24/2026 11:42 AM"},
		{"text rendered at full month with seconds rotates",
			ProfileText,
			"Alice private page. Rendered at 24 December 2026, 10:15:22 PKT",
			"Alice private page. Rendered at 24 December 2026, 10:22:41 PKT"},
		{"text generated at slash date-time with PM rotates",
			ProfileText,
			"Alice private export generated at 12/24/2026 10:15 PM",
			"Alice private export generated at 01/02/2027 09:05 AM"},
		{"text current time is bare clock rotates",
			ProfileText,
			"Alice private page. Current time is 10:15:22",
			"Alice private page. Current time is 11:42:03"},
		{"text server time HH:MM rotates",
			ProfileText,
			"Alice private page. Server time: 10:15",
			"Alice private page. Server time: 11:42"},
		{"html generated at display date-time rotates",
			ProfileHTML,
			`<body><h1>Alice private page</h1><footer>Generated at 24 Dec 2026, 10:15 PKT</footer></body>`,
			`<body><h1>Alice private page</h1><footer>Generated at 24 Dec 2026, 11:42 PKT</footer></body>`},
		// A following name is not swallowed as a timezone.
		{"generated clock beside same owner rotates",
			ProfileText,
			"Generated at 10:15:22 PKT Alice private page",
			"Generated at 11:42:03 PKT Alice private page"},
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
		// The held-out shapes, unkeyed: appointment/schedule
		// content until a rendering-clock label proves else.
		{"unkeyed display date-time is schedule content",
			ProfileText,
			"Alice private appointment 24 Dec 2026, 10:15 PKT",
			"Alice private appointment 25 Dec 2026, 11:42 PKT"},
		{"unkeyed bare clock is schedule content",
			ProfileText,
			"Alice private clinic slot 10:15:22",
			"Alice private clinic slot 11:42:03"},
		{"unkeyed slash date-time is schedule content",
			ProfileText,
			"Alice private appointment 12/24/2026 10:15 AM",
			"Alice private appointment 12/25/2026 11:42 AM"},
		{"html time element display time is content",
			ProfileHTML,
			`<body><p>Alice private appointment <time>24 Dec 2026, 10:15 PKT</time></p></body>`,
			`<body><p>Alice private appointment <time>25 Dec 2026, 11:42 PKT</time></p></body>`},
		// Content labels keep their times even in the exact
		// display spellings.
		{"appointment at display time is content",
			ProfileText,
			"Alice appointment at 24 Dec 2026, 10:15 PKT",
			"Alice appointment at 25 Dec 2026, 11:42 PKT"},
		{"meeting at bare clock is content",
			ProfileText,
			"Alice meeting at 10:15:22",
			"Alice meeting at 11:42:03"},
		{"expires at slash date-time is content",
			ProfileText,
			"Alice private link expires at 12/24/2026 10:15 AM",
			"Alice private link expires at 12/25/2026 11:42 AM"},
		{"last updated display time is record content",
			ProfileText,
			"Alice private note last updated 24 Dec 2026, 10:15 PKT",
			"Alice private note last updated 25 Dec 2026, 11:42 PKT"},
		{"posted at bare clock is record content",
			ProfileText,
			"Alice private note posted at 10:15:22",
			"Alice private note posted at 11:42:03"},
		// Private controls beside a masked rendering clock.
		{"generated clock beside different owner",
			ProfileText,
			"Alice private export. Generated at 24 Dec 2026, 10:15 PKT",
			"Bob private export. Generated at 25 Dec 2026, 11:42 PKT"},
		{"generated clock beside different balance",
			ProfileText,
			"Alice balance 1250 credits. Server time: 10:15:22",
			"Alice balance 9750 credits. Server time: 11:42:03"},
		{"generated clock does not swallow following owner",
			ProfileText,
			"Generated at 10:15:22 PKT Alice private page",
			"Generated at 11:42:03 PKT Bob private page"},
		{"canary beside generated clock is preserved",
			ProfileText,
			"Generated at 10:15:22 b0la-canary-" + strings.Repeat("a", 32),
			"Generated at 11:42:03 b0la-canary-" + strings.Repeat("b", 32)},
		// Presence is state: absent/empty never equals a
		// present rendering clock.
		{"absent generated clock vs present",
			ProfileText,
			"Alice private export.",
			"Alice private export. Generated at 24 Dec 2026, 10:15 PKT"},
		{"empty generated clock vs present",
			ProfileText,
			"Alice private export. Generated at ",
			"Alice private export. Generated at 24 Dec 2026, 10:15 PKT"},
		// Invalid calendar/clock spellings are look-alikes,
		// not timestamps, even keyword-bound.
		{"generated at invalid day is content",
			ProfileText,
			"Generated at 32 Dec 2026, 10:15 PKT",
			"Generated at 33 Dec 2026, 10:15 PKT"},
		{"generated at invalid February day is content",
			ProfileText,
			"Generated at 30 Feb 2026, 10:15 PKT",
			"Generated at 31 Feb 2026, 10:15 PKT"},
		{"generated at invalid hour is content",
			ProfileText,
			"Generated at 24 Dec 2026, 25:15 PKT",
			"Generated at 24 Dec 2026, 26:15 PKT"},
		{"server time invalid minute is content",
			ProfileText,
			"Server time: 10:99:22",
			"Server time: 10:98:22"},
		{"current time invalid slash date is content",
			ProfileText,
			"Current time: 13/40/2026 10:15 AM",
			"Current time: 14/41/2026 10:15 AM"},
		{"generated clock with extra colon segment is content",
			ProfileText,
			"Generated at 10:15:22:33 Alice private page",
			"Generated at 11:42:03:44 Alice private page"},
		// JSON string values are not the text profile: an
		// unkeyed display time there stays, keyword or not.
		// (A server_time/generated_at key already masks by
		// field name; that is the keyed path.)
		{"json unkeyed display time is content",
			ProfileJSON,
			`{"id":42,"note":"24 Dec 2026, 10:15 PKT"}`,
			`{"id":42,"note":"25 Dec 2026, 11:42 PKT"}`},
		{"json generated-at string is content",
			ProfileJSON,
			`{"id":42,"note":"Generated at 24 Dec 2026, 10:15 PKT"}`,
			`{"id":42,"note":"Generated at 25 Dec 2026, 11:42 PKT"}`},
	}
	for _, tc := range different {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(tc.profile, tc.a))
		}
	}
}
