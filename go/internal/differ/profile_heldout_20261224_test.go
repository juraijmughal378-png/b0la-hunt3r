package differ

import (
	"strings"
	"testing"
)

// Held-out FP gaps (2026-12-24, Lane K): three rotating
// classes the profiles did not mask — JSON cloud request IDs
// (x-amzn-requestid, cf-ray), utm_* tracking parameters in
// HTML hrefs and text URLs, and A/B assignment attributes in
// HTML (data-ab-test-variant, data-feature-flag-bucket).
// Profile equality is triage only, never proof. The
// "different" cases are the private controls: the same noise
// rotating beside a changed owner/balance/visitor, and
// look-alike names/values that must stay content.

func TestHeldout20261224CloudRequestIDs(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"x-amzn-requestid and cf-ray rotate",
			`{"id":42,"owner":"alice","x-amzn-requestid":"8f3a2b1c-1111-2222-3333-444455556666","cf-ray":"8f3a2b1c4d5e6f70-LHR"}`,
			`{"id":42,"owner":"alice","x-amzn-requestid":"9c8d7e6f-aaaa-bbbb-cccc-ddddeeeeffff","cf-ray":"9c8d7e6f5a4b3c21-FRA"}`},
		{"case and separator spellings, nested headers object",
			`{"id":42,"owner":"alice","headers":{"CF-Ray":"8f3a2b1c4d5e6f70-LHR","x_amzn_requestid":"req-aaa"}}`,
			`{"id":42,"owner":"alice","headers":{"CF-Ray":"9c8d7e6f5a4b3c21-FRA","x_amzn_requestid":"req-bbb"}}`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}

	different := []struct{ name, a, b string }{
		// visitor_id is a bare *_id: object-identifier
		// signal, never masked, even beside rotating
		// cloud request IDs.
		{"visitor_id differs beside cloud ID rotation",
			`{"id":42,"visitor_id":"vis-aaa","cf-ray":"8f3a2b1c4d5e6f70-LHR","x-amzn-requestid":"req-aaa"}`,
			`{"id":42,"visitor_id":"vis-bbb","cf-ray":"9c8d7e6f5a4b3c21-FRA","x-amzn-requestid":"req-bbb"}`},
		// Classification is by field name, never value
		// shape: a cf-ray-shaped private value under an
		// owner key stays content.
		{"cf-ray-shaped value under owner key",
			`{"id":42,"owner":"8f3a2b1c4d5e6f70-LHR","cf-ray":"1111222233334444-LHR"}`,
			`{"id":42,"owner":"9c8d7e6f5a4b3c21-FRA","cf-ray":"5555666677778888-FRA"}`},
		{"absent cf-ray vs present",
			`{"id":42,"owner":"alice"}`,
			`{"id":42,"owner":"alice","cf-ray":"8f3a2b1c4d5e6f70-LHR"}`},
		{"empty x-amzn-requestid vs present",
			`{"id":42,"owner":"alice","x-amzn-requestid":""}`,
			`{"id":42,"owner":"alice","x-amzn-requestid":"req-aaa"}`},
	}
	for _, tc := range different {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileJSON, tc.a))
		}
	}
}

func TestHeldout20261224UTMParams(t *testing.T) {
	equal := []struct {
		name    string
		profile Profile
		a, b    string
	}{
		{"HTML href utm first and &amp;-separated params",
			ProfileHTML,
			`<body><h1>Alice private page</h1><a href="/items?utm_source=news&amp;id=42&amp;utm_campaign=spring">Items</a></body>`,
			`<body><h1>Alice private page</h1><a href="/items?utm_source=search&amp;id=42&amp;utm_campaign=summer">Items</a></body>`},
		{"text URL utm params rotate, other params stay",
			ProfileText,
			"Alice private export at https://example.invalid/export?id=42&utm_medium=email&utm_term=ledger",
			"Alice private export at https://example.invalid/export?id=42&utm_medium=cpc&utm_term=diary"},
		{"UTM name case is the same parameter",
			ProfileText,
			"Alice private link https://example.invalid/x?UTM_SOURCE=news&id=42",
			"Alice private link https://example.invalid/x?utm_source=search&id=42"},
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
		// Private control: utm rotation must not merge a
		// different owner, in href or in text.
		{"HTML utm beside different owner",
			ProfileHTML,
			`<body><h1>Alice private page</h1><a href="/items?id=42&amp;utm_source=news">Items</a></body>`,
			`<body><h1>Bob private page</h1><a href="/items?id=42&amp;utm_source=search">Items</a></body>`},
		{"text utm beside different owner",
			ProfileText,
			"Alice private export https://example.invalid/export?id=42&utm_source=news",
			"Bob private export https://example.invalid/export?id=42&utm_source=search"},
		{"non-utm query parameter is content",
			ProfileText,
			"Alice private export https://example.invalid/export?id=42&owner=alice",
			"Alice private export https://example.invalid/export?id=43&owner=alice"},
		{"utm assignment in prose is content",
			ProfileText,
			"Alice private note utm_campaign=spring",
			"Alice private note utm_campaign=summer"},
		{"absent utm param vs present",
			ProfileHTML,
			`<body><a href="/items?id=42">Items</a></body>`,
			`<body><a href="/items?id=42&amp;utm_source=news">Items</a></body>`},
		{"empty utm value vs present",
			ProfileText,
			"Alice private link https://example.invalid/x?id=42&utm_source=",
			"Alice private link https://example.invalid/x?id=42&utm_source=news"},
		{"canary in utm value is never masked",
			ProfileText,
			"Alice private link https://example.invalid/x?utm_source=b0la-canary-" + strings.Repeat("a", 32),
			"Alice private link https://example.invalid/x?utm_source=b0la-canary-" + strings.Repeat("b", 32)},
	}
	for _, tc := range different {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(tc.profile, tc.a))
		}
	}
}

func TestHeldout20261224ABAttributes(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"data-ab-test-variant and data-feature-flag-bucket rotate",
			`<body data-ab-test-variant="control" data-feature-flag-bucket="17"><h1>Alice private dashboard</h1></body>`,
			`<body data-ab-test-variant="treatment" data-feature-flag-bucket="83"><h1>Alice private dashboard</h1></body>`},
		{"single-quoted and unquoted spellings",
			`<body><div data-ab-test-variant='control' data-feature-flag-bucket=17>Alice private page</div></body>`,
			`<body><div data-ab-test-variant="treatment" data-feature-flag-bucket="83">Alice private page</div></body>`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileHTML, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(ProfileHTML, tc.a),
				NormalizeBodyAs(ProfileHTML, tc.b))
		}
	}

	different := []struct{ name, a, b string }{
		// Private control: A/B rotation must not merge a
		// different balance.
		{"data-ab attr beside different balance",
			`<body data-ab-test-variant="control" data-feature-flag-bucket="17"><p>Alice balance: 1250 credits</p></body>`,
			`<body data-ab-test-variant="treatment" data-feature-flag-bucket="83"><p>Alice balance: 9750 credits</p></body>`},
		{"look-alike owner attributes are content",
			`<body data-ab-test-owner="alice" data-feature-flag-owner="alice"><p>Private page</p></body>`,
			`<body data-ab-test-owner="bob" data-feature-flag-owner="bob"><p>Private page</p></body>`},
		{"absent A/B attr vs present",
			`<body><h1>Alice private dashboard</h1></body>`,
			`<body data-ab-test-variant="control"><h1>Alice private dashboard</h1></body>`},
		{"empty A/B attr vs present",
			`<body data-ab-test-variant=""><h1>Alice private dashboard</h1></body>`,
			`<body data-ab-test-variant="control"><h1>Alice private dashboard</h1></body>`},
		{"canary in A/B attr is never masked",
			`<body data-ab-test-variant="b0la-canary-` + strings.Repeat("a", 32) + `"><p>Private page</p></body>`,
			`<body data-ab-test-variant="b0la-canary-` + strings.Repeat("b", 32) + `"><p>Private page</p></body>`},
	}
	for _, tc := range different {
		if DiffAs(ProfileHTML, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileHTML, tc.a))
		}
	}
}
