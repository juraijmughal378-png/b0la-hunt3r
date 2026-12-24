package differ

import "testing"

// Analytics measurement IDs (2026-12-24, Lane Y): GA4
// G-XXXXXXXXXX, GTM-XXXXXXX, legacy UA-12345678-1 — the
// last Week 5 open item ("site identity, left as content").
//
// Verdict: KEEP as content in every profile. No mask.
//
// Adversarial reasoning, contrasted with the classes that
// do mask (request IDs, ETags, cursors, timestamps):
//
//   - A measurement ID does not rotate per fetch. It is a
//     site-level constant: two fetches of the same object
//     on the same site, as any identity, carry the SAME
//     G-/GTM-/UA- id. Masking therefore buys almost no
//     false-positive reduction — the held-out noise classes
//     all rotate between identical fetches; this one does
//     not. A differing ID means the responses came from
//     different site/tenant configurations, which is a
//     real difference, not noise.
//   - It is tenant-identity signal. Multi-tenant and
//     white-label/agency setups serve a per-tenant
//     analytics property: a victim-tenant page carrying
//     the victim's G-/GTM- id, fetched as the attacker,
//     is corroborating tenant-context evidence, and an
//     ID that changes with the object owner maps objects
//     to customers. That is the same keep class as
//     visitor_id and feature-flag bools (entitlement /
//     identity), not the rotation class.
//   - No name+shape rule separates the cases. The narrow
//     mask one would write — measurement_id/analytics_id/
//     gtm_id field holding a G-/GTM-/UA--shaped value —
//     masks exactly the tenant-identity case above; field
//     name and value shape carry no information about
//     whether the ID is a site constant or a tenant
//     property. Generic names are worse: tracking_id is
//     routinely a shipment/order ID, and G-+10-alnum /
//     GTM-+7-alnum shapes collide with SKU/ticket IDs, so
//     value-shape masking in text/prose is unsafe outright.
//   - No proof-grade precedent: soft200's volatileKeys
//     (the precedent that justified the ETag profile mask)
//     does not include any analytics/measurement key.
//
// One pre-existing surface already collapses the ID and is
// pinned below so it is not widened by accident: an
// ad/analytics-network URL in an HTML src/href/action
// attribute (googletagmanager.com/gtag/js?id=G-…) masks as
// an ad-network URL. That is the ad-URL class, not an
// analytics-ID class — the same ID inline
// (gtag('config', 'G-…')), in a data attribute, in JSON
// (including a gtag URL string), form, XML or text stays
// content. If a future lane wants the inline form masked,
// it must answer the tenant-identity argument above, not
// just cite the URL mask.

func TestAnalyticsIDs20261224JSONKept(t *testing.T) {
	different := []struct{ name, a, b string }{
		// The tenant case: identical private body, only
		// the analytics property differs. This is the
		// signal the keep verdict protects.
		{"measurement_id differs beside identical body",
			`{"id":42,"owner":"alice","balance":1250,"measurement_id":"G-ABC1234567"}`,
			`{"id":42,"owner":"alice","balance":1250,"measurement_id":"G-XYZ9876543"}`},
		{"measurementId camelCase",
			`{"owner":"alice","measurementId":"G-ABC1234567"}`,
			`{"owner":"alice","measurementId":"G-XYZ9876543"}`},
		{"analytics_id",
			`{"owner":"alice","analytics_id":"G-ABC1234567"}`,
			`{"owner":"alice","analytics_id":"G-XYZ9876543"}`},
		{"ga_id",
			`{"owner":"alice","ga_id":"G-ABC1234567"}`,
			`{"owner":"alice","ga_id":"G-XYZ9876543"}`},
		{"gtm_id container differs",
			`{"owner":"alice","gtm_id":"GTM-ABC1234"}`,
			`{"owner":"alice","gtm_id":"GTM-XYZ9876"}`},
		{"legacy UA tracking_id",
			`{"owner":"alice","tracking_id":"UA-12345678-1"}`,
			`{"owner":"alice","tracking_id":"UA-87654321-2"}`},
		{"google ads AW id",
			`{"owner":"alice","ads_id":"AW-123456789"}`,
			`{"owner":"alice","ads_id":"AW-987654321"}`},
		{"nested analytics config",
			`{"owner":"alice","analytics":{"measurement_id":"G-ABC1234567","enabled":true}}`,
			`{"owner":"alice","analytics":{"measurement_id":"G-XYZ9876543","enabled":true}}`},
		{"gtag URL as JSON string",
			`{"owner":"alice","gtag_url":"https://www.googletagmanager.com/gtag/js?id=G-ABC1234567"}`,
			`{"owner":"alice","gtag_url":"https://www.googletagmanager.com/gtag/js?id=G-XYZ9876543"}`},
		// Shape alone is never the classifier: the same
		// value under a content field is content.
		{"G-shaped value under title",
			`{"owner":"alice","title":"G-ABC1234567"}`,
			`{"owner":"alice","title":"G-XYZ9876543"}`},
		{"GTM-shaped value under owner",
			`{"owner":"GTM-ABC1234","balance":1250}`,
			`{"owner":"GTM-XYZ9876","balance":1250}`},
		// State, not rotation: absent/null/empty/bool
		// never equal a present ID.
		{"absent vs present",
			`{"owner":"alice"}`,
			`{"owner":"alice","measurement_id":"G-ABC1234567"}`},
		{"null vs present",
			`{"owner":"alice","measurement_id":null}`,
			`{"owner":"alice","measurement_id":"G-ABC1234567"}`},
		{"empty vs present",
			`{"owner":"alice","measurement_id":""}`,
			`{"owner":"alice","measurement_id":"G-ABC1234567"}`},
		{"enabled bool beside same ID still differs",
			`{"owner":"alice","analytics":{"measurement_id":"G-ABC1234567","enabled":true}}`,
			`{"owner":"alice","analytics":{"measurement_id":"G-ABC1234567","enabled":false}}`},
	}
	for _, tc := range different {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(ProfileJSON, tc.a))
		}
		if DiffAs(ProfileAuto, tc.a, tc.b).Equal {
			t.Errorf("%s: ProfileAuto want different", tc.name)
		}
	}

	// Sanity: the same ID on the same body is equal —
	// keep costs nothing when the site constant matches,
	// which is the normal same-site case.
	same := `{"id":42,"owner":"alice","balance":1250,"measurement_id":"G-ABC1234567","gtm_id":"GTM-ABC1234"}`
	if !DiffAs(ProfileJSON, same, same).Equal {
		t.Errorf("identical body with analytics IDs: want equal, got %s",
			NormalizeBodyAs(ProfileJSON, same))
	}
}

func TestAnalyticsIDs20261224HTMLTextFormXMLKept(t *testing.T) {
	different := []struct {
		name string
		p    Profile
		a, b string
	}{
		{"html inline gtag config", ProfileHTML,
			`<body><script>gtag('config', 'G-ABC1234567');</script>Alice 1250</body>`,
			`<body><script>gtag('config', 'G-XYZ9876543');</script>Alice 1250</body>`},
		{"html inline GTM id variable", ProfileHTML,
			`<body><script>var gtmId = 'GTM-ABC1234';</script>Alice</body>`,
			`<body><script>var gtmId = 'GTM-XYZ9876';</script>Alice</body>`},
		{"html data-measurement-id attribute", ProfileHTML,
			`<body data-measurement-id="G-ABC1234567">Alice</body>`,
			`<body data-measurement-id="G-XYZ9876543">Alice</body>`},
		{"html inline UA id", ProfileHTML,
			`<body><script>ga('create', 'UA-12345678-1', 'auto');</script>Alice</body>`,
			`<body><script>ga('create', 'UA-87654321-2', 'auto');</script>Alice</body>`},
		{"text assignment", ProfileText,
			"owner alice measurement_id=G-ABC1234567 balance 1250",
			"owner alice measurement_id=G-XYZ9876543 balance 1250"},
		{"text prose property id", ProfileText,
			"Alice property G-ABC1234567 balance 1250",
			"Alice property G-XYZ9876543 balance 1250"},
		{"form field", ProfileForm,
			"owner=alice&measurement_id=G-ABC1234567",
			"owner=alice&measurement_id=G-XYZ9876543"},
		{"form gtm field", ProfileForm,
			"owner=alice&gtm_id=GTM-ABC1234",
			"owner=alice&gtm_id=GTM-XYZ9876"},
		{"xml leaf", ProfileXML,
			`<root><owner>alice</owner><measurement_id>G-ABC1234567</measurement_id></root>`,
			`<root><owner>alice</owner><measurement_id>G-XYZ9876543</measurement_id></root>`},
		{"xml attribute", ProfileXML,
			`<root measurement-id="G-ABC1234567"><owner>alice</owner></root>`,
			`<root measurement-id="G-XYZ9876543"><owner>alice</owner></root>`},
	}
	for _, tc := range different {
		if DiffAs(tc.p, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(tc.p, tc.a))
		}
	}
}

func TestAnalyticsIDs20261224AdNetworkURLAlreadyMasked(t *testing.T) {
	// Pre-existing ad-network URL mask (profile.go): a
	// googletagmanager.com URL in src/href collapses
	// wholesale, ID included. Pinned as-is; this lane
	// deliberately does not extend it to inline IDs.
	equal := []struct{ name, a, b string }{
		{"gtag script src",
			`<html><head><script src="https://www.googletagmanager.com/gtag/js?id=G-ABC1234567"></script></head><body>Alice 1250</body></html>`,
			`<html><head><script src="https://www.googletagmanager.com/gtag/js?id=G-XYZ9876543"></script></head><body>Alice 1250</body></html>`},
		{"gtm noscript iframe src",
			`<body><noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-ABC1234"></iframe></noscript>Alice</body>`,
			`<body><noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-XYZ9876"></iframe></noscript>Alice</body>`},
	}
	for _, tc := range equal {
		if !DiffAs(ProfileHTML, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal (ad-network URL mask), got %s vs %s",
				tc.name,
				NormalizeBodyAs(ProfileHTML, tc.a),
				NormalizeBodyAs(ProfileHTML, tc.b))
		}
	}
	// But the mask is the URL, not the page: private
	// content beside the rotating tag URL still differs.
	if DiffAs(ProfileHTML,
		`<body><script src="https://www.googletagmanager.com/gtag/js?id=G-ABC1234567"></script>Alice 1250</body>`,
		`<body><script src="https://www.googletagmanager.com/gtag/js?id=G-XYZ9876543"></script>Bob 9750</body>`).Equal {
		t.Errorf("owner/balance beside gtag URL rotation: want different")
	}
}
