package differcorpus

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Held-out-style pairs (2026-12-24, Lane G): body shapes a real
// app rotates between two fetches of the same object — request
// IDs in vendor spellings, timestamps in odd formats, framework
// CSRF field names, A/B buckets, ad slots, pagination cursors,
// ETags, feature flags — written against the profile API as it
// stands, not tuned to it. Dynamic-only pairs must compare
// equal; private-difference controls rotate the same noise (or
// hold a cursor/ETag/flag identical) while owner/email/balance/
// title changes, and must stay different. Pairs the profiles
// cannot handle are not weakened to fit: they are left out and
// reported as FP/FN gaps instead.

func heldoutPairs20261224() []Pair {
	return []Pair{
		// --- JSON: dynamic-only ---
		dyn("heldout-json-vendor-request-ids", differ.ProfileJSON, ctJSON,
			`{"id":8101,"owner":"alice","title":"alice rent ledger","x-request-id":"req-aaa-1","upstream_request_id":"up-aaa","traceparent":"00-aaaa1111bbbb2222cccc3333dddd4444-eeee5555ffff6666-01","b3":"aaaa1111bbbb2222-cccc3333dddd4444-1"}`,
			`{"id":8101,"owner":"alice","title":"alice rent ledger","x-request-id":"req-bbb-2","upstream_request_id":"up-bbb","traceparent":"00-1111aaaa2222bbbb3333cccc4444dddd-5555eeee6666ffff-01","b3":"1111aaaa2222bbbb-3333cccc4444dddd-1"}`,
			"vendor request-ID spellings, traceparent and b3 rotate per fetch"),
		dyn("heldout-json-odd-timestamps-keyed", differ.ProfileJSON, ctJSON,
			`{"id":8102,"owner":"alice","fetched_at":"2026-12-24 10:15:00 +05:00","generated_at":1766570100123,"served_at":"Thu, 24 Dec 2026 05:15:00 GMT","date":"Thu, 24 Dec 2026 05:15:00 GMT","expires":"1766573700"}`,
			`{"id":8102,"owner":"alice","fetched_at":"2026-12-24 10:22:41 +05:00","generated_at":1766570561987,"served_at":"Thu, 24 Dec 2026 05:22:41 GMT","date":"Thu, 24 Dec 2026 05:22:41 GMT","expires":"1766574161"}`,
			"space-separated offset, epoch-ms number, HTTP-date and epoch-string timestamps rotate"),
		dyn("heldout-json-framework-csrf-names", differ.ProfileJSON, ctJSON,
			`{"id":8103,"owner":"alice","_csrf":"tok-aaa","authenticity_token":"tok-aaa","xsrfToken":"tok-aaa","csrfmiddlewaretoken":"tok-aaa","__RequestVerificationToken":"tok-aaa"}`,
			`{"id":8103,"owner":"alice","_csrf":"tok-bbb","authenticity_token":"tok-bbb","xsrfToken":"tok-bbb","csrfmiddlewaretoken":"tok-bbb","__RequestVerificationToken":"tok-bbb"}`,
			"Express/Rails/Angular/Django/ASP.NET CSRF field names rotate per session"),
		dyn("heldout-json-ab-spellings", differ.ProfileJSON, ctJSON,
			`{"id":8104,"title":"alice diary","split_test_group":"a","multivariate_variant":"v1","experiment_assignment":"control","hash_bucket":12,"ab":{"variant":"control","bucket":4}}`,
			`{"id":8104,"title":"alice diary","split_test_group":"b","multivariate_variant":"v2","experiment_assignment":"treatment","hash_bucket":77,"ab":{"variant":"treatment","bucket":61}}`,
			"split-test/multivariate/experiment assignment spellings rotate per identity"),
		dyn("heldout-json-ad-spellings", differ.ProfileJSON, ctJSON,
			`{"id":8105,"owner":"alice","ad_unit":{"creative":"Trail shoes","size":"300x250"},"adSlot":"slot-aaa","promoted_content":{"headline":"Cheap flights"},"advert":{"creative":"Shoes"}}`,
			`{"id":8105,"owner":"alice","ad_unit":{"creative":"City bikes","size":"728x90"},"adSlot":"slot-bbb","promoted_content":{"headline":"Hotel deals"},"advert":{"creative":"Cars"}}`,
			"ad_unit/adSlot/promoted_content/advert containers rotate creatives"),
		dyn("heldout-json-feature-flag-bucket-nested", differ.ProfileJSON, ctJSON,
			`{"id":8106,"owner":"alice","feature_flag":{"bucket":17},"feature_flags":{"variant":"control"}}`,
			`{"id":8106,"owner":"alice","feature_flag":{"bucket":83},"feature_flags":{"variant":"treatment"}}`,
			"bucket/variant children of a feature-flag object rotate"),
		dyn("heldout-json-hex-cursor-and-counters", differ.ProfileJSON, ctJSON,
			`{"id":8107,"owner":"alice","items":[{"sku":"pen"}],"next_cursor":"0123456789abcdef0123456789abcdef","view_count":104,"like_count":9}`,
			`{"id":8107,"owner":"alice","items":[{"sku":"pen"}],"next_cursor":"fedcba9876543210fedcba9876543210","view_count":131,"like_count":11}`,
			"hex-shaped pagination cursor and view/like counters rotate"),
		dyn("heldout-json-signed-download-url", differ.ProfileJSON, ctJSON,
			`{"id":8108,"owner":"alice","download_url":"https://example.invalid/files/8108?expires=1766573700&signature=sig-aaa-111"}`,
			`{"id":8108,"owner":"alice","download_url":"https://example.invalid/files/8108?expires=1766577300&signature=sig-bbb-222"}`,
			"signed-URL expiry epoch and signature rotate per fetch"),
		dyn("heldout-json-uuid-request-ids-nested-items", differ.ProfileJSON, ctJSON,
			`{"id":8109,"owner":"alice","request_id":"3f6b8f2e-1234-4a5b-9c8d-0123456789ab","items":[{"sku":"pen","request_id":"req-aaa","ad":{"creative":"Shoes"},"fetched_at":"2026-12-24T10:15:00.123+05:00"}]}`,
			`{"id":8109,"owner":"alice","request_id":"9c8d7e6f-5678-4b3a-a2b1-fedcba987654","items":[{"sku":"pen","request_id":"req-bbb","ad":{"creative":"Hats"},"fetched_at":"2026-12-24T10:22:41.987+05:00"}]}`,
			"UUID request ID and per-item request/ad/timestamp noise rotate"),

		// --- JSON: private difference ---
		priv("heldout-json-priv-owner-under-ab-noise", differ.ProfileJSON, ctJSON,
			`{"id":8201,"owner":"alice","email":"alice@example.invalid","ab_test_variant":"control","request_id":"req-aaa","etag":"W/\"same-1\""}`,
			`{"id":8201,"owner":"bob","email":"bob@example.invalid","ab_test_variant":"treatment","request_id":"req-bbb","etag":"W/\"same-1\""}`,
			"owner/email differ under A/B and request-ID rotation; identical ETag must not merge them"),
		priv("heldout-json-priv-balance-under-csrf-ad-noise", differ.ProfileJSON, ctJSON,
			`{"id":8202,"owner":"alice","balance":1250,"csrfmiddlewaretoken":"tok-aaa","ad_unit":{"creative":"Shoes"},"next_cursor":"0123456789abcdef0123456789abcdef"}`,
			`{"id":8202,"owner":"alice","balance":9750,"csrfmiddlewaretoken":"tok-bbb","ad_unit":{"creative":"Cars"},"next_cursor":"0123456789abcdef0123456789abcdef"}`,
			"balance differs under CSRF/ad rotation; identical cursor must not merge them"),
		priv("heldout-json-priv-title-under-timestamp-noise", differ.ProfileJSON, ctJSON,
			`{"id":8203,"owner":"alice","title":"alice medical diary","fetched_at":"2026-12-24 10:15:00 +05:00","feature_flag_bucket":17}`,
			`{"id":8203,"owner":"alice","title":"bob medical diary","fetched_at":"2026-12-24 10:22:41 +05:00","feature_flag_bucket":83}`,
			"private title differs under timestamp and flag-bucket rotation"),
		priv("heldout-json-priv-experiment-owner", differ.ProfileJSON, ctJSON,
			`{"id":8204,"experiment":{"owner":"alice","variant":"control","bucket":5}}`,
			`{"id":8204,"experiment":{"owner":"bob","variant":"treatment","bucket":64}}`,
			"an owner inside an experiment object is identity, only the assignment rotates"),

		// --- HTML: dynamic-only ---
		dyn("heldout-html-framework-csrf-inputs", differ.ProfileHTML, ctHTML,
			`<body><h1>Alice private dashboard</h1><form><input type="hidden" name="authenticity_token" value="tok-aaa"><input type="hidden" name="csrfmiddlewaretoken" value="tok-aaa"><input type="hidden" name="__RequestVerificationToken" value="tok-aaa"></form></body>`,
			`<body><h1>Alice private dashboard</h1><form><input type="hidden" name="authenticity_token" value="tok-bbb"><input type="hidden" name="csrfmiddlewaretoken" value="tok-bbb"><input type="hidden" name="__RequestVerificationToken" value="tok-bbb"></form></body>`,
			"Rails/Django/ASP.NET hidden CSRF inputs rotate per session"),
		dyn("heldout-html-meta-csrf-and-data-request-id", differ.ProfileHTML, ctHTML,
			`<head><meta name="csrf-token" content="tok-aaa"></head><body data-request-id="req-aaa"><h1>Alice private dashboard</h1><!-- trace-id: trace-aaa --></body>`,
			`<head><meta name="csrf-token" content="tok-bbb"></head><body data-request-id="req-bbb"><h1>Alice private dashboard</h1><!-- trace-id: trace-bbb --></body>`,
			"meta CSRF token, data-request-id and trace comment rotate"),
		dyn("heldout-html-ad-slot-spellings", differ.ProfileHTML, ctHTML,
			`<body><p>Alice private reading list</p><div class="advertisement-slot">Trail shoes</div><section id="sponsored-content-2">Cheap flights</section><aside class="promoted-content">Hotel deals</aside></body>`,
			`<body><p>Alice private reading list</p><div class="advertisement-slot">City bikes</div><section id="sponsored-content-2">Train tickets</section><aside class="promoted-content">Car hire</aside></body>`,
			"advertisement-slot/sponsored-content/promoted-content elements rotate"),
		dyn("heldout-html-ad-network-scripts", differ.ProfileHTML, ctHTML,
			`<body>Alice private page<script src="https://www.googletagmanager.com/gtm.js?id=GTM-AAA111"></script><script src="https://googleads.g.doubleclick.net/pagead/ads?client=ca-pub-111"></script></body>`,
			`<body>Alice private page<script src="https://www.googletagmanager.com/gtm.js?id=GTM-BBB222"></script><script src="https://googleads.g.doubleclick.net/pagead/ads?client=ca-pub-222"></script></body>`,
			"tag-manager and ad-network script URLs rotate IDs"),
		dyn("heldout-html-time-element-relative", differ.ProfileHTML, ctHTML,
			`<body><p>Alice private note <time datetime="2026-12-24T10:15:00+05:00">5 minutes ago</time></p></body>`,
			`<body><p>Alice private note <time datetime="2026-12-24T10:22:41+05:00">12 minutes ago</time></p></body>`,
			"time-element datetime and relative label rotate"),
		dyn("heldout-html-asset-and-cachebuster", differ.ProfileHTML, ctHTML,
			`<head><link href="/static/site.css?v=111"><script src="/static/app.js?cb=aaa111"></script></head><body>Alice private page</body>`,
			`<head><link href="/static/site.css?v=222"><script src="/static/app.js?cb=bbb222"></script></head><body>Alice private page</body>`,
			"asset version and cache-buster parameters rotate"),

		// --- HTML: private difference ---
		priv("heldout-html-priv-owner-under-csrf-ad-noise", differ.ProfileHTML, ctHTML,
			`<body><h1>Alice private dashboard</h1><input type="hidden" name="csrfmiddlewaretoken" value="tok-aaa"><div class="advertisement-slot">Shoes</div></body>`,
			`<body><h1>Bob private dashboard</h1><input type="hidden" name="csrfmiddlewaretoken" value="tok-bbb"><div class="advertisement-slot">Cars</div></body>`,
			"owner heading differs under CSRF and ad rotation"),
		priv("heldout-html-priv-balance-same-etag-cursor", differ.ProfileHTML, ctHTML,
			`<head><meta name="etag" content="W/&quot;same-1&quot;"></head><body><p>Alice balance: 1250 credits</p><a rel="next" href="/items?cursor=Y3Vyc29yOjEwMA">Next</a></body>`,
			`<head><meta name="etag" content="W/&quot;same-1&quot;"></head><body><p>Alice balance: 9750 credits</p><a rel="next" href="/items?cursor=Y3Vyc29yOjEwMA">Next</a></body>`,
			"balance differs while ETag and cursor are identical"),
		priv("heldout-html-priv-email-under-request-noise", differ.ProfileHTML, ctHTML,
			`<body data-request-id="req-aaa"><p>alice@example.invalid private inbox</p><p>posted 3 minutes ago</p></body>`,
			`<body data-request-id="req-bbb"><p>bob@example.invalid private inbox</p><p>posted 9 minutes ago</p></body>`,
			"email differs under request-ID and relative-time rotation"),

		// --- form: dynamic-only ---
		dyn("heldout-form-framework-csrf-names", differ.ProfileForm, ctForm,
			`id=8101&owner=alice&csrfmiddlewaretoken=tok-aaa&authenticity_token=tok-aaa&__RequestVerificationToken=tok-aaa&_csrf=tok-aaa`,
			`id=8101&owner=alice&csrfmiddlewaretoken=tok-bbb&authenticity_token=tok-bbb&__RequestVerificationToken=tok-bbb&_csrf=tok-bbb`,
			"Django/Rails/ASP.NET/Express CSRF field names rotate"),
		dyn("heldout-form-request-tracking-spellings", differ.ProfileForm, ctForm,
			`id=8102&owner=alice&X-Request-Id=req-aaa&upstream_trace_id=trace-aaa&utm_medium=email&msclkid=ms-aaa`,
			`id=8102&owner=alice&X-Request-Id=req-bbb&upstream_trace_id=trace-bbb&utm_medium=cpc&msclkid=ms-bbb`,
			"X-Request-Id, upstream trace ID and tracking fields rotate"),
		dyn("heldout-form-timestamp-spellings", differ.ProfileForm, ctForm,
			`id=8103&owner=alice&timestamp=1766570100&served_at=2026-12-24T10%3A15%3A00%2B05%3A00`,
			`id=8103&owner=alice&timestamp=1766570561&served_at=2026-12-24T10%3A22%3A41%2B05%3A00`,
			"epoch timestamp and ISO served_at fields rotate"),
		dyn("heldout-form-ad-spellings", differ.ProfileForm, ctForm,
			`id=8104&owner=alice&ad_slot=slot-aaa&sponsored_content=shoes-creative&advert=cars-creative`,
			`id=8104&owner=alice&ad_slot=slot-bbb&sponsored_content=bikes-creative&advert=hats-creative`,
			"ad_slot/sponsored_content/advert fields rotate"),

		// --- form: private difference ---
		priv("heldout-form-priv-owner-under-csrf-noise", differ.ProfileForm, ctForm,
			`id=8201&owner=alice&email=alice%40example.invalid&csrfmiddlewaretoken=tok-aaa&request_id=req-aaa`,
			`id=8201&owner=bob&email=bob%40example.invalid&csrfmiddlewaretoken=tok-bbb&request_id=req-bbb`,
			"owner/email differ under CSRF and request-ID rotation"),
		priv("heldout-form-priv-balance-same-cursor-etag", differ.ProfileForm, ctForm,
			`id=8202&owner=alice&balance=1250&next_cursor=Y3Vyc29yOjEwMA&etag=W%2F%22same-1%22&ad_slot=slot-aaa`,
			`id=8202&owner=alice&balance=9750&next_cursor=Y3Vyc29yOjEwMA&etag=W%2F%22same-1%22&ad_slot=slot-bbb`,
			"balance differs while cursor/ETag are identical and the ad slot rotates"),
		priv("heldout-form-priv-title-under-tracking-noise", differ.ProfileForm, ctForm,
			`id=8203&title=alice+medical+diary&utm_campaign=spring&timestamp=1766570100`,
			`id=8203&title=bob+medical+diary&utm_campaign=summer&timestamp=1766570561`,
			"private title differs under tracking and timestamp rotation"),

		// --- text: dynamic-only ---
		dyn("heldout-text-correlation-and-csrf-assignments", differ.ProfileText, ctText,
			"Alice private receipt, correlation-id: corr-aaa, x-request-id=req-aaa, csrf_token=tok-aaa, authenticity_token=tok-aaa",
			"Alice private receipt, correlation-id: corr-bbb, x-request-id=req-bbb, csrf_token=tok-bbb, authenticity_token=tok-bbb",
			"correlation/request ID and CSRF assignments rotate in prose"),
		dyn("heldout-text-iso-offset-and-http-date", differ.ProfileText, ctText,
			"Alice private note served 2026-12-24T10:15:00.123+05:00, Date: Thu, 24 Dec 2026 05:15:00 GMT",
			"Alice private note served 2026-12-24T10:22:41.987+05:00, Date: Thu, 24 Dec 2026 05:22:41 GMT",
			"ISO offset timestamp with fractional seconds and HTTP-date rotate"),
		dyn("heldout-text-cachebuster-spellings", differ.ProfileText, ctText,
			"Alice private export at https://example.invalid/export?ts=1766570100&rnd=aaa111&name=alice",
			"Alice private export at https://example.invalid/export?ts=1766570561&rnd=bbb222&name=alice",
			"ts/rnd cache-buster parameters rotate, other parameters stay"),
		dyn("heldout-text-duration-keywords", differ.ProfileText, ctText,
			"Alice private report rendered in 0.42 seconds, response time: 120ms, processed in 95ms",
			"Alice private report rendered in 1.87 seconds, response time: 640ms, processed in 410ms",
			"keyword-bound render/response/processing durations rotate"),

		// --- text: private difference ---
		priv("heldout-text-priv-owner-under-csrf-noise", differ.ProfileText, ctText,
			"Alice private receipt, csrf_token=tok-aaa, request_id=req-aaa, posted 3 minutes ago",
			"Bob private receipt, csrf_token=tok-bbb, request_id=req-bbb, posted 9 minutes ago",
			"owner differs under CSRF/request/relative-time rotation"),
		priv("heldout-text-priv-balance-same-etag-cursor", differ.ProfileText, ctText,
			"Alice private balance is 1250 credits, etag: W/\"same-1\", next_cursor=Y3Vyc29yOjEwMA",
			"Alice private balance is 9750 credits, etag: W/\"same-1\", next_cursor=Y3Vyc29yOjEwMA",
			"balance differs while ETag and cursor are identical"),
		priv("heldout-text-priv-email-under-timestamp-noise", differ.ProfileText, ctText,
			"alice@example.invalid private inbox, served 2026-12-24T10:15:00+05:00, generated in 12ms",
			"bob@example.invalid private inbox, served 2026-12-24T10:22:41+05:00, generated in 87ms",
			"email differs under timestamp and duration rotation"),

		// --- extra controls ---
		dyn("heldout-json-graphql-page-info-hex-cursor", differ.ProfileJSON, ctJSON,
			`{"id":8117,"owner":"alice","page_info":{"has_next_page":true,"end_cursor":"0123456789abcdef0123456789abcdef"},"feature_flag_assignment":"on"}`,
			`{"id":8117,"owner":"alice","page_info":{"has_next_page":true,"end_cursor":"fedcba9876543210fedcba9876543210"},"feature_flag_assignment":"off"}`,
			"GraphQL end_cursor (hex-shaped) and feature-flag assignment rotate"),
		dyn("heldout-form-viewstate-eventvalidation", differ.ProfileForm, ctForm,
			`id=8108&owner=alice&__VIEWSTATE=vs-aaa-111&__EVENTVALIDATION=ev-aaa-111`,
			`id=8108&owner=alice&__VIEWSTATE=vs-bbb-222&__EVENTVALIDATION=ev-bbb-222`,
			"ASP.NET viewstate/event-validation fields rotate per postback"),
		dyn("heldout-text-viewstate-assignment", differ.ProfileText, ctText,
			"Alice private form __VIEWSTATE=vs-aaa-111 request_id=req-aaa",
			"Alice private form __VIEWSTATE=vs-bbb-222 request_id=req-bbb",
			"viewstate assignment rotates in prose"),
		priv("heldout-json-priv-email-same-flag-bucket", differ.ProfileJSON, ctJSON,
			`{"id":8206,"email":"alice@example.invalid","feature_flag_bucket":17,"request_id":"req-aaa"}`,
			`{"id":8206,"email":"bob@example.invalid","feature_flag_bucket":17,"request_id":"req-bbb"}`,
			"email differs while the flag bucket is identical and the request ID rotates"),
		priv("heldout-html-priv-title-under-ad-csrf-noise", differ.ProfileHTML, ctHTML,
			`<body><h1>Alice medical diary</h1><input type="hidden" name="authenticity_token" value="tok-aaa"><aside class="promoted-content">Shoes</aside></body>`,
			`<body><h1>Bob medical diary</h1><input type="hidden" name="authenticity_token" value="tok-bbb"><aside class="promoted-content">Cars</aside></body>`,
			"private title differs under CSRF and promoted-content rotation"),
		priv("heldout-text-priv-title-under-adjacent-noise", differ.ProfileText, ctText,
			"Alice medical diary, traceparent=00-aaaa1111-bbbb2222-01, posted 2 minutes ago",
			"Bob medical diary, traceparent=00-cccc3333-dddd4444-01, posted 7 minutes ago",
			"private title differs under traceparent and relative-time rotation"),
	}
}

func TestHeldout20261224Pairs(t *testing.T) {
	pairs := heldoutPairs20261224()
	if err := Validate(pairs); err != nil {
		t.Fatalf("Validate(heldout): %v", err)
	}
	// Held-out IDs must not collide with the built-in corpus.
	builtIn := map[string]bool{}
	for _, pair := range Corpus() {
		builtIn[pair.ID] = true
	}
	perProfile := map[differ.Profile]map[string]int{}
	for _, pair := range pairs {
		if builtIn[pair.ID] {
			t.Errorf("%s collides with a built-in corpus ID", pair.ID)
		}
		if perProfile[pair.Profile] == nil {
			perProfile[pair.Profile] = map[string]int{}
		}
		perProfile[pair.Profile][pair.Kind]++
	}
	for _, profile := range []differ.Profile{
		differ.ProfileJSON, differ.ProfileHTML,
		differ.ProfileForm, differ.ProfileText,
	} {
		kinds := perProfile[profile]
		if kinds[KindDynamicOnly] == 0 || kinds[KindPrivateDifference] == 0 {
			t.Errorf("profile %s kinds = %v, want both kinds", profile, kinds)
		}
	}
	report := Score(pairs)
	t.Log("\n" + report.Summary())
	if report.Failed != 0 {
		t.Fatalf("held-out failures:\n%s", report.Summary())
	}
	if report.FalseEqual != 0 || report.FalseDifferent != 0 {
		t.Errorf("false-equal %d false-different %d, want 0/0",
			report.FalseEqual, report.FalseDifferent)
	}
}
