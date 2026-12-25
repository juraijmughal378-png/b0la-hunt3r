package differcorpus

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Held-out-style pairs (2026-12-25, Lane C): vendor request
// IDs, seconds timings, captcha response tokens, JSON-string
// URL parameters and Server-Timing/cache-status text rotate
// between fetches of one object; private controls rotate the
// same noise while owner/balance/schedule/content-compound
// fields change, and must stay different. Every pair was
// probed before the fix: dynamic pairs compared different,
// private pairs compared equal.

func heldoutPairs20261225() []Pair {
	return []Pair{
		dyn("heldout25-json-vendor-request-ids", differ.ProfileJSON, ctJSON,
			`{"id":9101,"owner":"alice","x-amz-id-2":"aaa111","x-azure-ref":"aaa","sentry-trace":"aaa111-bbb222-1","apigw-requestid":"aaa"}`,
			`{"id":9101,"owner":"alice","x-amz-id-2":"bbb222","x-azure-ref":"bbb","sentry-trace":"ccc333-ddd444-1","apigw-requestid":"bbb"}`,
			"S3/Azure/Sentry/API-Gateway per-request IDs rotate"),
		dyn("heldout25-json-seconds-timings-captcha", differ.ProfileJSON, ctJSON,
			`{"id":9102,"owner":"alice","duration_seconds":0.42,"total_time_ms":42,"query_duration":42,"cf-turnstile-response":"tok-aaa"}`,
			`{"id":9102,"owner":"alice","duration_seconds":1.87,"total_time_ms":187,"query_duration":187,"cf-turnstile-response":"tok-bbb"}`,
			"seconds/time-ms timings and captcha response token rotate"),
		dyn("heldout25-json-string-url-params", differ.ProfileJSON, ctJSON,
			`{"id":9103,"owner":"alice","next":"/items?cursor=Y3Vyc29yOjEwMA","href":"/items?id=9103&utm_source=news&ts=1766570100"}`,
			`{"id":9103,"owner":"alice","next":"/items?cursor=Y3Vyc29yOjIwMA","href":"/items?id=9103&utm_source=search&ts=1766573700"}`,
			"cursor/utm/cache-buster parameters inside JSON string URLs rotate"),
		dyn("heldout25-html-captcha-data-clock", differ.ProfileHTML, ctHTML,
			`<body data-timestamp="1766570100"><h1>Alice private page</h1><textarea name="h-captcha-response">tok-aaa</textarea></body>`,
			`<body data-timestamp="1766573700"><h1>Alice private page</h1><textarea name="h-captcha-response">tok-bbb</textarea></body>`,
			"numeric data-timestamp and captcha textarea token rotate"),
		dyn("heldout25-form-captcha-vendor-id", differ.ProfileForm, ctForm,
			`id=9105&owner=alice&g-recaptcha-response=tok-aaa&sentry-trace=aaa111`,
			`id=9105&owner=alice&g-recaptcha-response=tok-bbb&sentry-trace=bbb222`,
			"captcha response and vendor trace ID rotate in form fields"),
		dyn("heldout25-text-server-timing-cache", differ.ProfileText, ctText,
			"Alice private receipt Server-Timing: db;dur=53.2, app;dur=47.2 X-Cache: HIT",
			"Alice private receipt Server-Timing: db;dur=91.7, app;dur=12.9 X-Cache: MISS",
			"Server-Timing durations and cache-status enum rotate"),

		priv("heldout25-json-priv-content-compounds", differ.ProfileJSON, ctJSON,
			`{"id":9201,"owner":"alice","token_balance":1250,"secret_recipe":"alice family stew","sentry-trace":"aaa111"}`,
			`{"id":9201,"owner":"alice","token_balance":9750,"secret_recipe":"bob family stew","sentry-trace":"bbb222"}`,
			"token balance and secret recipe differ under vendor-ID rotation"),
		priv("heldout25-json-priv-schedule-and-notes", differ.ProfileJSON, ctJSON,
			`{"id":9202,"owner":"alice","starts_at":"2026-12-25T10:00:00Z","password_notes":"alice hint diary","duration_seconds":0.42}`,
			`{"id":9202,"owner":"alice","starts_at":"2026-12-26T15:30:00Z","password_notes":"bob hint diary","duration_seconds":1.87}`,
			"schedule time and password notes differ under timing rotation"),
		priv("heldout25-json-priv-owner-hex-balance-epoch", differ.ProfileJSON, ctJSON,
			`{"id":9203,"owner":"0123456789abcdef0123456789abcdef","balance":"1766570100","x-azure-ref":"aaa"}`,
			`{"id":9203,"owner":"fedcba9876543210fedcba9876543210","balance":"1766573700","x-azure-ref":"bbb"}`,
			"hex owner and epoch-shaped balance differ under vendor-ID rotation"),
		priv("heldout25-html-priv-ad-rent-captcha-noise", differ.ProfileHTML, ctHTML,
			`<body><div class="ad-slot">Alice rent due Friday</div><input type="hidden" name="g-recaptcha-response" value="tok-aaa"></body>`,
			`<body><div class="ad-slot">Bob rent due Friday</div><input type="hidden" name="g-recaptcha-response" value="tok-bbb"></body>`,
			"private rent prose inside an ad slot differs under captcha rotation"),
		priv("heldout25-form-priv-meet-at-prose", differ.ProfileForm, ctForm,
			`id=9205&meet_at=alice+home+street&g-recaptcha-response=tok-aaa`,
			`id=9205&meet_at=bob+office+tower&g-recaptcha-response=tok-bbb`,
			"meet_at prose differs under captcha rotation"),
		priv("heldout25-text-priv-appointment-recency", differ.ProfileText, ctText,
			"Alice private appointment at 2026-12-25T10:00:00Z, diagnosed 5 days ago, Server-Timing: db;dur=53.2",
			"Alice private appointment at 2026-12-26T15:30:00Z, diagnosed 500 days ago, Server-Timing: db;dur=91.7",
			"appointment time and record recency differ under Server-Timing rotation"),
	}
}

func TestHeldout20261225Pairs(t *testing.T) {
	pairs := heldoutPairs20261225()
	if err := Validate(pairs); err != nil {
		t.Fatalf("Validate(heldout25): %v", err)
	}
	builtIn := map[string]bool{}
	for _, pair := range Corpus() {
		builtIn[pair.ID] = true
	}
	for _, pair := range pairs {
		if builtIn[pair.ID] {
			t.Errorf("%s collides with a built-in corpus ID", pair.ID)
		}
	}
	report := Score(pairs)
	t.Log("\n" + report.Summary())
	if report.Failed != 0 {
		t.Fatalf("held-out 2026-12-25 failures:\n%s", report.Summary())
	}
	if report.FalseEqual != 0 || report.FalseDifferent != 0 {
		t.Errorf("false-equal %d false-different %d, want 0/0",
			report.FalseEqual, report.FalseDifferent)
	}
}
