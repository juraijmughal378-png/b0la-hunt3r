package differ

import (
	"strings"
	"testing"
)

// Held-out probing (2026-12-25, Lane C). Every shape was
// probed before the fix: the "different" cases compared
// EQUAL (private content masked — the dangerous direction)
// and the "equal" cases compared different (rotating
// content unmasked). Private controls rotate the same
// noise beside a changed owner/balance, and look-alike
// names/values must stay content. Profile equality is
// triage only, never proof.

type heldoutCase20261225 struct {
	name    string
	profile Profile
	a, b    string
}

func runHeldout20261225(t *testing.T, equal, different []heldoutCase20261225) {
	t.Helper()
	for _, tc := range equal {
		if !DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: want equal, got %s vs %s", tc.name,
				NormalizeBodyAs(tc.profile, tc.a),
				NormalizeBodyAs(tc.profile, tc.b))
		}
	}
	for _, tc := range different {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: want different, both normalised to %s",
				tc.name, NormalizeBodyAs(tc.profile, tc.a))
		}
	}
}

// Volatile/secret/session labels masked any scalar: prose,
// security counters, schedule times and content compounds
// all merged. Bookkeeping shapes still mask.
func TestHeldout20261225LabelGuards(t *testing.T) {
	runHeldout20261225(t,
		[]heldoutCase20261225{
			{"bookkeeping at/count still rotate", ProfileJSON,
				`{"id":1,"owner":"alice","created_at":"2026-12-25T10:00:00Z","fetched_at":"2026-12-25 10:00:00 +05:00","view_count":104,"word_count":512}`,
				`{"id":1,"owner":"alice","created_at":"2026-12-25T10:05:00Z","fetched_at":"2026-12-25 10:05:00 +05:00","view_count":131,"word_count":498}`},
			{"display and relative at values rotate", ProfileJSON,
				`{"id":1,"owner":"alice","served_at":"Thu, 25 Dec 2026 05:00:00 GMT","seen_at":"2 minutes ago"}`,
				`{"id":1,"owner":"alice","served_at":"Thu, 25 Dec 2026 05:05:00 GMT","seen_at":"7 minutes ago"}`},
			{"real secret/session values still rotate", ProfileJSON,
				`{"id":1,"owner":"alice","password":"hunter2-aaa","csrf_token":"tok-aaa","token_balance_note":"x"}`,
				`{"id":1,"owner":"alice","password":"hunter2-bbb","csrf_token":"tok-bbb","token_balance_note":"x"}`},
		},
		[]heldoutCase20261225{
			{"meet_at prose is content", ProfileJSON,
				`{"id":1,"meet_at":"alice home street"}`,
				`{"id":1,"meet_at":"bob office tower"}`},
			{"word_count prose is content", ProfileJSON,
				`{"id":1,"word_count":"alice secret diary words"}`,
				`{"id":1,"word_count":"bob secret diary words"}`},
			{"failed_login_count is security state", ProfileJSON,
				`{"id":1,"failed_login_count":3,"request_id":"req-aaa"}`,
				`{"id":1,"failed_login_count":99,"request_id":"req-bbb"}`},
			{"otp attempt count is security state", ProfileJSON,
				`{"id":1,"otp_attempt_count":1}`,
				`{"id":1,"otp_attempt_count":5}`},
			{"starts_at schedule time is content", ProfileJSON,
				`{"id":1,"starts_at":"2026-12-25T10:00:00Z","request_id":"req-aaa"}`,
				`{"id":1,"starts_at":"2026-12-26T15:30:00Z","request_id":"req-bbb"}`},
			{"due_at schedule time is content", ProfileJSON,
				`{"id":1,"due_at":"2026-12-25T10:00:00Z"}`,
				`{"id":1,"due_at":"2026-12-26T15:30:00Z"}`},
			{"token_balance is money, not a token", ProfileJSON,
				`{"id":1,"token_balance":1250}`,
				`{"id":1,"token_balance":9750}`},
			{"secret_recipe is content", ProfileJSON,
				`{"id":1,"secret_recipe":"alice family stew"}`,
				`{"id":1,"secret_recipe":"bob family stew"}`},
			{"cookie flavour is content", ProfileJSON,
				`{"id":1,"cookie_flavor":"alice choc chip"}`,
				`{"id":1,"cookie_flavor":"bob choc chip"}`},
			{"pin_location is content", ProfileJSON,
				`{"id":1,"pin_location":"alice home"}`,
				`{"id":1,"pin_location":"bob home"}`},
			{"signature_dish is content", ProfileJSON,
				`{"id":1,"signature_dish":"alice stew"}`,
				`{"id":1,"signature_dish":"bob stew"}`},
			{"otp_attempts_remaining is state", ProfileJSON,
				`{"id":1,"otp_attempts_remaining":5}`,
				`{"id":1,"otp_attempts_remaining":1}`},
			{"password_notes is prose", ProfileJSON,
				`{"id":1,"password_notes":"alice hint diary"}`,
				`{"id":1,"password_notes":"bob hint diary"}`},
			{"csrf_notes is prose", ProfileJSON,
				`{"id":1,"csrf_notes":"alice private note"}`,
				`{"id":1,"csrf_notes":"bob private note"}`},
			{"nonce_notes is prose", ProfileJSON,
				`{"id":1,"nonce_notes":"alice private note"}`,
				`{"id":1,"nonce_notes":"bob private note"}`},
			{"hostname_notes is prose", ProfileJSON,
				`{"id":1,"hostname_notes":"alice private server"}`,
				`{"id":1,"hostname_notes":"bob private server"}`},
			{"utm_source_notes is prose", ProfileJSON,
				`{"id":1,"utm_source_notes":"alice private note"}`,
				`{"id":1,"utm_source_notes":"bob private note"}`},
			{"html password_notes input is content", ProfileHTML,
				`<body><input name="password_notes" value="alice hint diary"></body>`,
				`<body><input name="password_notes" value="bob hint diary"></body>`},
			{"html token_balance input is content", ProfileHTML,
				`<body><input name="token_balance" value="1250"></body>`,
				`<body><input name="token_balance" value="9750"></body>`},
			{"form meet_at prose is content", ProfileForm,
				`id=1&meet_at=alice+home+street`,
				`id=1&meet_at=bob+office+tower`},
		})
}

// Whole-value shape masking merged identity/money/schedule
// values; text/XML ISO masking merged appointment times.
func TestHeldout20261225ShapeGuards(t *testing.T) {
	runHeldout20261225(t,
		[]heldoutCase20261225{
			{"served ISO in text still rotates", ProfileText,
				"Alice private note served 2026-12-25T10:00:00Z today",
				"Alice private note served 2026-12-25T10:05:00Z today"},
			{"xml timestamp leaf still rotates", ProfileXML,
				`<root><timestamp>2026-12-25T10:00:00Z</timestamp><owner>alice</owner></root>`,
				`<root><timestamp>2026-12-25T10:05:00Z</timestamp><owner>alice</owner></root>`},
			{"hex under a hash-shaped name still rotates in text", ProfileText,
				"Alice private receipt ref 0123456789abcdef0123456789abcdef end",
				"Alice private receipt ref fedcba9876543210fedcba9876543210 end"},
		},
		[]heldoutCase20261225{
			{"appointment ISO is content", ProfileJSON,
				`{"id":1,"appointment":"2026-12-25T10:00:00Z"}`,
				`{"id":1,"appointment":"2026-12-26T15:30:00Z"}`},
			{"deadline ISO is content", ProfileJSON,
				`{"id":1,"deadline":"2026-12-25T10:00:00Z"}`,
				`{"id":1,"deadline":"2026-12-26T15:30:00Z"}`},
			{"hex owner is identity", ProfileJSON,
				`{"id":1,"owner":"0123456789abcdef0123456789abcdef"}`,
				`{"id":1,"owner":"fedcba9876543210fedcba9876543210"}`},
			{"epoch-shaped balance is money", ProfileJSON,
				`{"id":1,"balance":"1766570100"}`,
				`{"id":1,"balance":"1766573700"}`},
			{"epoch-shaped amount is money", ProfileJSON,
				`{"id":1,"amount":"1766570100"}`,
				`{"id":1,"amount":"1766573700"}`},
			{"text appointment ISO is content", ProfileText,
				"Alice private appointment at 2026-12-25T10:00:00Z clinic",
				"Alice private appointment at 2026-12-26T15:30:00Z clinic"},
			{"html appointment ISO is content", ProfileHTML,
				`<body><p>Alice appointment 2026-12-25T10:00:00Z</p></body>`,
				`<body><p>Alice appointment 2026-12-26T15:30:00Z</p></body>`},
			{"xml appointment ISO is content", ProfileXML,
				`<root><appointment>2026-12-25T10:00:00Z</appointment><owner>alice</owner></root>`,
				`<root><appointment>2026-12-26T15:30:00Z</appointment><owner>alice</owner></root>`},
			{"ad rent prose is private-shaped", ProfileHTML,
				`<body><div class="ad-slot">Alice rent due Friday</div></body>`,
				`<body><div class="ad-slot">Bob rent due Friday</div></body>`},
			{"ad diagnosis prose is private-shaped", ProfileHTML,
				`<body><div class="ad-slot">Alice diagnosis review Friday</div></body>`,
				`<body><div class="ad-slot">Bob diagnosis review Friday</div></body>`},
			{"cache-buster prose value is content", ProfileText,
				"Alice private link https://example.invalid/x?ts=alice-diary&id=1",
				"Alice private link https://example.invalid/x?ts=bob-diary&id=1"},
			{"cache-buster empty vs present differs", ProfileText,
				"Alice private link https://example.invalid/x?ts=&id=1",
				"Alice private link https://example.invalid/x?ts=1766570100&id=1"},
			{"record recency days ago is content", ProfileText,
				"Alice private note diagnosed 5 days ago at clinic",
				"Alice private note diagnosed 500 days ago at clinic"},
			{"record recency large minutes is content", ProfileText,
				"Alice private note diagnosed 5000 minutes ago at clinic",
				"Alice private note diagnosed 5 minutes ago at clinic"},
		})
}

// New rotating classes: vendor request IDs, seconds/time-ms
// timings, captcha response tokens, Server-Timing, cache
// status, Azure SAS expiry, JSON-string URL parameters and
// numeric data-clock attributes.
func TestHeldout20261225Dynamic(t *testing.T) {
	runHeldout20261225(t,
		[]heldoutCase20261225{
			{"vendor request IDs rotate", ProfileJSON,
				`{"id":1,"owner":"alice","x-amz-id-2":"aaa111","x-amz-cf-id":"aaa111","x-azure-ref":"aaa","sentry-trace":"aaa111-bbb222-1","x-cloud-trace-context":"aaa/111;o=1","apigw-requestid":"aaa","x-vercel-id":"iad1::aaa"}`,
				`{"id":1,"owner":"alice","x-amz-id-2":"bbb222","x-amz-cf-id":"bbb222","x-azure-ref":"bbb","sentry-trace":"ccc333-ddd444-1","x-cloud-trace-context":"bbb/222;o=1","apigw-requestid":"bbb","x-vercel-id":"fra1::bbb"}`},
			{"vendor request IDs rotate in text and form", ProfileText,
				"Alice private receipt sentry-trace: aaa111-bbb222-1, x-azure-ref=aaa",
				"Alice private receipt sentry-trace: ccc333-ddd444-1, x-azure-ref=bbb"},
			{"vendor request IDs rotate in form", ProfileForm,
				`id=1&owner=alice&sentry-trace=aaa111&x-amz-id-2=aaa`,
				`id=1&owner=alice&sentry-trace=bbb222&x-amz-id-2=bbb`},
			{"seconds and time-ms timings rotate", ProfileJSON,
				`{"id":1,"owner":"alice","duration_seconds":0.42,"elapsed_seconds":0.42,"latency_seconds":0.42,"total_time_ms":42,"db_time_ms":42,"query_duration":42,"x-timer":"S111,VS0,VE1"}`,
				`{"id":1,"owner":"alice","duration_seconds":1.87,"elapsed_seconds":1.87,"latency_seconds":1.87,"total_time_ms":187,"db_time_ms":187,"query_duration":187,"x-timer":"S222,VS0,VE9"}`},
			{"graphql tracing duration rotates", ProfileJSON,
				`{"id":1,"owner":"alice","extensions":{"tracing":{"duration":12345,"startTime":"2026-12-25T10:00:00Z"}}}`,
				`{"id":1,"owner":"alice","extensions":{"tracing":{"duration":98765,"startTime":"2026-12-25T10:05:00Z"}}}`},
			{"captcha response tokens rotate", ProfileJSON,
				`{"id":1,"owner":"alice","cf-turnstile-response":"tok-aaa","g-recaptcha-response":"tok-aaa"}`,
				`{"id":1,"owner":"alice","cf-turnstile-response":"tok-bbb","g-recaptcha-response":"tok-bbb"}`},
			{"captcha response rotates in form", ProfileForm,
				`id=1&owner=alice&g-recaptcha-response=tok-aaa`,
				`id=1&owner=alice&g-recaptcha-response=tok-bbb`},
			{"captcha textarea and hidden input rotate", ProfileHTML,
				`<body>Alice private page<textarea name="h-captcha-response">tok-aaa</textarea><input type="hidden" name="g-recaptcha-response" value="tok-aaa"></body>`,
				`<body>Alice private page<textarea name="h-captcha-response">tok-bbb</textarea><input type="hidden" name="g-recaptcha-response" value="tok-bbb"></body>`},
			{"server-timing dur rotates", ProfileText,
				"Alice private receipt Server-Timing: db;dur=53.2, app;dur=47.2",
				"Alice private receipt Server-Timing: db;dur=91.7, app;dur=12.9"},
			{"cache status enum rotates", ProfileText,
				"Alice private receipt X-Cache: HIT",
				"Alice private receipt X-Cache: MISS"},
			{"cf cache status enum rotates", ProfileText,
				"Alice private receipt CF-Cache-Status: DYNAMIC",
				"Alice private receipt CF-Cache-Status: HIT"},
			{"azure sas expiry rotates", ProfileText,
				"Alice private file https://example.invalid/f?sv=2024-01-01&se=2026-12-25T10%3A00%3A00Z&sp=r&sig=aaa111",
				"Alice private file https://example.invalid/f?sv=2024-01-01&se=2026-12-25T11%3A00%3A00Z&sp=r&sig=bbb222"},
			{"json string next href cursor rotates", ProfileJSON,
				`{"id":1,"owner":"alice","next":"/items?cursor=Y3Vyc29yOjEwMA"}`,
				`{"id":1,"owner":"alice","next":"/items?cursor=Y3Vyc29yOjIwMA"}`},
			{"json string href utm and cache-buster rotate", ProfileJSON,
				`{"id":1,"owner":"alice","href":"/items?id=1&utm_source=news&ts=1766570100"}`,
				`{"id":1,"owner":"alice","href":"/items?id=1&utm_source=search&ts=1766573700"}`},
			{"data timestamp attribute rotates", ProfileHTML,
				`<body data-timestamp="1766570100"><h1>Alice private page</h1></body>`,
				`<body data-timestamp="1766573700"><h1>Alice private page</h1></body>`},
			{"relative minutes still rotate", ProfileText,
				"Alice private note posted 2 minutes ago today",
				"Alice private note posted 7 minutes ago today"},
		},
		[]heldoutCase20261225{
			{"owner differs beside vendor ID rotation", ProfileJSON,
				`{"id":1,"owner":"alice","sentry-trace":"aaa111","x-azure-ref":"aaa"}`,
				`{"id":1,"owner":"bob","sentry-trace":"bbb222","x-azure-ref":"bbb"}`},
			{"vendor ID notes compound is content", ProfileJSON,
				`{"id":1,"sentry_trace_notes":"alice private note"}`,
				`{"id":1,"sentry_trace_notes":"bob private note"}`},
			{"absent vendor ID vs present differs", ProfileJSON,
				`{"id":1,"owner":"alice"}`,
				`{"id":1,"owner":"alice","x-azure-ref":"aaa"}`},
			{"canary in vendor ID is never masked", ProfileJSON,
				`{"id":1,"owner":"alice","sentry-trace":"b0la-canary-` + strings.Repeat("a", 32) + `"}`,
				`{"id":1,"owner":"alice","sentry-trace":"b0la-canary-` + strings.Repeat("b", 32) + `"}`},
			{"timing prose is content", ProfileJSON,
				`{"id":1,"duration_ms":"alice diary"}`,
				`{"id":1,"duration_ms":"bob diary"}`},
			{"timing prose is content in form", ProfileForm,
				`id=1&duration_ms=alice-diary`,
				`id=1&duration_ms=bob-diary`},
			{"video duration is content", ProfileJSON,
				`{"id":1,"owner":"alice","video_duration_seconds":120}`,
				`{"id":1,"owner":"alice","video_duration_seconds":3600}`},
			{"start_time_ms is schedule", ProfileJSON,
				`{"id":1,"owner":"alice","start_time_ms":1766570100000}`,
				`{"id":1,"owner":"alice","start_time_ms":1766656500000}`},
			{"bare duration is content", ProfileJSON,
				`{"id":1,"owner":"alice","duration":120}`,
				`{"id":1,"owner":"alice","duration":3600}`},
			{"captcha answer is content", ProfileJSON,
				`{"id":1,"captcha_answer":"alice words"}`,
				`{"id":1,"captcha_answer":"bob words"}`},
			{"balance differs beside captcha rotation", ProfileJSON,
				`{"id":1,"balance":1250,"cf-turnstile-response":"tok-aaa"}`,
				`{"id":1,"balance":9750,"cf-turnstile-response":"tok-bbb"}`},
			{"server-timing desc is content", ProfileText,
				`Alice private receipt Server-Timing: db;dur=53.2;desc="alice query"`,
				`Alice private receipt Server-Timing: db;dur=91.7;desc="bob query"`},
			{"cache status non-enum is content", ProfileText,
				"Alice private receipt X-Cache: alice",
				"Alice private receipt X-Cache: bob"},
			{"azure se prose value is content", ProfileText,
				"Alice private link https://example.invalid/f?se=alice-diary&id=1",
				"Alice private link https://example.invalid/f?se=bob-diary&id=1"},
			{"json string utm prose assignment is content", ProfileJSON,
				`{"id":1,"note":"alice utm_campaign=spring diary"}`,
				`{"id":1,"note":"alice utm_campaign=summer diary"}`},
			{"json string cursor notes is content", ProfileJSON,
				`{"id":1,"href":"/items?cursor_notes=Y3Vyc29yOjEwMA"}`,
				`{"id":1,"href":"/items?cursor_notes=Y3Vyc29yOjIwMA"}`},
			{"data timestamp prose value is content", ProfileHTML,
				`<body data-timestamp="alice-diary"><h1>Private page</h1></body>`,
				`<body data-timestamp="bob-diary"><h1>Private page</h1></body>`},
			{"data appointment time is content", ProfileHTML,
				`<body data-appointment-time="1766570100"><h1>Alice private page</h1></body>`,
				`<body data-appointment-time="1766656500"><h1>Alice private page</h1></body>`},
		})
}
