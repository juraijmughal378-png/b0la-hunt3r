package differ

import "testing"

// Held-out probing (2026-12-26): dynamic shapes that must
// compare equal, and private-content shapes that must not
// (a false-equal hides a real BOLA). Pairs were chosen to
// avoid the existing corpora: account-state counters and
// *_at fields, money-shaped names, encoded/embedded private
// content, precision edges, and encoding variants.

type reviewCase20261226 struct {
	name    string
	profile Profile
	a, b    string
}

func runReview20261226(t *testing.T, equal, different []reviewCase20261226) {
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

func TestReview20261226DynamicEqual(t *testing.T) {
	runReview20261226(t, []reviewCase20261226{
		{"wp nonce and laravel token rotate", ProfileHTML,
			`<body><h1>Alice invoice</h1><input name="_wpnonce" value="a1b2c3d4e5"><input name="_token" value="tok-aaa-111"></body>`,
			`<body><h1>Alice invoice</h1><input name="_wpnonce" value="f6g7h8i9j0"><input name="_token" value="tok-bbb-222"></body>`},
		{"signed avatar url signature rotates same path", ProfileJSON,
			`{"id":7,"owner":"alice","avatar_url":"https://cdn.example.com/u/7.png?expires=1766570100&signature=aaa111bbb222"}`,
			`{"id":7,"owner":"alice","avatar_url":"https://cdn.example.com/u/7.png?expires=1766573700&signature=ccc333ddd444"}`},
		{"cache buster query rotates", ProfileJSON,
			`{"id":7,"owner":"alice","photo":"https://cdn.example.com/u/7.jpg?v=88231"}`,
			`{"id":7,"owner":"alice","photo":"https://cdn.example.com/u/7.jpg?v=99120"}`},
		{"graphql tracing duration rotates", ProfileJSON,
			`{"data":{"me":{"id":7,"name":"alice"}},"extensions":{"tracing":{"duration":1234567,"startTime":"2026-12-26T10:00:00Z"}}}`,
			`{"data":{"me":{"id":7,"name":"alice"}},"extensions":{"tracing":{"duration":7654321,"startTime":"2026-12-26T10:05:00Z"}}}`},
		{"generated elapsed ms rotates", ProfileJSON,
			`{"id":7,"owner":"alice","generated_in_ms":12.4,"elapsed_ms":9}`,
			`{"id":7,"owner":"alice","generated_in_ms":48.9,"elapsed_ms":31}`},
		{"viewers now counter rotates", ProfileJSON,
			`{"id":7,"owner":"alice","viewers_now":14,"online_count":902}`,
			`{"id":7,"owner":"alice","viewers_now":19,"online_count":877}`},
		{"relative time label rotates", ProfileJSON,
			`{"id":7,"owner":"alice","posted_label":"5m ago"}`,
			`{"id":7,"owner":"alice","posted_label":"6m ago"}`},
		{"number formatting variants", ProfileJSON,
			`{"id":7,"owner":"alice","balance":1000.0,"quota":1e3}`,
			`{"id":7,"owner":"alice","balance":1000,"quota":1000.00}`},
		{"id as string vs number", ProfileJSON,
			`{"id":"42","owner":"alice","balance":1250}`,
			`{"id":42,"owner":"alice","balance":1250}`},
		{"balance as string vs number", ProfileJSON,
			`{"id":7,"owner":"alice","balance":"1250.50"}`,
			`{"id":7,"owner":"alice","balance":1250.5}`},
		{"bool as string vs bool", ProfileJSON,
			`{"id":7,"owner":"alice","is_admin":"false","verified":"true"}`,
			`{"id":7,"owner":"alice","is_admin":false,"verified":true}`},
		{"uuid case variant", ProfileJSON,
			`{"id":"3F2504E0-4F89-41D3-9A0C-0305E82C3301","owner":"alice"}`,
			`{"id":"3f2504e0-4f89-41d3-9a0c-0305e82c3301","owner":"alice"}`},
		{"email domain case variant", ProfileJSON,
			`{"id":7,"email":"alice@Example.COM"}`,
			`{"id":7,"email":"alice@example.com"}`},
		{"html entity in json string", ProfileJSON,
			`{"id":7,"owner":"alice","note":"fish &amp; chips for alice"}`,
			`{"id":7,"owner":"alice","note":"fish & chips for alice"}`},
		{"unicode escape vs literal", ProfileJSON,
			`{"id":7,"email":"alice@example.com","name":"caf\u00e9 owner"}`,
			"{\"id\":7,\"email\":\"alice@example.com\",\"name\":\"café owner\"}"},
		{"nfc vs nfd name", ProfileJSON,
			"{\"id\":7,\"name\":\"café owner alice\"}",
			"{\"id\":7,\"name\":\"cafe\u0301 owner alice\"}"},
		{"bom and trailing newline text", ProfileText,
			"\ufeffAlice private statement balance 1250\n",
			"Alice private statement balance 1250"},
		{"crlf vs lf text", ProfileText,
			"Alice private note\r\nbalance 1250\r\n",
			"Alice private note\nbalance 1250\n"},
		{"form field order and encoding", ProfileForm,
			`owner=alice%40example.com&id=7&note=hello+world`,
			`id=7&note=hello%20world&owner=alice@example.com`},
		{"xml cdata vs escaped", ProfileXML,
			`<root><owner>alice</owner><note><![CDATA[fish & chips]]></note></root>`,
			`<root><owner>alice</owner><note>fish &amp; chips</note></root>`},
		{"xml attribute order", ProfileXML,
			`<root><invoice id="7" owner="alice" total="1250"/></root>`,
			`<root><invoice total="1250" owner="alice" id="7"/></root>`},
		{"html numeric entity vs literal", ProfileHTML,
			`<body><p>alice&#64;example.com invoice</p></body>`,
			`<body><p>alice@example.com invoice</p></body>`},
		{"permissions array reorder", ProfileJSON,
			`{"id":7,"owner":"alice","permissions":["read","write","share"]}`,
			`{"id":7,"owner":"alice","permissions":["share","read","write"]}`},
		{"tags array reorder", ProfileJSON,
			`{"id":7,"owner":"alice","tags":["family","tax","2026"]}`,
			`{"id":7,"owner":"alice","tags":["2026","family","tax"]}`},
		{"deploy id rotates", ProfileJSON,
			`{"id":7,"owner":"alice","deploy_id":"dpl-aaa111","release_id":"rel-aaa111"}`,
			`{"id":7,"owner":"alice","deploy_id":"dpl-bbb222","release_id":"rel-bbb222"}`},
		{"epoch seconds vs millis server time", ProfileJSON,
			`{"id":7,"owner":"alice","server_time":1766570100}`,
			`{"id":7,"owner":"alice","server_time":1766570100000}`},
		{"html script nonce attr rotates", ProfileHTML,
			`<body><h1>Alice invoice</h1><script nonce="abc123def456">var x=1</script></body>`,
			`<body><h1>Alice invoice</h1><script nonce="xyz789uvw012">var x=1</script></body>`},
		{"epoch strings still merge as epoch", ProfileJSON,
			`{"id":7,"owner":"alice","ts":"1766570100"}`,
			`{"id":7,"owner":"alice","ts":"1766573700"}`},
		{"rate limit remaining in meta rotates", ProfileJSON,
			`{"id":7,"owner":"alice","meta":{"rate_limit_remaining":59,"request_id":"req-aaa"}}`,
			`{"id":7,"owner":"alice","meta":{"rate_limit_remaining":58,"request_id":"req-bbb"}}`},
	}, nil)
}

func TestReview20261226PrivateDifferent(t *testing.T) {
	runReview20261226(t, nil, []reviewCase20261226{
		{"unread messages count is private state", ProfileJSON,
			`{"id":7,"owner":"alice","unread_messages_count":3,"request_id":"req-aaa"}`,
			`{"id":7,"owner":"alice","unread_messages_count":99,"request_id":"req-bbb"}`},
		{"unread count short name", ProfileJSON,
			`{"id":7,"owner":"alice","unread_count":3}`,
			`{"id":7,"owner":"alice","unread_count":99}`},
		{"active session count is security state", ProfileJSON,
			`{"id":7,"owner":"alice","active_sessions_count":1}`,
			`{"id":7,"owner":"alice","active_sessions_count":6}`},
		{"session count plain", ProfileJSON,
			`{"id":7,"owner":"alice","session_count":1}`,
			`{"id":7,"owner":"alice","session_count":6}`},
		{"credits count is money", ProfileJSON,
			`{"id":7,"owner":"alice","credits_count":250}`,
			`{"id":7,"owner":"alice","credits_count":9000}`},
		{"amount cents is money", ProfileJSON,
			`{"id":7,"owner":"alice","amount_cents":125000}`,
			`{"id":7,"owner":"alice","amount_cents":975000}`},
		{"points count is money-ish", ProfileJSON,
			`{"id":7,"owner":"alice","points_count":250}`,
			`{"id":7,"owner":"alice","points_count":9000}`},
		{"last login at is account state", ProfileJSON,
			`{"id":7,"owner":"alice","last_login_at":"2026-12-20T09:00:00Z","request_id":"req-aaa"}`,
			`{"id":7,"owner":"alice","last_login_at":"2026-12-26T03:00:00Z","request_id":"req-bbb"}`},
		{"password changed at is security state", ProfileJSON,
			`{"id":7,"owner":"alice","password_changed_at":"2026-11-01T09:00:00Z"}`,
			`{"id":7,"owner":"alice","password_changed_at":"2026-12-26T03:00:00Z"}`},
		{"subscription valid until is entitlement", ProfileJSON,
			`{"id":7,"owner":"alice","valid_until":"2027-01-31T00:00:00Z"}`,
			`{"id":7,"owner":"alice","valid_until":"2026-12-31T00:00:00Z"}`},
		{"trial ends at is entitlement", ProfileJSON,
			`{"id":7,"owner":"alice","trial_ends_at":"2027-01-15T00:00:00Z"}`,
			`{"id":7,"owner":"alice","trial_ends_at":"2026-12-27T00:00:00Z"}`},
		{"date of birth differs", ProfileJSON,
			`{"id":7,"owner":"alice","date_of_birth":"1998-04-12"}`,
			`{"id":7,"owner":"alice","date_of_birth":"2001-09-30"}`},
		{"transaction timestamp differs", ProfileJSON,
			`{"id":7,"owner":"alice","transactions":[{"id":1,"amount":500,"timestamp":"2026-12-20T09:00:00Z"}]}`,
			`{"id":7,"owner":"alice","transactions":[{"id":1,"amount":500,"timestamp":"2026-12-25T22:00:00Z"}]}`},
		{"ad account id differs", ProfileJSON,
			`{"id":7,"owner":"alice","ad_account_id":"act_111222333"}`,
			`{"id":7,"owner":"alice","ad_account_id":"act_999888777"}`},
		{"campaign budget differs", ProfileJSON,
			`{"id":7,"owner":"alice","campaign_budget":500}`,
			`{"id":7,"owner":"alice","campaign_budget":5000}`},
		{"base64 private note differs", ProfileJSON,
			`{"id":7,"owner":"alice","note_b64":"YWxpY2UgcHJpdmF0ZSBkaWFyeQ=="}`,
			`{"id":7,"owner":"alice","note_b64":"Ym9iIHByaXZhdGUgZGlhcnk="}`},
		{"embedded json owner differs", ProfileJSON,
			`{"id":7,"data":"{\"owner\":\"alice\",\"balance\":1250}"}`,
			`{"id":7,"data":"{\"owner\":\"bob\",\"balance\":9750}"}`},
		{"signed url path id differs", ProfileJSON,
			`{"id":7,"owner":"alice","download_url":"https://files.example.com/docs/42?signature=aaa111"}`,
			`{"id":7,"owner":"alice","download_url":"https://files.example.com/docs/43?signature=bbb222"}`},
		{"avatar path user differs", ProfileJSON,
			`{"id":7,"owner":"alice","avatar_url":"https://cdn.example.com/u/7.png?v=111"}`,
			`{"id":7,"owner":"alice","avatar_url":"https://cdn.example.com/u/8.png?v=222"}`},
		{"balance one cent differs", ProfileJSON,
			`{"id":7,"owner":"alice","balance":1250.00}`,
			`{"id":7,"owner":"alice","balance":1250.01}`},
		{"big balance precision differs", ProfileJSON,
			`{"id":7,"owner":"alice","balance":9007199254740993}`,
			`{"id":7,"owner":"alice","balance":9007199254740992}`},
		{"account number epoch-shaped differs", ProfileJSON,
			`{"id":7,"owner":"alice","account_number":1766570100}`,
			`{"id":7,"owner":"alice","account_number":1766570200}`},
		{"phone number differs", ProfileJSON,
			`{"id":7,"owner":"alice","phone":"+923001234567"}`,
			`{"id":7,"owner":"alice","phone":"+923009876543"}`},
		{"nested permission flag flips", ProfileJSON,
			`{"id":7,"owner":"alice","permissions":{"can_delete":false,"can_share":true}}`,
			`{"id":7,"owner":"alice","permissions":{"can_delete":true,"can_share":true}}`},
		{"scopes gain admin write", ProfileJSON,
			`{"id":7,"owner":"alice","scopes":["read","write"]}`,
			`{"id":7,"owner":"alice","scopes":["read","write","admin:write"]}`},
		{"is admin string flips", ProfileJSON,
			`{"id":7,"owner":"alice","is_admin":"false"}`,
			`{"id":7,"owner":"alice","is_admin":"true"}`},
		{"email plus addressing differs", ProfileJSON,
			`{"id":7,"email":"alice+work@example.com"}`,
			`{"id":7,"email":"alice+home@example.com"}`},
		{"email local case differs stays content", ProfileJSON,
			`{"id":7,"email":"Alice@example.com"}`,
			`{"id":7,"email":"alice@example.com"}`},
		{"homograph name differs", ProfileJSON,
			"{\"id\":7,\"name\":\"alice owner\"}",
			"{\"id\":7,\"name\":\"\u0430lice owner\"}"},
		{"null email vs present email", ProfileJSON,
			`{"id":7,"owner":"alice","email":null}`,
			`{"id":7,"owner":"alice","email":"alice@example.com"}`},
		{"empty items vs private item", ProfileJSON,
			`{"id":7,"owner":"alice","items":[]}`,
			`{"id":7,"owner":"alice","items":[{"id":1,"note":"alice secret"}]}`},
		{"nested array object id differs", ProfileJSON,
			`{"id":7,"owner":"alice","docs":[{"id":42,"title":"tax"}]}`,
			`{"id":7,"owner":"alice","docs":[{"id":43,"title":"tax"}]}`},
		{"html hidden user id differs", ProfileHTML,
			`<body><h1>Invoice</h1><input type="hidden" name="user_id" value="7"></body>`,
			`<body><h1>Invoice</h1><input type="hidden" name="user_id" value="8"></body>`},
		{"form owner id differs", ProfileForm,
			`owner_id=7&note=alice+invoice`,
			`owner_id=8&note=alice+invoice`},
		{"ranked list order is content", ProfileJSON,
			`{"id":7,"owner":"alice","rankings":["alice","bob","carol"]}`,
			`{"id":7,"owner":"alice","rankings":["carol","bob","alice"]}`},
		{"cursor prose is content", ProfileJSON,
			`{"id":7,"owner":"alice","cursor":"alice private diary page"}`,
			`{"id":7,"owner":"alice","cursor":"bob private diary page"}`},
		{"null optional vs missing stays different", ProfileJSON,
			`{"id":7,"owner":"alice","middle_name":null}`,
			`{"id":7,"owner":"alice"}`},
		{"version string is not a number", ProfileJSON,
			`{"id":7,"owner":"alice","version":"1.20"}`,
			`{"id":7,"owner":"alice","version":"1.2"}`},
		{"leading zero string is not a number", ProfileJSON,
			`{"id":7,"owner":"alice","code":"007"}`,
			`{"id":7,"owner":"alice","code":7}`},
		{"v param on api path is content", ProfileJSON,
			`{"id":7,"owner":"alice","link":"https://api.example.com/docs/42?v=111"}`,
			`{"id":7,"owner":"alice","link":"https://api.example.com/docs/42?v=222"}`},
	})
}

// Final review 2026-12-26: learned-variance honesty holes.
func TestReviewVariancePrivateMasking(t *testing.T) {
	prof, err := LearnVariance([]string{
		`{"user":"alice","greeting":"hi alice","uid":1,"ts":1}`,
		`{"user":"bob","greeting":"hi bob","uid":2,"ts":2}`,
		`{"user":"carol","greeting":"hi carol","uid":3,"ts":3}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range prof.VolatilePaths {
		if p != "/ts" {
			t.Errorf("identity path learned volatile: %s", p)
		}
	}
	prof2, err := LearnVariance([]string{
		`{"note":"B0LA-CANARY-aaa","x":1}`,
		`{"note":"b0la_canary_bbb","x":2}`,
		`{"note":"b0la-canary-ccc","x":3}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range prof2.VolatilePaths {
		if p == "/note" {
			t.Error("disguised canary path learned volatile")
		}
	}
	hand := VarianceProfile{VolatilePaths: []string{"/owner_email", "/ts"}}
	eq, diffs, err := hand.Equivalent(
		`{"owner_email":"alice@example.com","ts":1}`,
		`{"owner_email":"bob@example.com","ts":2}`)
	if err != nil {
		t.Fatal(err)
	}
	if eq || len(diffs) != 1 || diffs[0] != "/owner_email" {
		t.Errorf("hand-built profile masked private path: eq=%v diffs=%v", eq, diffs)
	}
	if _, err := LearnVariance([]string{
		`{"ts":1} {"owner":"alice"}`, `{"ts":2}`, `{"ts":3}`,
	}); err == nil {
		t.Error("trailing JSON data accepted as baseline")
	}
	eq, _, err = prof.Equivalent(`{"user":"alice","greeting":"hi alice","uid":1,"ts":9}`,
		`{"user":"alice","greeting":"hi alice","uid":1,"ts":10}`)
	if err != nil || !eq {
		t.Errorf("positive control not equivalent: eq=%v err=%v", eq, err)
	}
}
