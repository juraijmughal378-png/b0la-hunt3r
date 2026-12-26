package soft200

import "testing"

// Held-out probing (2026-12-26): refusal shapes a real
// stack emits with a 200 (login walls, token expiry, WAF
// and captcha pages, SPA shells, framework error envelopes)
// must judge enforced, real data that merely mentions
// refusal words must not, a refusal carrying owner data
// must not judge enforced, and identical-body proof must
// survive dynamic rotation while refusing to merge
// private-state differences.

const reviewOwner20261226 = `{"id":42,"owner":"alice","email":"alice@example.com","note":"private diary entry","balance":1234}`

func TestReview20261226RefusalShapesEnforced(t *testing.T) {
	for _, tc := range []struct{ name, cross string }{
		{"login wall html",
			`<html><head><title>Sign in</title></head><body><form action="/login" method="post"><input name="email"><input type="password" name="password"><button>Log in</button></form></body></html>`},
		{"token expired json",
			`{"error":"token_expired","message":"Token has expired"}`},
		{"laravel unauthenticated",
			`{"message":"Unauthenticated."}`},
		{"django credentials not provided",
			`{"detail":"Authentication credentials were not provided."}`},
		{"spring unauthorized envelope",
			`{"timestamp":"2026-12-26T10:00:00.000+00:00","status":401,"error":"Unauthorized","path":"/api/docs/42"}`},
		{"cloudflare attention required",
			`<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>You are unable to access example.com</p></body></html>`},
		{"captcha challenge",
			`<html><body><h1>Verify you are human</h1><div class="g-recaptcha" data-sitekey="abc"></div></body></html>`},
		{"spa empty shell",
			`<html><head><title>App</title><script src="/static/js/main.abc123.js"></script></head><body><div id="root"></div></body></html>`},
		{"maintenance page",
			`<html><body><h1>Down for maintenance</h1><p>We will be back soon.</p></body></html>`},
		{"meta refresh to login",
			`<html><head><meta http-equiv="refresh" content="0; url=/login?next=/docs/42"></head><body></body></html>`},
		{"graphql not authenticated",
			`{"data":null,"errors":[{"message":"Not authenticated","extensions":{"code":"UNAUTHENTICATED"}}]}`},
		{"success false access denied",
			`{"success":false,"message":"Access denied"}`},
		{"empty data list",
			`{"data":[],"total":0}`},
		{"empty items",
			`{"items":[],"count":0}`},
		{"null data",
			`{"data":null}`},
		{"xml unauthorized",
			`<error><code>401</code><message>Unauthorized</message></error>`},
		{"rails sign in",
			`{"error":"You need to sign in or sign up before continuing."}`},
		{"jwt malformed",
			`{"error":"invalid_token","error_description":"The access token expired"}`},
	} {
		got := judge(200, reviewOwner20261226, 200, tc.cross, "")
		if got.Verdict != Enforced {
			t.Errorf("%s: got %s/%s (%s), want enforced",
				tc.name, got.Verdict, got.Rule, got.Reason)
		}
		if !IsSoft200Error(Response{Status: 200, Body: tc.cross}) &&
			tc.name != "empty data list" && tc.name != "empty items" &&
			tc.name != "null data" && tc.name != "spa empty shell" {
			t.Errorf("%s: IsSoft200Error=false, want true", tc.name)
		}
	}
}

func TestReview20261226RefusalWordsInRealData(t *testing.T) {
	// Identical private data that mentions refusal words
	// is still identical private data.
	for _, tc := range []struct{ name, body string }{
		{"note mentions login failure",
			`{"id":42,"owner":"alice","note":"login failed yesterday at the office","balance":1234}`},
		{"error null beside data",
			`{"id":42,"owner":"alice","note":"private diary entry","balance":1234,"error":null}`},
		{"errors empty beside data",
			`{"id":42,"owner":"alice","note":"private diary entry","balance":1234,"errors":[]}`},
		{"note mentions access denied",
			`{"id":42,"owner":"alice","note":"access denied at the front gate","balance":1234}`},
		{"data page with header login form",
			`<html><body><form action="/login"><input type="password" name="password"></form><h1>Alice private diary</h1><p>Family tax documents and bank statements for the household budget review meeting notes</p></body></html>`},
		{"title is forbidden",
			`{"id":42,"owner":"alice","title":"Forbidden fruit recipes","note":"private diary entry","balance":1234}`},
	} {
		got := judge(200, tc.body, 200, tc.body, "")
		if got.Verdict != Bypassed {
			t.Errorf("%s: got %s/%s (%s), want bypassed",
				tc.name, got.Verdict, got.Rule, got.Reason)
		}
		if IsSoft200Error(Response{Status: 200, Body: tc.body}) {
			t.Errorf("%s: IsSoft200Error=true for real data", tc.name)
		}
	}
}

func TestReview20261226RefusalCarryingOwnerData(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		cross  string
	}{
		{"login wall prefilled owner email", 200,
			`<html><body><form action="/login"><input name="email" value="alice@example.com"><input type="password" name="password"></form></body></html>`},
		{"error echoes owner email", 200,
			`{"error":"forbidden","message":"alice@example.com may not access this document"}`},
		{"403 with owner note", 403,
			`{"error":"forbidden","note":"private diary entry"}`},
		{"waf page with owner email", 200,
			`<html><body><h1>Sorry, you have been blocked</h1><p>Account alice@example.com flagged</p></body></html>`},
	} {
		got := judge(200, reviewOwner20261226, tc.status, tc.cross, "")
		if got.Verdict == Enforced {
			t.Errorf("%s: got enforced/%s, want not enforced",
				tc.name, got.Rule)
		}
	}
}

func TestReview20261226IdenticalBodyRotation(t *testing.T) {
	base := `{"id":42,"owner":"alice","note":"private diary entry","balance":1234`
	for _, tc := range []struct{ name, owner, cross string }{
		{"next cursor rotates",
			base + `,"next_cursor":"Y3Vyc29yLWFhYS0xMTE="}`,
			base + `,"next_cursor":"Y3Vyc29yLWJiYi0yMjI="}`},
		{"balance as string",
			base + `}`,
			`{"id":42,"owner":"alice","note":"private diary entry","balance":"1234"}`},
		{"tags reorder",
			base + `,"tags":["family","tax"]}`,
			base + `,"tags":["tax","family"]}`},
		{"entity in note",
			`{"id":42,"owner":"alice","note":"fish & chips diary","balance":1234}`,
			`{"id":42,"owner":"alice","note":"fish &amp; chips diary","balance":1234}`},
		{"email domain case",
			base + `,"email":"alice@Example.COM"}`,
			base + `,"email":"alice@example.com"}`},
		{"deploy and rate limit rotate",
			base + `,"deploy_id":"dpl-aaa111","meta":{"rate_limit_remaining":59}}`,
			base + `,"deploy_id":"dpl-bbb222","meta":{"rate_limit_remaining":58}}`},
		{"generated in ms rotates",
			base + `,"generated_in_ms":12.4}`,
			base + `,"generated_in_ms":48.9}`},
		{"viewers now rotates",
			base + `,"viewers_now":14}`,
			base + `,"viewers_now":19}`},
		{"relative label rotates",
			base + `,"posted_label":"5m ago"}`,
			base + `,"posted_label":"6m ago"}`},
	} {
		got := judge(200, tc.owner, 200, tc.cross, "")
		if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
			t.Errorf("%s: got %s/%s (%s), want bypassed/%s",
				tc.name, got.Verdict, got.Rule, got.Reason,
				RuleIdenticalBody)
		}
	}
}

func TestReview20261226PrivateStateNotIdentical(t *testing.T) {
	base := `{"id":42,"owner":"alice","note":"private diary entry","balance":1234`
	for _, tc := range []struct{ name, owner, cross string }{
		{"unread count differs",
			base + `,"unread_messages_count":3}`,
			base + `,"unread_messages_count":99}`},
		{"session count differs",
			base + `,"active_sessions_count":1}`,
			base + `,"active_sessions_count":6}`},
		{"credits count differs",
			base + `,"credits_count":250}`,
			base + `,"credits_count":9000}`},
		{"last login differs",
			base + `,"last_login_at":"2026-12-20T09:00:00Z"}`,
			base + `,"last_login_at":"2026-12-26T03:00:00Z"}`},
		{"password changed differs",
			base + `,"password_changed_at":"2026-11-01T09:00:00Z"}`,
			base + `,"password_changed_at":"2026-12-26T03:00:00Z"}`},
		{"valid until differs",
			base + `,"valid_until":"2027-01-31T00:00:00Z"}`,
			base + `,"valid_until":"2026-12-31T00:00:00Z"}`},
		{"permission flag flips",
			base + `,"permissions":{"can_delete":false}}`,
			base + `,"permissions":{"can_delete":true}}`},
		{"transaction timestamp differs",
			base + `,"transactions":[{"id":1,"amount":500,"timestamp":"2026-12-20T09:00:00Z"}]}`,
			base + `,"transactions":[{"id":1,"amount":500,"timestamp":"2026-12-25T22:00:00Z"}]}`},
		// Ad copy is not masked in proof-grade
		// identical-body: private copy under an "ad"
		// label is indistinguishable from a creative.
		{"ad copy differs",
			base + `,"ad":{"headline":"Buy shoes now","slot":"top"}}`,
			base + `,"ad":{"headline":"Cheap flights today","slot":"top"}}`},
		{"balance one cent differs",
			base + `}`,
			`{"id":42,"owner":"alice","note":"private diary entry","balance":1234.01}`},
	} {
		got := judge(200, tc.owner, 200, tc.cross, "")
		if got.Verdict == Bypassed {
			t.Errorf("%s: got bypassed/%s, want not bypassed",
				tc.name, got.Rule)
		}
	}
}
