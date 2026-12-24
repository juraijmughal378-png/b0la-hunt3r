package differ

import (
	"strings"
	"testing"
)

// Lane Q (2026-12-24): request-ID / tracking / timing
// containers in the JSON profile collapsed wholesale on
// their label, the same false-equal class Lane J fixed for
// ad containers — {"utm_source":{"note":"alice private
// balance 1250"}} compared equal to the bob/9750 body.
// Session/secret containers in the base normaliser had the
// same shape (every scalar leaf masked). A label is trusted
// only for known rotation fields with non-private-shaped
// values; anything else stays a difference (hashed, never
// echoed, inside session/secret containers).

func TestRotationContainerPrivateContentStaysDifferent(t *testing.T) {
	cases := []struct {
		name string
		a, b string
	}{
		// The exact Lane J residual pair.
		{"utm_source note private balance",
			`{"utm_source":{"note":"alice private balance 1250"}}`,
			`{"utm_source":{"note":"bob private balance 9750"}}`},
		{"utm_campaign owner beside value rotation",
			`{"id":1,"utm_campaign":{"value":"spring","owner":"alice"}}`,
			`{"id":1,"utm_campaign":{"value":"summer","owner":"bob"}}`},
		{"gclid email beside value rotation",
			`{"gclid":{"value":"AAA111","email":"alice@example.invalid"}}`,
			`{"gclid":{"value":"BBB222","email":"bob@example.invalid"}}`},
		{"utm_source unrecognised key is not trusted",
			`{"utm_source":{"note":"Trail shoes"}}`,
			`{"utm_source":{"note":"City bikes"}}`},
		{"utm_source known field private-shaped value",
			`{"utm_source":{"value":"alice@example.invalid"}}`,
			`{"utm_source":{"value":"bob@example.invalid"}}`},
		{"utm_source known field private vocabulary",
			`{"utm_source":{"value":"alice private balance 1250"}}`,
			`{"utm_source":{"value":"bob private balance 9750"}}`},
		{"utm array with private element",
			`{"utm_source":[{"value":"news"},{"note":"alice private balance 1250"}]}`,
			`{"utm_source":[{"value":"search"},{"note":"bob private balance 9750"}]}`},
		{"request_id note private balance",
			`{"request_id":{"value":"req-aaa","note":"alice private balance 1250"}}`,
			`{"request_id":{"value":"req-bbb","note":"bob private balance 9750"}}`},
		{"trace_id owner beside id rotation",
			`{"trace_id":{"id":"aaa111","owner":"alice"}}`,
			`{"trace_id":{"id":"bbb222","owner":"bob"}}`},
		{"correlation_id balance field",
			`{"correlation_id":{"value":"c-1","balance":1250}}`,
			`{"correlation_id":{"value":"c-2","balance":9750}}`},
		{"request_id known field email value",
			`{"request_id":{"value":"alice@example.invalid"}}`,
			`{"request_id":{"value":"bob@example.invalid"}}`},
		{"cf-ray note private balance",
			`{"cf-ray":{"value":"aaa-FRA","note":"alice private balance 1250"}}`,
			`{"cf-ray":{"value":"bbb-LHR","note":"bob private balance 9750"}}`},
		{"server_time note private balance",
			`{"server_time":{"value":1766390400,"note":"alice private balance 1250"}}`,
			`{"server_time":{"value":1766390460,"note":"bob private balance 9750"}}`},
		{"duration_ms owner beside ms rotation",
			`{"duration_ms":{"ms":12,"owner":"alice"}}`,
			`{"duration_ms":{"ms":87,"owner":"bob"}}`},
		{"response_time balance field",
			`{"response_time":{"value":30,"balance":1250}}`,
			`{"response_time":{"value":41,"balance":9750}}`},
		{"elapsed array with private element",
			`{"elapsed_ms":[12,{"note":"alice private balance 1250"}]}`,
			`{"elapsed_ms":[87,{"note":"bob private balance 9750"}]}`},
		{"server_time id is not a timing field",
			`{"server_time":{"value":1766390400,"id":42}}`,
			`{"server_time":{"value":1766390460,"id":43}}`},
		// Nested smuggling: private content two levels down
		// inside known fields still stays visible.
		{"utm nested known field note",
			`{"utm_source":{"value":{"value":"news","note":"alice private balance 1250"}}}`,
			`{"utm_source":{"value":{"value":"search","note":"bob private balance 9750"}}}`},
		{"trace nested span note",
			`{"trace_id":{"span_id":{"value":"aaa","note":"alice diary"}}}`,
			`{"trace_id":{"span_id":{"value":"bbb","note":"bob diary"}}}`},
		// Canary inside a rotation container is proof
		// material, never masked away.
		{"canary in utm note",
			`{"utm_source":{"note":"b0la-canary-0123456789abcdef0123456789abcdef"}}`,
			`{"utm_source":{"note":"Trail shoes"}}`},
		{"canary in request_id value vs other canary",
			`{"request_id":{"value":"b0la-canary-0123456789abcdef0123456789abcdef"}}`,
			`{"request_id":{"value":"b0la-canary-fedcba9876543210fedcba9876543210"}}`},
		// State inside a container is preserved, as with ads.
		{"utm container bool state",
			`{"utm_source":{"value":"news","enabled":true}}`,
			`{"utm_source":{"value":"news","enabled":false}}`},
		{"request_id container null vs present",
			`{"request_id":{"value":null}}`,
			`{"request_id":{"value":"req-aaa"}}`},
		// Absent vs present container still differs.
		{"utm container absent vs present",
			`{"id":1}`,
			`{"id":1,"utm_source":{"value":"news"}}`},
	}
	for _, tc := range cases {
		if DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: private content inside rotation container compared equal\n a=%s\n b=%s\n na=%s\n nb=%s",
				tc.name, tc.a, tc.b,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}
}

func TestRotationContainerRotationStillEqual(t *testing.T) {
	cases := []struct {
		name string
		a, b string
	}{
		{"utm value object rotation",
			`{"id":1,"utm_source":{"value":"news"},"utm_campaign":{"value":"spring","medium":"cpc"}}`,
			`{"id":1,"utm_source":{"value":"search"},"utm_campaign":{"value":"summer","medium":"social"}}`},
		{"utm campaign fields rotation",
			`{"id":1,"utm_source":{"source":"news","campaign":"spring","term":"shoes","content":"banner-a"}}`,
			`{"id":1,"utm_source":{"source":"search","campaign":"summer","term":"bikes","content":"banner-b"}}`},
		{"gclid click id object rotation",
			`{"id":1,"gclid":{"value":"AAA111","click_id":"c-111"}}`,
			`{"id":1,"gclid":{"value":"BBB222","click_id":"c-222"}}`},
		{"utm array rotation",
			`{"id":1,"utm_source":["news","spring"]}`,
			`{"id":1,"utm_source":["search"]}`},
		{"request_id value object rotation",
			`{"id":1,"request_id":{"value":"req-aaa","format":"uuid"}}`,
			`{"id":1,"request_id":{"value":"req-bbb","format":"uuid"}}`},
		{"trace span object rotation",
			`{"id":1,"trace_id":{"trace_id":"aaa111","span_id":"s-1","parent_span_id":"p-1","sampled":true}}`,
			`{"id":1,"trace_id":{"trace_id":"bbb222","span_id":"s-2","parent_span_id":"p-2","sampled":true}}`},
		{"request_id array rotation",
			`{"id":1,"request_id":["req-aaa","req-bbb"]}`,
			`{"id":1,"request_id":["req-ccc"]}`},
		{"server_time value object rotation",
			`{"id":1,"server_time":{"value":1766390400,"unit":"epoch"}}`,
			`{"id":1,"server_time":{"value":1766390460,"unit":"epoch"}}`},
		{"duration breakdown rotation",
			`{"id":1,"duration_ms":{"ms":12,"db_ms":3,"cache_ms":1,"total_ms":16}}`,
			`{"id":1,"duration_ms":{"ms":87,"db_ms":40,"cache_ms":9,"total_ms":136}}`},
		{"elapsed array rotation",
			`{"id":1,"elapsed_ms":[12,30]}`,
			`{"id":1,"elapsed_ms":[87]}`},
		{"timing timestamp string rotation",
			`{"id":1,"server_time":{"timestamp":"2026-12-24T10:00:00Z"}}`,
			`{"id":1,"server_time":{"timestamp":"2026-12-24T10:05:00Z"}}`},
		// Scalar rotation under these labels is unchanged:
		// the label is trusted for a scalar value (a
		// utm_medium of "email" is a channel, not a person).
		{"scalar rotation unchanged",
			`{"id":1,"utm_medium":"email","request_id":"req-aaa","duration_ms":12}`,
			`{"id":1,"utm_medium":"cpc","request_id":"req-bbb","duration_ms":87}`},
	}
	for _, tc := range cases {
		if !DiffAs(ProfileJSON, tc.a, tc.b).Equal {
			t.Errorf("%s: rotation container compared different\n na=%s\n nb=%s",
				tc.name,
				NormalizeBodyAs(ProfileJSON, tc.a),
				NormalizeBodyAs(ProfileJSON, tc.b))
		}
	}
}

// Session/secret containers (base normaliser, so both the
// JSON profile and ProfileAuto): known credential fields
// mask, but identity/private fields inside the container
// must not collapse — and must not echo either, since an
// unrecognised field inside credentials may itself be
// secret material. Distinct values render as distinct
// hashes.
func TestSessionContainerPrivateContentStaysDifferent(t *testing.T) {
	cases := []struct {
		name string
		a, b string
	}{
		{"session note private balance",
			`{"session":{"id":"sess-aaa","note":"alice private balance 1250"}}`,
			`{"session":{"id":"sess-bbb","note":"bob private balance 9750"}}`},
		{"session user identity",
			`{"session":{"id":"sess-aaa","user":"alice"}}`,
			`{"session":{"id":"sess-bbb","user":"bob"}}`},
		{"session user_id identity",
			`{"session":{"id":"sess-aaa","user_id":42}}`,
			`{"session":{"id":"sess-bbb","user_id":43}}`},
		{"csrf_token owner beside value rotation",
			`{"csrf_token":{"value":"tok-aaa","owner":"alice"}}`,
			`{"csrf_token":{"value":"tok-bbb","owner":"bob"}}`},
		{"access_token scope is entitlement",
			`{"access_token":{"value":"tok-aaa","scope":"read"}}`,
			`{"access_token":{"value":"tok-bbb","scope":"admin"}}`},
		{"credentials username identity",
			`{"credentials":{"username":"alice","password":"pw-aaa"}}`,
			`{"credentials":{"username":"bob","password":"pw-bbb"}}`},
		{"auth nested data note",
			`{"auth":{"token":"tok-aaa","data":{"note":"alice diary"}}}`,
			`{"auth":{"token":"tok-bbb","data":{"note":"bob diary"}}}`},
		{"session array identity elements",
			`{"session":["alice"]}`,
			`{"session":["bob"]}`},
		{"canary in session note",
			`{"session":{"note":"b0la-canary-0123456789abcdef0123456789abcdef"}}`,
			`{"session":{"note":"Trail shoes"}}`},
	}
	for _, tc := range cases {
		for _, profile := range []Profile{ProfileJSON, ProfileAuto} {
			if DiffAs(profile, tc.a, tc.b).Equal {
				t.Errorf("%s (%s): private content inside session container compared equal\n na=%s\n nb=%s",
					tc.name, profile,
					NormalizeBodyAs(profile, tc.a),
					NormalizeBodyAs(profile, tc.b))
			}
		}
	}
	// The preserved identity must not echo in the rendering.
	rendered := NormalizeBodyAs(ProfileJSON,
		`{"session":{"id":"sess-aaa","note":"alice private balance 1250","user":"alice"}}`)
	for _, leak := range []string{"alice", "1250", "sess-aaa"} {
		if strings.Contains(rendered, leak) {
			t.Errorf("session container rendering echoes %q: %s", leak, rendered)
		}
	}
}

func TestSessionContainerRotationStillEqual(t *testing.T) {
	cases := []struct {
		name string
		a, b string
	}{
		{"session id and expiry rotation",
			`{"id":1,"session":{"id":"sess-aaa","expires_at":"2026-12-24T11:00:00Z"}}`,
			`{"id":1,"session":{"id":"sess-bbb","expires_at":"2026-12-24T12:00:00Z"}}`},
		{"csrf value object rotation",
			`{"id":1,"csrf_token":{"value":"tok-aaa","type":"synchronizer"}}`,
			`{"id":1,"csrf_token":{"value":"tok-bbb","type":"synchronizer"}}`},
		{"access token fields rotation",
			`{"id":1,"access_token":{"value":"tok-aaa","token_type":"Bearer","expires_in":3600}}`,
			`{"id":1,"access_token":{"value":"tok-bbb","token_type":"Bearer","expires_in":7200}}`},
		{"credentials password rotation same user",
			`{"id":1,"credentials":{"username":"alice","password":"pw-aaa"}}`,
			`{"id":1,"credentials":{"username":"alice","password":"pw-bbb"}}`},
		{"scalar session rotation unchanged",
			`{"id":1,"session_id":"sess-aaa","csrf_token":"tok-aaa"}`,
			`{"id":1,"session_id":"sess-bbb","csrf_token":"tok-bbb"}`},
		// Pinned pre-existing behaviours the guard must not
		// break: plural credential arrays rotate whole, and
		// a credentials map value keyed by email rotates
		// while the account key stays distinct (wave 44/63).
		{"tokens array rotation",
			`{"id":1,"tokens":["fixture-a","fixture-b"]}`,
			`{"id":1,"tokens":["fixture-c","fixture-d"]}`},
		{"credentials map value rotation",
			`{"id":1,"credentials":{"alice@example.com":"one"}}`,
			`{"id":1,"credentials":{"alice@example.com":"two"}}`},
	}
	for _, tc := range cases {
		for _, profile := range []Profile{ProfileJSON, ProfileAuto} {
			if !DiffAs(profile, tc.a, tc.b).Equal {
				t.Errorf("%s (%s): session rotation compared different\n na=%s\n nb=%s",
					tc.name, profile,
					NormalizeBodyAs(profile, tc.a),
					NormalizeBodyAs(profile, tc.b))
			}
		}
	}
}
