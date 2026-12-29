package readbody

import "testing"

// Third pass, vocabulary: send/invite/notify as filter KEYS are
// the same write shape as the action values already refused —
// a QUERY body {"send":{...}} could dispatch a message during
// what must be a read leg.
func TestReview29cSendInviteNotifyKeysRefused(t *testing.T) {
	for _, body := range []string{
		`{"send":{"to":"x"}}`, `{"invite":{"email":"x"}}`,
		`{"notify":{"user":1}}`, `{"sendMessage":{"to":"x"}}`,
		`{"action":"notify"}`, `{"action":"message"}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("QUERY body %s approved as read", body)
		}
	}
	// Controls: ordinary filter fields sharing the stems stay safe.
	for _, body := range []string{
		`{"sender":"alice"}`, `{"invited":true}`,
		`{"email":"a@example.test"}`, `{"filter":{"status":"open"}}`,
	} {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("ordinary filter %s refused", body)
		}
	}
}
