package models

import (
	"strings"
	"testing"
)

// Wave6 2026-12-30: URL userinfo in plain text leaked
// when the host had no dot (localhost/db/mq — the
// email-shape check that masked dotted hosts never
// fired) or the password carried a symbol that split
// the token run. connect.sid/sid named a session value
// no rule recognised. Credential prose ("the password
// is …", "otp is …") leaked where key: value masked.
func TestWave6UserinfoConnectSidProse(t *testing.T) {
	for _, tc := range []struct{ in, secret string }{
		// Userinfo in plain text, dotless host.
		{"postgres://appuser:plainpassword@localhost/appdb", "plainpassword"},
		{"db at postgres://appuser:plainpassword@db/appdb end", "plainpassword"},
		{"amqp://guest:guest@rabbit/vhost", "guest:guest"},
		{"amqp://svc:plainpassword@mq/vh", "plainpassword"},
		{"postgres://postgres:postgres@localhost/postgres", "postgres:postgres"},
		// Symbol in the password split the run; the
		// first half printed verbatim.
		{"postgres://appuser:pass!word@db.example.com/appdb", "pass"},
		// User-only userinfo is identity material too.
		{"postgres://appuser@localhost/appdb", "appuser"},
		{"amqp://guest@rabbit/vhost", "guest@"},
		// connect.sid / sid session values.
		{"connect.sid=abc123xyz789", "abc123xyz789"},
		{"connect.sid: abc123xyz789", "abc123xyz789"},
		{"connect.sid=s%3Aabc123xyz789.signaturepart", "abc123xyz789"},
		{"sid=abc123xyz789", "abc123xyz789"},
		{"sid: abc123xyz789", "abc123xyz789"},
		{"x-sid: abc123xyz789", "abc123xyz789"},
		{"connectsid=abc123xyz789", "abc123xyz789"},
		{"connect.sid value is abc123xyz789", "abc123xyz789"},
		// Prose credential forms.
		{"the password is hunter2xyz", "hunter2xyz"},
		{"his password was hunter2xyz", "hunter2xyz"},
		{"the password for admin is hunter2xyz", "hunter2xyz"},
		{"password for the database is hunter2xyz", "hunter2xyz"},
		{"password is 'plainpassword'", "plainpassword"},
		{"password - hunter2xyz", "hunter2xyz"},
		{"password hunter2xyz", "hunter2xyz"},
		{"password is PlainPassword", "PlainPassword"},
		{"password is correcthorsebatterystaple", "correcthorsebatterystaple"},
		{"otp is 483920", "483920"},
		{"your verification code is 483920", "483920"},
		{"verification code 483920", "483920"},
		{"pin is 4839", "4839"},
		{"pin: 4839", "4839"},
		{"otp: 4839", "4839"},
		{"api key is abc123xyz789", "abc123xyz789"},
		{"api key: abc123xyz789", "abc123xyz789"},
		{"session id is abc123xyz789", "abc123xyz789"},
		{"session id: abc123xyz789", "abc123xyz789"},
		{"verification code: 483920", "483920"},
		{"private key: abc123xyz789", "abc123xyz789"},
		{"token value is abc123xyz789", "abc123xyz789"},
		{"secret is abc123xyz789", "abc123xyz789"},
	} {
		if out := scrubTokenShapes(tc.in); strings.Contains(out, tc.secret) {
			t.Errorf("scrubTokenShapes(%q) = %q, leaks %q", tc.in, out, tc.secret)
		}
		if out := scrubObjectID(tc.in); strings.Contains(out, tc.secret) {
			t.Errorf("scrubObjectID(%q) = %q, leaks %q", tc.in, out, tc.secret)
		}
	}
	// connect.sid as a header name marks its value
	// sensitive, like session/cookie names already do.
	for _, name := range []string{"connect.sid", "sid", "x-sid", "connectsid"} {
		if !sensitiveHeaderName(name) {
			t.Errorf("sensitiveHeaderName(%q) = false, want true", name)
		}
	}
	rec := HeaderRecord{Name: "connect.sid", Present: true, Value: "abc123xyz789"}
	if out := rec.String(); strings.Contains(out, "abc123xyz789") {
		t.Errorf("HeaderRecord connect.sid String() = %q, leaks value", out)
	}
	// Positive controls: benign prose and URLs stay
	// readable. A plain alpha predicate after a
	// credential noun ("password is required") is
	// English, not a credential value.
	for _, in := range []string{
		"postgres://db.example.com/appdb",
		"postgres://db.example.com:5432/appdb",
		"https://example.com/@username/profile",
		"https://[::1]:8080/path",
		"postgres database is running",
		"amqp protocol overview",
		"connect.sid cookie is set",
		"consider the sid value",
		"inside: the building is large",
		"password is required",
		"password is incorrect",
		"the password is wrong",
		"password is case-sensitive",
		"token is expired",
		"token is base64-encoded",
		"secret is safe with us",
		"session is active",
		"auth is enabled",
		"password policy is strict",
		"password reset is available",
		"otp is required for login",
		"api key is missing",
		"credentials are required",
		"session cookie is set",
		"password reset",
		"password manager",
		"secret santa",
		"token bucket",
		"meet at 10:30 tomorrow",
		"ratio is 3:4 today",
	} {
		if out := scrubTokenShapes(in); out != in {
			t.Errorf("scrubTokenShapes(%q) = %q, want unchanged", in, out)
		}
	}
}
