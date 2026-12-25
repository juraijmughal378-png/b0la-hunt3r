package differ

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionvalues"
)

// Lane S (2026-12-25) speed pass: the optimised predicates
// must agree with the original implementations they replaced.

// mayContainProviderToken was 34 strings.Contains scans over
// providerTokenNeedles; it is now a single first-byte
// dispatch pass. The predicate must be identical.
func TestMayContainProviderTokenEquivalence(t *testing.T) {
	reference := func(s string) bool {
		if len(s) < 15 {
			return false
		}
		for _, n := range providerTokenNeedles {
			if strings.Contains(s, n) {
				return true
			}
		}
		return false
	}
	fragments := []string{
		"ghp_", "gho", "github_pat_", "glpat-", "AKIA", "ASIA",
		"xoxb-", "sk-", "AIza", "sk_live_", "rk_test_", "whsec_",
		"SG.", "npm_", "ya29.", "hf_", "gsk_", "dop_v1_",
		"xapp-", "sq0atp-", "pplx-", ":AA", "pypi-", "shpat_",
		"r8_", "xnd_", "SK", "dapi", "key-", "prose words here ",
		"session=abc", "a", "S", "s", "k", "-", "_", "0123456789",
	}
	state := uint32(20261225)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 5000; trial++ {
		var sb strings.Builder
		for k := 0; k < 8; k++ {
			sb.WriteString(fragments[next(len(fragments))])
		}
		s := sb.String()
		if got, want := mayContainProviderToken(s), reference(s); got != want {
			t.Fatalf("mayContainProviderToken(%q) = %v, want %v", s, got, want)
		}
	}
	// Every needle embedded in padding long enough to pass
	// the length gate must be found; a truncated needle at
	// the very end must not.
	for _, n := range providerTokenNeedles {
		s := strings.Repeat("x", 20) + n + strings.Repeat("y", 20)
		if !mayContainProviderToken(s) {
			t.Errorf("needle %q not found in padded string", n)
		}
	}
}

// scheduleContextBefore was strings.ToLower + FieldsFunc; it
// is now an allocation-free scan. Fold variants K→k and
// İ→i (the only runes ToLower maps into [a-z]) and
// separators like ſ must behave exactly as before.
func TestScheduleContextBeforeEquivalence(t *testing.T) {
	reference := func(s string, p int) bool {
		start := p - 48
		if start < 0 {
			start = 0
		}
		window := strings.ToLower(s[start:p])
		for _, word := range strings.FieldsFunc(window, func(r rune) bool {
			return r < 'a' || r > 'z'
		}) {
			switch word {
			case "appointment", "meeting", "deadline", "scheduled",
				"schedule", "due", "starts", "ends", "departure",
				"arrival", "birth", "checkin", "checkout":
				return true
			}
		}
		return strings.Contains(window, "check-in") ||
			strings.Contains(window, "check-out")
	}
	fragments := []string{
		"appointment", "APPOINTMENT", "meeting ", "deadline:",
		"due", "residue", "starts", "check-in", "check-out",
		"checkin", "checK-in", "check-İn", "bİrth", "birth",
		"ſchedule", "schedule", "prose", " ", "_", "-", "123",
		"departure", "arrival", "ends", "scheduled", "x",
		strings.Repeat("padding words to push past the window ", 3),
	}
	state := uint32(987654321)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 5000; trial++ {
		var sb strings.Builder
		for k := 0; k < 6; k++ {
			sb.WriteString(fragments[next(len(fragments))])
		}
		s := sb.String()
		for _, p := range []int{len(s), len(s) / 2, 0} {
			if got, want := scheduleContextBefore(s, p), reference(s, p); got != want {
				t.Fatalf("scheduleContextBefore(%q, %d) = %v, want %v",
					s, p, got, want)
			}
		}
	}
}

// replaceLongCodeQuery was a whole-body longCodeQueryRe
// ReplaceAllString; it is now candidate-windowed on '?'
// and '&'. Outcomes must be identical, including matches
// nested inside a consumed value.
func TestReplaceLongCodeQueryEquivalence(t *testing.T) {
	fragments := []string{
		"?code=", "&key=", "?state=", "?CODE=", "&State=",
		"abcdefghijklmnop", "short", "?code=abcdefghijklmnop&key=",
		"prose ", "?", "&", "=", "x", "?other=", "a.b_c~d+e/f=g-h",
		"?code=short&code=abcdefghijklmnop",
	}
	state := uint32(424242)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 5000; trial++ {
		var sb strings.Builder
		for k := 0; k < 8; k++ {
			sb.WriteString(fragments[next(len(fragments))])
		}
		s := sb.String()
		want := longCodeQueryRe.ReplaceAllString(s, "${1}"+MaskSecret)
		if got := replaceLongCodeQuery(s); got != want {
			t.Fatalf("replaceLongCodeQuery(%q) = %q, want %q", s, got, want)
		}
	}
}

// replaceSecretKey trie candidates are now parsed manually
// (parseSecretKeyAt) instead of running the anchored regex.
// Fragment-assembled strings with quoted/escaped values,
// delimiters, fold-variant names and scheme words must
// agree with the whole-body regex scan + original callback.
func TestReplaceSecretKeyManualParseEquivalence(t *testing.T) {
	reference := func(s string) string {
		var out strings.Builder
		pos := 0
		for _, loc := range secretKeyRe.FindAllStringSubmatchIndex(s, -1) {
			match := s[loc[0]:loc[1]]
			group1 := s[loc[2]:loc[3]]
			value := strings.Trim(s[loc[4]:loc[5]], `"'`)
			replacement := group1 + MaskSecret
			if value == MaskSecret {
				replacement = match
			} else if containsFold(group1, "authorization", true) &&
				strings.HasPrefix(strings.TrimLeft(
					s[loc[1]:], " \t"), MaskSecret) {
				replacement = match
			} else {
				for _, scheme := range []string{
					"bearer", "basic", "token", "apikey",
					"api-key", "digest", "hawk",
					"aws4-hmac-sha256",
				} {
					if strings.EqualFold(value, scheme) {
						replacement = match
						break
					}
				}
			}
			out.WriteString(s[pos:loc[0]])
			out.WriteString(replacement)
			pos = loc[1]
		}
		out.WriteString(s[pos:])
		return out.String()
	}
	fragments := []string{
		"password=", "password = ", "paſſword=", "TOKEN=",
		"api-key:", `"api_key": "`, "session=", "csrf_token=",
		"connect.sid=", "aws_secret_access_key=", "auth=",
		"authorization: ", "Authorization: CustomScheme ",
		"hunter2", "abc123", `"quoted value"`, `'single'`,
		`"esc\"aped"`, `"unterminated`, `'`, `"`, "Bearer",
		"basic", "HawK", MaskSecret, " ", "  ", ",", ";",
		"&", "}", "]", "<tag>", "=", ":", "prose", "x",
		"token123=", "pin=", "otp=", "\n", "\t", `back\slash`,
		`"a\` + "\n" + `b"`, "value;next", "a,b", "x&y",
	}
	state := uint32(13579)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 8000; trial++ {
		var sb strings.Builder
		for k := 0; k < 10; k++ {
			sb.WriteString(fragments[next(len(fragments))])
		}
		s := sb.String()
		if got, want := replaceSecretKey(s), reference(s); got != want {
			t.Fatalf("replaceSecretKey(%q)\n got %q\nwant %q", s, got, want)
		}
	}
}

// maskXMLSecretElements is now candidate-windowed on '<'
// plus an element-name set check. Fragment-assembled markup
// must agree with the whole-body regex scan.
func TestMaskXMLSecretElementsEquivalence(t *testing.T) {
	reference := func(s string) string {
		return xmlSecretElementRe.ReplaceAllStringFunc(s,
			func(match string) string {
				return xmlSecretReplacement(match,
					xmlSecretElementRe.FindStringSubmatch(match))
			})
	}
	fragments := []string{
		"<password>", "</password>", "<token>", "</token>",
		"<div>", "</div>", "<ns:secret>", "</ns:secret>",
		"<api-key>", "</api-key>", "<apikey>", "</apikey>",
		"<paſſword>", "</paſſword>", "<PASSWORD>", "</password>",
		"<password >", "<password/>", "<passwordx>",
		"</passwordx>", "hunter2", "", " ", "<!--", "-->",
		"<session_cookie>", "</session_cookie>", "<a:b:token>",
		"</a:b:token>", "<:token>", "</:token>", "prose",
		"<![CDATA[abc]]>", "<otp>123456</otp>", "<pin>",
		"</pin>", MaskSecret, "<auth>", "</auth>",
	}
	state := uint32(24680)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 8000; trial++ {
		var sb strings.Builder
		for k := 0; k < 8; k++ {
			sb.WriteString(fragments[next(len(fragments))])
		}
		s := sb.String()
		if got, want := maskXMLSecretElements(s), reference(s); got != want {
			t.Fatalf("maskXMLSecretElements(%q)\n got %q\nwant %q", s, got, want)
		}
	}
}

// isSessionFieldGated must agree with
// sessionvalues.IsSessionField on ASCII, lookalike,
// fullwidth and zero-width spellings alike.
func TestIsSessionFieldGatedEquivalence(t *testing.T) {
	names := []string{
		"csrf_token", "csrfToken", "xsrf", "nonce", "token",
		"authenticity_token", "session_token_value", "viewstate",
		"eventvalidation", "formkey", "form_key", "title", "id",
		"author", "created_at", "view_count", "name", "owner_id",
		"сsrf", "nönce", "ｃｓｒｆ", "csrf\u200btoken",
		"request_verification_token_field", "antiforgerytoken",
		"synchronizerToken", "onetimepasswordtoken", "anticsrf",
		"verificationtoken", "formtoken", "sessiontoken",
		"notatokenfield", "tokenizer", "noncen", "x", "",
		"CSRF", "CsRf_ToKeN", "event_validation", "view_state",
	}
	for _, name := range names {
		got := isSessionFieldGated(name, snakeKey(name))
		want := sessionvalues.IsSessionField(name)
		if got != want {
			t.Errorf("isSessionFieldGated(%q) = %v, want %v",
				name, got, want)
		}
	}
}
