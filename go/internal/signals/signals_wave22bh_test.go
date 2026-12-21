package signals

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 22 BH hardening: (1) Subject/Detail are cleaned at
// the roll-up boundary so recording-controlled text from
// any of the 154 modules cannot forge CLI roll-up lines,
// drive the terminal, or bidi-reorder a subject; (2)
// ratelimit defence-observed verdicts (headers/throttle
// observed) are good news and stay out of triage, like
// csrfguard/sessionfix, while the loud no-evidence and
// quiet 429-without-guidance verdicts still roll up.

func TestWave22BHCleanSignalField(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"GET /api/orders/{id}", "GET /api/orders/{id}"},
		// Printable non-ASCII (em dash, accents) is verbatim.
		{"café — naïve {redacted}", "café — naïve {redacted}"},
		// A genuine U+FFFD survives, alone and beside dirt.
		{"a�b", "a�b"},
		{"a�\nb", "a� b"},
		// Line forging: whitespace controls fold to a space.
		{"alice\n  ! [adminpath] forged", "alice   ! [adminpath] forged"},
		{"a\r\nb\tc\vd\fe", "a  b c d e"},
		{"a\u0085b\u2028c\u2029d", "a b c d"},
		// Terminal driving and other controls are dropped.
		{"\x1b[31mRED\x1b[0m", "[31mRED[0m"},
		{"a\x00b\x07c\x7fd\u0080e", "abcde"},
		// Bidi / zero-width / format characters are dropped.
		{"alice\u202eFORGED\u202c", "aliceFORGED"},
		{"a\u200bb\u200fc\u2060d\u2066e\u2069f\ufeffg\u00adh", "abcdefgh"},
		// Invalid UTF-8 becomes U+FFFD, valid text around it kept.
		{"a\xffb", "a�b"},
		{"a\xef\x28b", "a�(b"},
	} {
		if got := cleanSignalField(tc.in); got != tc.want {
			t.Errorf("cleanSignalField(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got := cleanSignalField(tc.in); !utf8.ValidString(got) {
			t.Errorf("cleanSignalField(%q) = %q, not valid UTF-8", tc.in, got)
		}
	}
}

// Every signal Collect emits over a hostile recording is
// single-line and control-free in Subject and Detail.
func TestWave22BHCollectFieldsAreSingleLine(t *testing.T) {
	exchanges := hardeningFixture()
	for i := range exchanges {
		exchanges[i].IdentityLabel = "alice\n  ! [forged] x\x1b[31m\u202e"
	}
	for _, s := range Collect(exchanges, nil) {
		for _, field := range []string{s.Subject, s.Detail} {
			if strings.ContainsAny(field, "\n\r\t\x1b") {
				t.Errorf("signal %s/%s field carries controls: %q", s.Module, s.Verdict, field)
			}
			for _, r := range field {
				if isSignalControl(r) {
					t.Errorf("signal %s/%s field carries control %U: %q", s.Module, s.Verdict, r, field)
				}
			}
		}
	}
}

func wave22RatelimitExchanges(status int, body string, headers []models.HeaderRecord) []models.Exchange {
	out := make([]models.Exchange, 0, 20)
	for i := 0; i < 20; i++ {
		out = append(out, models.Exchange{
			IdentityLabel: "alice", Method: "POST",
			URL:             "http://lab/api/otp/verify",
			Status:          status,
			ResponseBody:    body,
			ResponseHeaders: headers,
		})
	}
	return out
}

func wave22RatelimitSignals(exchanges []models.Exchange) []Signal {
	var out []Signal
	for _, s := range Collect(exchanges, nil) {
		if s.Module == "ratelimit" {
			out = append(out, s)
		}
	}
	return out
}

func TestWave22BHRatelimitDefenceObservedStaysOut(t *testing.T) {
	captured := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "application/json"}}
	withRetryAfter := append(append([]models.HeaderRecord{}, captured...),
		models.HeaderRecord{Name: "retry-after", Present: true})

	// Headers observed: the defence is visible — good news,
	// no triage signal (and no remediation telling the
	// operator to add the limit that already exists).
	if got := wave22RatelimitSignals(wave22RatelimitExchanges(200, `{"ok":true}`, withRetryAfter)); len(got) != 0 {
		t.Errorf("headers-observed rolled up: %+v", got)
	}
	// Throttle observed: a guided 429 is the defence working.
	if got := wave22RatelimitSignals(wave22RatelimitExchanges(429, `{"error":"too many requests"}`, withRetryAfter)); len(got) != 0 {
		t.Errorf("throttle-observed rolled up: %+v", got)
	}
	// 429 without retry guidance is a real lesser signal: kept, quiet.
	got := wave22RatelimitSignals(wave22RatelimitExchanges(429, `{"error":"slow down"}`, captured))
	if len(got) != 1 || got[0].Verdict != "ratelimit_429_without_retry_after" || got[0].Loud {
		t.Errorf("429-without-guidance = %+v, want one quiet signal", got)
	}
	// No evidence over many hits is the loud signal: kept, loud.
	got = wave22RatelimitSignals(wave22RatelimitExchanges(200, `{"ok":true}`, captured))
	if len(got) != 1 || got[0].Verdict != "ratelimit_no_evidence_many_hits" || !got[0].Loud {
		t.Errorf("no-evidence = %+v, want one loud signal", got)
	}
}
