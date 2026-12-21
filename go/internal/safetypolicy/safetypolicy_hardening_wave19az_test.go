package safetypolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave19 AZ hardening: counting, method-override validity,
// host spelling, sensitive/redirect vocabulary, destructive
// vocabulary, and placeholder secrets.

func azEx(id, method, rawURL string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method,
		URL: rawURL, Status: status, RequestBody: body}
}

func azHas(out []Entry, verdict string) bool {
	for _, e := range out {
		if e.Verdict == verdict {
			return true
		}
	}
	return false
}

func TestWave19AZMultiSecretSameHostsHitsSum(t *testing.T) {
	// Two distinct secrets sent to the same host pair share
	// one aggregated subject; Hits must be the total number
	// of sends (2 + 3), not whichever secret the map
	// iteration happened to visit last.
	out := Analyze([]models.Exchange{
		azEx("alice", "GET", "https://api.example.test/x?token=azsecretvalue-one", 200, ""),
		azEx("alice", "GET", "https://evil.example.test/x?token=azsecretvalue-one", 200, ""),
		azEx("bob", "GET", "https://api.example.test/x?token=azsecretvalue-two", 200, ""),
		azEx("bob", "GET", "https://evil.example.test/x?token=azsecretvalue-two", 200, ""),
		azEx("bob", "GET", "https://api.example.test/y?token=azsecretvalue-two", 200, ""),
	}, []string{"api.example.test", "evil.example.test"})
	found := 0
	for _, e := range out {
		if e.Verdict != VerdictCredentialCrossHost {
			continue
		}
		found++
		if e.Hits != 5 {
			t.Fatalf("credential_cross_host Hits = %d, want 5 (2+3 sends): %+v", e.Hits, e)
		}
		if len(e.Identities) != 2 || len(e.Hosts) != 2 {
			t.Fatalf("identities/hosts = %v/%v, want 2 each", e.Identities, e.Hosts)
		}
	}
	if found != 1 {
		t.Fatalf("credential_cross_host entries = %d, want 1: %+v", found, out)
	}
}

func TestWave19AZInvalidMethodOverrideDoesNotSuppress(t *testing.T) {
	// A garbage _method value is not a method the server
	// acted on; it must not downgrade a recorded POST out
	// of the write verdicts.
	cases := []struct {
		name, rawURL, body, verdict string
	}{
		{"query garbage", "https://api.example.test/items?_method=garbage", "", VerdictUnsafeWrite},
		{"query unknown", "https://api.example.test/items/delete?_method=FOO", "", VerdictDestructiveWrite},
		{"body garbage", "https://api.example.test/items", `{"_method":"nope"}`, VerdictUnsafeWrite},
		{"digit suffix", "https://api.example.test/items?_method=GET2", "", VerdictUnsafeWrite},
	}
	for _, tc := range cases {
		out := Analyze([]models.Exchange{
			azEx("alice", "POST", tc.rawURL, 200, tc.body),
		}, []string{"api.example.test"})
		if !azHas(out, tc.verdict) {
			t.Fatalf("%s: no %s in %+v", tc.name, tc.verdict, out)
		}
	}
	// A valid override still governs: POST + _method=GET is
	// a read the server acted on, so no write verdict.
	out := Analyze([]models.Exchange{
		azEx("alice", "POST", "https://api.example.test/items?_method=GET", 200, ""),
	}, []string{"api.example.test"})
	if azHas(out, VerdictUnsafeWrite) || azHas(out, VerdictDestructiveWrite) {
		t.Fatalf("valid _method=GET produced a write verdict: %+v", out)
	}
}

func TestWave19AZTrailingDotsHostCanonical(t *testing.T) {
	// Multiple trailing dots are the same host spelling,
	// not a scope escape or a credential move.
	out := Analyze([]models.Exchange{
		azEx("alice", "GET", "https://api.example.test.../items", 200, ""),
		azEx("alice", "GET", "https://localhost.../items", 200, ""),
	}, []string{"api.example.test", "localhost"})
	if azHas(out, VerdictScopeEscape) {
		t.Fatalf("trailing-dot host flagged scope_escape: %+v", out)
	}
	// A redirect back to the same host with extra trailing
	// dots does not leave scope.
	out = Analyze([]models.Exchange{
		azEx("alice", "GET",
			"https://api.example.test/login?next=https://api.example.test../home", 302, ""),
	}, []string{"api.example.test"})
	if azHas(out, VerdictRedirectLeavesScope) {
		t.Fatalf("same-host trailing-dot redirect flagged: %+v", out)
	}
}

func TestWave19AZSensitiveAndRedirectNames(t *testing.T) {
	const secret = "azsyntheticvalue9"
	for _, param := range []string{
		"private_token", "api_secret", "x-auth-token",
		"session_cookie", "bearer_token", "secret_token",
		"auth_code",
	} {
		out := Analyze([]models.Exchange{
			azEx("alice", "GET",
				"https://api.example.test/items?"+param+"="+secret, 200, ""),
		}, []string{"api.example.test"})
		if !azHas(out, VerdictSecretInURL) {
			t.Fatalf("param %s: no secret_in_url in %+v", param, out)
		}
	}
	for _, param := range []string{
		"redirect_to", "next_url", "callback_url",
		"continue_url", "target_url",
	} {
		out := Analyze([]models.Exchange{
			azEx("alice", "GET",
				"https://api.example.test/login?"+param+"=https://evil.example.test/phish", 302, ""),
		}, []string{"api.example.test"})
		if !azHas(out, VerdictRedirectLeavesScope) {
			t.Fatalf("redirect param %s: no redirect_leaves_scope in %+v", param, out)
		}
	}
}

func TestWave19AZDestructiveAcronymAndVocabulary(t *testing.T) {
	for _, path := range []string{
		"/DELETEUser", "/api/drop-table", "/users/disable",
		"/accounts/suspend",
	} {
		out := Analyze([]models.Exchange{
			azEx("alice", "POST", "https://api.example.test"+path, 200, ""),
		}, []string{"api.example.test"})
		if !azHas(out, VerdictDestructiveWrite) {
			t.Fatalf("path %s: no destructive_write_recorded in %+v", path, out)
		}
	}
	// Lookalike words are not destructive segments.
	for _, path := range []string{"/dropdown", "/disabled-users", "/suspension"} {
		out := Analyze([]models.Exchange{
			azEx("alice", "POST", "https://api.example.test"+path, 200, ""),
		}, []string{"api.example.test"})
		if azHas(out, VerdictDestructiveWrite) {
			t.Fatalf("path %s wrongly destructive: %+v", path, out)
		}
	}
}

func TestWave19AZPlaceholderSecretsNotCrossHost(t *testing.T) {
	// Template/placeholder spellings sent to two hosts prove
	// nothing about a real credential moving.
	for _, value := range []string{
		"xxxxxxxxxxxx", "%2A%2A%2A%2A%2A%2A%2A%2A",
		"%24%7BAPI_TOKEN%7D", "%7B%7Btoken%7D%7D",
		"%3Cyour-token%3E", "your-token-here", "00000000",
	} {
		out := Analyze([]models.Exchange{
			azEx("alice", "GET", "https://api.example.test/x?token="+value, 200, ""),
			azEx("alice", "GET", "https://evil.example.test/x?token="+value, 200, ""),
		}, []string{"api.example.test", "evil.example.test"})
		if azHas(out, VerdictCredentialCrossHost) {
			t.Fatalf("placeholder %s flagged credential_cross_host: %+v", value, out)
		}
	}
}

func TestWave19AZExternalHostBackslashScheme(t *testing.T) {
	for _, value := range []string{
		`https:\\evil.example.test\phish`,
		`https:/\evil.example.test/phish`,
	} {
		if got := externalHost(value, "api.example.test"); got != "evil.example.test" {
			t.Fatalf("externalHost(%q) = %q, want evil.example.test", value, got)
		}
	}
}

func TestWave19AZShortUnicodeSecretNotCrossHost(t *testing.T) {
	// The minimum-length rule counts characters, not bytes:
	// a two-rune value is too short to call a credential
	// even though it is four bytes in UTF-8.
	out := Analyze([]models.Exchange{
		azEx("alice", "GET", "https://api.example.test/x?token=%C3%A9%C3%A9", 200, ""),
		azEx("alice", "GET", "https://evil.example.test/x?token=%C3%A9%C3%A9", 200, ""),
	}, []string{"api.example.test", "evil.example.test"})
	if azHas(out, VerdictCredentialCrossHost) {
		t.Fatalf("two-rune secret flagged credential_cross_host: %+v", out)
	}
	if !azHas(out, VerdictSecretInURL) {
		t.Fatalf("secret_in_url missing: %+v", out)
	}
}
