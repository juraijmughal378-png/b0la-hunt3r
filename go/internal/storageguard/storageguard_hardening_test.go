package storageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

// Code quoted in comments, strings, regexes, prose, a
// non-JS script block or an external script's ignored
// inline body never executes. Lookalike identifiers and
// metadata-shaped key names are not sensitive writes.
func TestHardeningQuotedAndLookalikesInert(t *testing.T) {
	bodies := []string{
		`<!-- <script>localStorage.setItem("auth_token", v)</script> -->`,
		"<script>// localStorage.setItem(\"auth_token\", v)\n" +
			"/* localStorage.token = v */\n" +
			`var s = "localStorage.setItem('auth_token', v)";` +
			"var r = /localStorage\\.setItem/;</script>",
		`<p>localStorage.setItem("auth_token", v)</p>`,
		`<script type="text/plain">localStorage.setItem("auth_token", v)</script>`,
		`<script src="/x.js">localStorage.setItem("auth_token", v)</script>`,
		`<script>mylocalStorage.setItem("auth_token", v); localStoragex.setItem("auth_token", v);` +
			` LocalStorage.setItem("auth_token", v); localStorage.setItemx("auth_token", v);</script>`,
		`<script>localStorage.setItem("tokenizer_state", v);` +
			`localStorage.setItem("secretary_name", v);` +
			`localStorage.setItem("passwordless_enabled", v);` +
			`localStorage.setItem("token_type", v);` +
			`localStorage.setItem("jwt_issuer", v);` +
			`localStorage.setItem("password_hint", v);</script>`,
	}
	for i, body := range bodies {
		entries := hardAnalyze("https://app.example.test/app.js", body)
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("body %d %q: loud entry %+v", i, body, e)
			}
		}
		if i < 6 && len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, body, entries)
		}
	}
}

// Bracket access, optional chaining, escaped identifiers,
// globalThis/self receivers, escapes and literal
// concatenation in the key, logical assignment and keys
// longer than the old 128-byte cap are the same write.
func TestHardeningExecutedSpellings(t *testing.T) {
	longKey := strings.Repeat("a", 200) + "_token"
	body := `<script>` +
		`window["localStorage"]["setItem"]("auth_token", v);` +
		`globalThis.localStorage?.setItem("refresh_token", v);` +
		`self.localSt\u006frage.setItem("client_secret", v);` +
		`localStorage.setItem("auth\u005ftoken", v);` +
		`localStorage.setItem("access_" + "token", v);` +
		"localStorage.token ??= v;" +
		`localStorage["` + longKey + `"] = v;` +
		`sessionStorage.setItem("auth_token", v);` +
		`</script>`
	entries := hardAnalyze("https://app.example.test/app.js", body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 7 {
		t.Fatalf("local = %+v, entries = %+v, want 7 loud", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Loud || e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet", e)
	}
	// A key glued to a dynamic part is dynamic, not loud.
	entries = hardAnalyze("https://app.example.test/app.js",
		`<script>localStorage.setItem("auth_" + suffix, v)</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictStorageUse || entries[0].Loud {
		t.Fatalf("dynamic entries = %+v, want quiet use", entries)
	}
}

// Sensitive key categories match name segments and known
// compounds, including bearer/auth/pwd shapes, without
// substring false positives.
func TestHardeningKeyCategories(t *testing.T) {
	loud := []string{
		"accessToken", "refresh_token", "clientSecret", "apiKey",
		"private_key", "userPassword", "bearer", "authorization",
		"auth", "pwd", "credentials", "session_token", "idToken",
	}
	for _, key := range loud {
		entries := hardAnalyze("https://app.example.test/app.js",
			`<script>localStorage.setItem("`+key+`", v)</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictLocalSensitiveKey {
			t.Fatalf("key %q: entries = %+v, want loud", key, entries)
		}
		if strings.Contains(entries[0].Detail(), key) {
			t.Fatalf("key %q leaked in detail", key)
		}
	}
	quiet := []string{
		"theme", "tokenizer", "secretary", "passwordless",
		"auth_state", "session_theme", "monkey", "keyboard_layout",
	}
	for _, key := range quiet {
		entries := hardAnalyze("https://app.example.test/app.js",
			`<script>localStorage.setItem("`+key+`", v)</script>`)
		if len(entries) != 1 || entries[0].Loud {
			t.Fatalf("key %q: entries = %+v, want quiet use", key, entries)
		}
	}
}

// Reads/removals of sensitive keys stay quiet inventory;
// a huge body aggregates exact hits.
func TestHardeningOpsAndHuge(t *testing.T) {
	body := `<script>` +
		strings.Repeat(`localStorage.setItem("auth_token", v);`, 2000) +
		`localStorage.getItem("auth_token"); localStorage.removeItem("auth_token");` +
		`if (localStorage.token == v) {}</script>`
	entries := hardAnalyze("https://app.example.test/app.js", body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; e.Hits != 2000 {
		t.Fatalf("loud = %+v, want 2000 hits", e)
	}
	if e := by[VerdictStorageUse]; e.Hits != 2 {
		t.Fatalf("use = %+v, want 2 hits (read+remove)", e)
	}
}

// A write inside a template interpolation executes, and
// compound key spellings classify by segment.
func TestHardeningTemplateAndCompounds(t *testing.T) {
	body := "<script>var s = `${localStorage.setItem('auth_token', v)}`;" +
		`localStorage.setItem("tokenvalue", v);` +
		`localStorage.setItem("secretkey", v);` +
		`localStorage.setItem("mytoken", v);</script>`
	entries := hardAnalyze("https://app.example.test/app.js", body)
	if len(entries) != 1 || entries[0].Verdict != VerdictLocalSensitiveKey ||
		entries[0].Hits != 4 {
		t.Fatalf("entries = %+v, want 4 loud hits", entries)
	}
}
