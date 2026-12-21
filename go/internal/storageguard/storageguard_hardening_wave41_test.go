package storageguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41 (extra CT, reviewer second pass): immediate
// bound calls, compound-assignment writes, spread-of-
// literal Object.assign, String()/toString() literal keys,
// array/object/ternary alias forms, iframe javascript:
// src, BOM URLs, lookalike key folding, credential-pair
// identity leakage and bounded Detail lists.
func TestWave41ImmediateBoundCalls(t *testing.T) {
	body := `<script>` +
		`localStorage.setItem.bind(localStorage)("access_token", v);` +
		`Storage.prototype.setItem.bind(sessionStorage)("access_token", v);` +
		`const m = localStorage.setItem; m.bind(localStorage)("refresh_token", v);` +
		`localStorage.setItem.bind(localStorage).call(null, "client_secret", v);` +
		`localStorage.setItem.bind(localStorage).apply(null, ["user_password", v]);` +
		`const b = localStorage.setItem.bind(localStorage); b.call(fake, "api_key", v);` +
		`Reflect.apply(localStorage.setItem.bind(localStorage), null, ["auth_token", v]);` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 6 {
		t.Fatalf("local = %+v, entries = %+v, want 6 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Loud || e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet hit", e)
	}
	for i, b := range []string{
		`<script>localStorage.setItem.bind(fake)("access_token", v);</script>`,
		`<script>fake.setItem.bind(localStorage)("access_token", v);</script>`,
		`<script>const Storage = fake; Storage.prototype.setItem.bind(localStorage)("access_token", v);</script>`,
		`<script>localStorage.setItem.bind()("access_token", v);</script>`,
		`<script>const m = localStorage.setItem; m("access_token", v);</script>`,
	} {
		if entries := hardAnalyze(wave61URL, b); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, b, entries)
		}
	}
}

func TestWave41CompoundAssignWrites(t *testing.T) {
	body := `<script>` +
		`localStorage.access_token -= 1;` +
		`localStorage["refresh_token"] *= 2;` +
		`sessionStorage.client_secret **= 2;` +
		`localStorage.user_password <<= 1;` +
		`localStorage.length -= 1;` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 3 {
		t.Fatalf("local = %+v, entries = %+v, want 3 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet hit", e)
	}
	if e := by[VerdictStorageUse]; e.Hits != 0 {
		t.Fatalf("use = %+v, want length write excluded", e)
	}
}

func TestWave41SpreadLiteralAndStringKeys(t *testing.T) {
	body := `<script>` +
		`Object.assign(localStorage, {...{access_token: v, theme: "dark"}});` +
		`Object.assign(localStorage, {...{...{client_secret: v}}});` +
		`localStorage.setItem(String("refresh_token"), v);` +
		`localStorage.setItem("user_password".toString(), v);` +
		`localStorage.setItem("api_" + String("key"), v);` +
		`localStorage.setItem(window.String("auth_token"), v);` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 6 {
		t.Fatalf("local = %+v, entries = %+v, want 6 loud hits", e, entries)
	}
	// Spread of a dynamic source stays one dynamic write;
	// a shadowed String does not unwrap.
	entries = hardAnalyze(wave61URL,
		`<script>Object.assign(localStorage, {...src});</script>`)
	if len(entries) != 1 || entries[0].Loud ||
		entries[0].Verdict != VerdictStorageUse {
		t.Fatalf("dynamic spread entries = %+v", entries)
	}
	entries = hardAnalyze(wave61URL,
		`<script>const String = fake; localStorage.setItem(String("access_token"), v);</script>`)
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("shadowed String unwrapped: %+v", entries)
		}
	}
}

func TestWave41AliasForms(t *testing.T) {
	body := `<script>` +
		`const a = [localStorage][0]; a.setItem("access_token", v);` +
		`const b = {x: localStorage}.x; b.setItem("refresh_token", v);` +
		`const c = {localStorage}.localStorage; c.setItem("client_secret", v);` +
		`const d = cond ? localStorage : window.localStorage; d.setItem("user_password", v);` +
		`const e = [localStorage.setItem][0]; e.call(localStorage, "api_key", v);` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 5 {
		t.Fatalf("local = %+v, entries = %+v, want 5 loud hits", e, entries)
	}
	// Disagreeing ternary branches and wrong object keys
	// stay unknown, never guessed.
	for i, b := range []string{
		`<script>const s = cond ? localStorage : sessionStorage; s.setItem("access_token", v);</script>`,
		`<script>const s = {x: localStorage}.y; s.setItem("access_token", v);</script>`,
		`<script>const s = [fake][0]; s.setItem("access_token", v);</script>`,
	} {
		if entries := hardAnalyze(wave61URL, b); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, b, entries)
		}
	}
}

func TestWave41IframeJavascriptSrcAndBOM(t *testing.T) {
	entries := hardAnalyze(wave61URL,
		`<iframe src="javascript:localStorage.setItem('access_token',v)"></iframe>`)
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("iframe src entries = %+v, want loud", entries)
	}
	for i, b := range []string{
		`<iframe sandbox src="javascript:localStorage.setItem('access_token',v)"></iframe>`,
		`<img src="javascript:localStorage.setItem('access_token',v)">`,
		`<script src="javascript:localStorage.setItem('access_token',v)"></script>`,
	} {
		if entries := hardAnalyze(wave61URL, b); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, b, entries)
		}
	}
	entries = hardAnalyze("\ufeffhttps://app.example.test/app.js",
		wave61Call+";")
	if len(entries) != 1 || !entries[0].Loud ||
		entries[0].Template != "/app.js" {
		t.Fatalf("BOM url entries = %+v, want loud /app.js", entries)
	}
}

func TestWave41LookalikeKeysAndIdentity(t *testing.T) {
	body := `<script>` +
		`localStorage.setItem("𝐭𝐨𝐤𝐞𝐧", v);` +
		`localStorage.setItem("ⓢⓔⓒⓡⓔⓣ", v);` +
		`localStorage.setItem("𝐦𝐨𝐧𝐤𝐞𝐲", v);` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 2 {
		t.Fatalf("local = %+v, entries = %+v, want 2 loud hits", e, entries)
	}
	// Credential-pair identity labels redact.
	e := page(wave61URL, wave61Call+";")
	e.IdentityLabel = "token=shortsecret"
	entries = Analyze([]models.Exchange{e})
	if len(entries) != 1 ||
		strings.Contains(entries[0].Detail(), "shortsecret") {
		t.Fatalf("identity leaked: %+v", entries)
	}
}

func TestWave41DetailBounded(t *testing.T) {
	ids := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		ids = append(ids, fmt.Sprintf("user%d", i))
	}
	statuses := make([]int, 0, 500)
	for i := 0; i < 500; i++ {
		statuses = append(statuses, 200+i)
	}
	e := Entry{Template: "/app.js", Method: "GET",
		Verdict: VerdictStorageUse, Identities: ids, Hits: -3,
		Statuses: statuses,
		Shapes:   []string{"localStorage:setItem", "localStorage:setItem"}}
	d := e.Detail()
	if strings.Count(d, "localStorage:setItem") != 1 ||
		strings.Contains(d, "user499") ||
		strings.Contains(d, "-3 hit") || len(d) > 4096 {
		t.Fatalf("unbounded Detail (%d bytes): %s", len(d), d)
	}
}
