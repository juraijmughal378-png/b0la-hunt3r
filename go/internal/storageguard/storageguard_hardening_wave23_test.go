package storageguard

import (
	"strings"
	"testing"
)

// Wave 23 (extra BJ): Object.assign / defineProperties
// object-literal writes, Reflect.apply, bound
// Storage.prototype methods, ++/-- key writes, lookalike
// and *-key sensitive key names, and encoded-slash
// template segments.
func TestWave23ObjectAssignAndDefineProperties(t *testing.T) {
	body := `<script>` +
		`Object.assign(localStorage, {access_token: v, theme: "dark"});` +
		`Object.assign(sessionStorage, {"client_secret": v});` +
		`Object.defineProperties(localStorage, {user_password: {value: v}});` +
		`window.Object.assign(localStorage, {["refresh_"+"token"]: v});` +
		`Object.assign(localStorage, {api_key: v}, {locale: "en"});` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 4 {
		t.Fatalf("local = %+v, entries = %+v, want 4 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Loud || e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet hit", e)
	}
	// Generic keys are inventoried as property writes.
	if e := by[VerdictStorageUse]; e.Hits != 2 {
		t.Fatalf("use = %+v, want theme+locale property writes", e)
	}
	// Dynamic source / computed key: one dynamic write,
	// never a guessed sensitive key.
	for _, b := range []string{
		`<script>Object.assign(localStorage, src);</script>`,
		`<script>Object.assign(localStorage, {[k]: v});</script>`,
		`<script>Object.assign(localStorage, {...src});</script>`,
	} {
		entries := hardAnalyze(wave61URL, b)
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictStorageUse {
			t.Fatalf("%q entries = %+v, want 1 quiet dynamic use", b, entries)
		}
	}
	// Inert: non-storage target, shadowed Object, member
	// lookalike, wrong receiver for the method name.
	for i, b := range []string{
		`<script>Object.assign(fake, {access_token: v});</script>`,
		`<script>const Object = fake; Object.assign(localStorage, {access_token: v});</script>`,
		`<script>foo.Object.assign(localStorage, {access_token: v});</script>`,
		`<script>Reflect.assign(localStorage, {access_token: v});</script>`,
		`<script>Object.defineProperties(fake, {access_token: {value: v}});</script>`,
	} {
		if entries := hardAnalyze(wave61URL, b); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, b, entries)
		}
	}
}

func TestWave23ReflectApplyAndBoundPrototype(t *testing.T) {
	body := `<script>` +
		`Reflect.apply(localStorage.setItem, localStorage, ["access_token", v]);` +
		`Reflect.apply(Storage.prototype.setItem, sessionStorage, ["access_token", v]);` +
		`const s = Storage.prototype.setItem.bind(localStorage); s("refresh_token", v);` +
		`const m = Storage.prototype.setItem; Reflect.apply(m, localStorage, ["client_secret", v]);` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 3 {
		t.Fatalf("local = %+v, entries = %+v, want 3 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Loud || e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet hit", e)
	}
	for i, b := range []string{
		`<script>Reflect.apply(localStorage.setItem, fake, ["access_token", v]);</script>`,
		`<script>Reflect.apply(fake.setItem, localStorage, ["access_token", v]);</script>`,
		`<script>const Reflect = fake; Reflect.apply(localStorage.setItem, localStorage, ["access_token", v]);</script>`,
		`<script>const s = Storage.prototype.setItem.bind(fake); s("access_token", v);</script>`,
	} {
		if entries := hardAnalyze(wave61URL, b); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, b, entries)
		}
	}
}

func TestWave23IncrementWritesAndKeyNames(t *testing.T) {
	body := `<script>` +
		`localStorage.access_token++;` +
		`localStorage["refresh-token"]--;` +
		`++sessionStorage.client_secret;` +
		`localStorage.length++;` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 2 {
		t.Fatalf("local = %+v, entries = %+v, want 2 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Hits != 1 {
		t.Fatalf("session = %+v, want 1 quiet hit", e)
	}
	// Lookalike spellings and *-key compounds classify;
	// lookalike non-credentials stay quiet.
	body = `<script>` +
		`localStorage.setItem("tоken", v);` + // Cyrillic о
		`localStorage.setItem("ｔｏｋｅｎ", v);` +
		"localStorage.setItem(\"tok\u200ben\", v);" +
		`localStorage.setItem("session_key", v);` +
		`localStorage.setItem("encryptionKey", v);` +
		`localStorage.setItem("access_key_id", v);` +
		`localStorage.setItem("auth-key", v);` +
		`localStorage.setItem("signingKeys", v);` +
		`</script>`
	entries = hardAnalyze(wave61URL, body)
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 8 {
		t.Fatalf("key names entries = %+v, want 8 loud hits", entries)
	}
	body = `<script>` +
		`localStorage.setItem("monkey", v);` +
		`localStorage.setItem("keyboard_layout", v);` +
		`localStorage.setItem("session_key_type", v);` +
		`localStorage.setItem("hockey", v);` +
		`</script>`
	for _, e := range hardAnalyze(wave61URL, body) {
		if e.Loud {
			t.Fatalf("lookalike key loud: %+v", e)
		}
	}
}

func TestWave23EncodedSlashTemplate(t *testing.T) {
	// %2f is one segment: no dot resolution, no grouping
	// with the split spelling, credential parts redact.
	entries := hardAnalyze(
		"https://app.example.test/api%2f..%2fapp.js", wave61Call+";")
	if len(entries) != 1 || entries[0].Template != "/api%2F..%2Fapp.js" {
		t.Fatalf("encoded-slash template = %+v", entries)
	}
	entries = hardAnalyze(
		"https://app.example.test/token%2fshortsecret/app.js", wave61Call+";")
	if len(entries) != 1 || strings.Contains(entries[0].Template, "shortsecret") ||
		strings.Contains(entries[0].Detail(), "shortsecret") {
		t.Fatalf("encoded-slash credential leaked: %+v", entries)
	}
	// Real dot segments still resolve.
	entries = hardAnalyze(
		"https://app.example.test/api/%2e%2e/app.js", wave61Call+";")
	if len(entries) != 1 || entries[0].Template != "/app.js" {
		t.Fatalf("encoded dot template = %+v", entries)
	}
}
