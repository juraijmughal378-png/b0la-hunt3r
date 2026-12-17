package notificationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 8 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes, confirmed failing first where noted.
// (Code quoted inside a string literal is still counted, as in
// earlier waves; comments are not code and must not count.)

// Identifiers are case-sensitive and receiver-exact: a member
// or $-prefixed lookalike is some other object, while the
// global-object spellings a browser runs still inventory.
func TestHardeningReceiverSpellings(t *testing.T) {
	for _, body := range []string{
		`foo.Notification.requestPermission()`,
		`$Notification.requestPermission()`,
		`foo.window.Notification.requestPermission()`,
		`NOTIFICATION.requestPermission()`,
		`new foo.Notification("x")`,
		`new $Notification("x")`,
		`Notification.requestPermissionx()`,
		`myNotification.requestPermission()`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`self.Notification.requestPermission()`,
		`globalThis.Notification.requestPermission()`,
		`top.Notification.requestPermission()`,
		`window["Notification"].requestPermission()`,
		`Notification["requestPermission"]()`,
		`Notification?.requestPermission()`,
		"Notification\u00a0.\u00a0requestPermission()",
		`Notification /*gate*/ . requestPermission()`,
		`Notific\u0061tion.requestPermission()`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[VerdictRequestPermission]; !ok {
			t.Errorf("body %q entries = %+v, want request-permission", body, entries)
		}
	}
	for _, body := range []string{
		`new self.Notification("x")`,
		`new globalThis["Notification"]("x")`,
		`registration?.showNotification("x")`,
		`registration["showNotification"]("x")`,
		`registration.showNotific\u0061tion("x")`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body),
		})
		if _, ok := verdicts(entries)[VerdictShow]; !ok {
			t.Errorf("body %q entries = %+v, want show", body, entries)
		}
	}
}

// Commented-out calls are not calls; a comment marker inside a
// string does not start a comment and hide the real call after.
func TestHardeningCommentsAreNotCode(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/x",
			"// Notification.requestPermission()\n"+
				`/* new Notification("x") */`+
				`/* registration.showNotification("x") */`),
	})
	if len(entries) != 0 {
		t.Fatalf("commented entries = %+v, want none", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x",
			`const s = "/* not a comment"; Notification.requestPermission()`),
	})
	if _, ok := verdicts(entries)[VerdictRequestPermission]; !ok {
		t.Fatalf("entries = %+v, want request-permission", entries)
	}
}

// Browsers treat the whole 127/8 loopback range, WHATWG IPv4
// spellings of it and a trailing-dot localhost as potentially
// trustworthy; lookalike suffix hosts are not loopback.
// (Corrects the coverage pin that had 127.0.0.2 loud.)
func TestHardeningLoopbackForms(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.2/alerts",
		"http://127.1/alerts",
		"http://0x7f000001/alerts",
		"http://localhost./alerts",
		"http://dev.localhost./alerts",
	} {
		entries := Analyze([]models.Exchange{
			page(raw, `Notification.requestPermission()`),
		})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s entries = %+v, want quiet", raw, entries)
		}
	}
	for _, raw := range []string{
		"http://127.0.0.1.evil.example.test/alerts",
		"http://localhost.evil.example.test/alerts",
		"http://128.0.0.1/alerts",
	} {
		entries := Analyze([]models.Exchange{
			page(raw, `Notification.requestPermission()`),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("%s entries = %+v, want loud", raw, entries)
		}
	}
}

// Huge bodies: many permission reads and an unterminated
// comment must not hide or invent the one real call, and a
// unicode title is never recorded.
func TestHardeningHugeAndUnicode(t *testing.T) {
	body := strings.Repeat(`if (Notification.permission) {}`, 4000) +
		`new Notification("caf\u00e9 \U0001f600")`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", body),
	})
	if e, ok := verdicts(entries)[VerdictShow]; !ok || e.Hits != 1 {
		t.Fatalf("entries = %+v, want one show", entries)
	}
	body = `/*` + strings.Repeat("x", 100000) +
		`Notification.requestPermission()`
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x", body),
	})
	if len(entries) != 0 {
		t.Fatalf("unterminated-comment entries = %+v, want none", entries)
	}
}

// Direct edges of the JS view and host canonicalisation the
// scan relies on: regex literals are inert, division is not
// a comment, invalid escapes survive, and WHATWG IPv4 forms
// fold only when they are valid.
func TestHardeningJSViewAndHostEdges(t *testing.T) {
	if got := codeView(`const r = /Notification\.requestPermission\(\)/; x();`); strings.Contains(got, "requestPermission") {
		t.Fatalf("regex literal not blanked: %q", got)
	}
	if got := codeView(`a / b; Notification.requestPermission()`); !strings.Contains(got, "requestPermission") {
		t.Fatalf("division hid code: %q", got)
	}
	// Wave 57: literals are placeholders now, so template
	// text is inert rather than copied through.
	if got := codeView("const s = `a // not comment`; x();"); strings.Contains(got, "not comment") || !strings.Contains(got, "x()") {
		t.Fatalf("template not inert: %q", got)
	}
	if got := codeView(`a\u{110000}b \uzzzz c`); strings.Contains(got, "requestPermission") {
		t.Fatalf("invalid escape invented code: %q", got)
	}
	if got := codeView("a\u2003b\ufeffc"); got != "a b c" {
		t.Fatalf("unicode whitespace = %q", got)
	}
	if got := codeView(`<!-- Notification.requestPermission() --> x();`); strings.Contains(got, "requestPermission") {
		t.Fatalf("html comment not blanked: %q", got)
	}
	for host, want := range map[string]string{
		"0177.0.0.1": "127.0.0.1", "2130706433": "127.0.0.1",
		"127.0.1": "127.0.0.1", "0x7f.1": "127.0.0.1",
		"256.0.0.1": "256.0.0.1", "1.2.3.4.5": "1.2.3.4.5",
		"APP.example.test.": "app.example.test",
		"[0:0::1]":          "::1",
	} {
		if got := canonicalHost(host); got != want {
			t.Errorf("canonicalHost(%q) = %q, want %q", host, got, want)
		}
	}
	if !precededByMember("foo.Notification", 4) ||
		precededByMember("Notification", 0) ||
		!precededByMember("$Notification", 1) {
		t.Fatalf("precededByMember edge mismatch")
	}
}
