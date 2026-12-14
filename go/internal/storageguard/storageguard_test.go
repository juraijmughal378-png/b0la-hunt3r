package storageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestLocalSensitiveKeyLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`localStorage.setItem("auth_token", value);`+
				`localStorage.setItem('user_password', value);`+
				"localStorage.setItem(`api_secret`, value);"),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictLocalSensitiveKey || !e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"localStorage:password-key", "localStorage:secret-key",
		"localStorage:token-key"}
	for i, shape := range want {
		if e.Shapes[i] != shape {
			t.Fatalf("shapes = %v, want %v", e.Shapes, want)
		}
	}
	// Key names and values must never leak.
	for _, leak := range []string{"auth_token", "user_password", "api_secret"} {
		if strings.Contains(e.Detail(), leak) {
			t.Fatalf("detail leaks key name %q: %s", leak, e.Detail())
		}
	}
}

func TestSessionSensitiveKeyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`sessionStorage.setItem("refresh_token", value);`+
				`window.sessionStorage.jwt = value;`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictSessionSensitiveKey || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGenericStorageUseQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`localStorage.setItem("theme", value);`+
				`localStorage.getItem("theme");`+
				`localStorage.removeItem("theme");`+
				`sessionStorage.clear();`+
				`localStorage.setItem(dynamicKey, value);`+
				`localStorage.getItem("auth_token");`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictStorageUse || e.Loud || e.Hits != 6 {
		t.Fatalf("entries = %+v", entries)
	}
	// A sensitive key READ is inventoried by category
	// only; the loud verdict is for storing.
	found := false
	for _, shape := range e.Shapes {
		if shape == "localStorage:getItem:token-key" {
			found = true
		}
		if strings.Contains(shape, "auth") {
			t.Fatalf("shape leaks key name: %s", shape)
		}
	}
	if !found {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestPropertyAndBracketWrites(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`localStorage.accessToken = value;`+
				`localStorage["client_secret"] = value;`+
				`localStorage.theme = value;`+
				`sessionStorage["locale"] = value;`),
	})
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictStorageUse]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud {
		t.Fatalf("loud must sort first: %+v", entries)
	}
}

func TestNoStorageNoEntries(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app.js",
			`const theme = readCookie("theme");`+
				`if (localStorage.getItem("theme") === "dark") {}`),
	})
	// The read is inventoried; the cookie read is not
	// storage. Equality must not count as a write.
	if len(entries) != 1 || entries[0].Hits != 1 ||
		entries[0].Verdict != VerdictStorageUse {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/app.js"); got != "/users/{id}/app.js" {
		t.Fatalf("templateOf = %q", got)
	}
}
