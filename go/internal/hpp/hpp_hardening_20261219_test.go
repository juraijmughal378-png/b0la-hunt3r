package hpp

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: identity/method leakage and
// lookalike splitting, separator-variant parameter
// grouping, security vocabulary, template hygiene,
// empty recorded content-type, hand-built Detail scrub.

func TestH19IdentityMethodLeakageAndFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("ghp_0123456789abcdefghij0123456789abcd", "GET",
			"https://api.example.test/v1/x?id=1&id=2", 200, ""),
		ex("alice@example.test", "GET",
			"https://api.example.test/v1/x?id=3&id=4", 200, ""),
		ex("alice\u202e", "ＧＥＴ",
			"https://api.example.test/v1/x?id=5&id=6", 200, ""),
		ex("ａlice", "GET",
			"https://api.example.test/v1/x?id=7&id=8", 200, ""),
		ex("Alice", "GET",
			"https://api.example.test/v1/x?id=9&id=10", 200, ""),
		ex("bob", "Bearer sk-live-0123456789abcdef",
			"https://api.example.test/v1/y?id=1&id=2", 200, ""),
		ex(strings.Repeat("z", 500), strings.Repeat("M", 500),
			"https://api.example.test/v1/z?id=1&id=2", 200, ""),
	})
	for _, e := range entries {
		blob := e.Method + "|" + strings.Join(e.Identities, ",") + "|" + e.Detail()
		for _, secret := range []string{"ghp_", "alice@example.test", "sk-live", "\u202e"} {
			if strings.Contains(blob, secret) {
				t.Errorf("leaked %q in %+v detail=%s", secret, e, e.Detail())
			}
		}
		if len(e.Method) > 32 {
			t.Errorf("method unbounded: %q", e.Method)
		}
		for _, id := range e.Identities {
			if len([]rune(id)) > 140 {
				t.Errorf("identity unbounded: %q", id)
			}
		}
	}
	// Fullwidth method and lookalike identities aggregate
	// with the plain GET / alice entry.
	var x *Entry
	for i := range entries {
		if entries[i].Template == "/v1/x" {
			x = &entries[i]
		}
	}
	if x == nil || x.Method != "GET" || x.Hits != 5 {
		t.Fatalf("lookalikes must aggregate into one GET entry: %+v", entries)
	}
	alice := 0
	for _, id := range x.Identities {
		if strings.EqualFold(id, "alice") {
			alice++
		}
	}
	if alice != 1 {
		t.Errorf("alice spellings split: %v", x.Identities)
	}
}

func TestH19SeparatorAndLookalikeParamGrouping(t *testing.T) {
	// user_id / userId / USER-ID are one parameter to the
	// layers that normalise separators; splitting them
	// hides the classic pollution shape.
	for _, rawURL := range []string{
		"https://api.example.test/v1/a?user_id=1&userId=2",
		"https://api.example.test/v1/a?user-id=1&user_id=2",
		"https://api.example.test/v1/a?ｉｄ=1&id=2",
		"https://api.example.test/v1/a?іd=1&id=2", // Cyrillic і
		"https://api.example.test/v1/a?i\u202ed=1&id=2",
		"https://api.example.test/v1/a?id[]=1&id=2",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200, "")})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Verdict != VerdictSecurityDuplicated {
			t.Errorf("%s: entries=%+v, want one loud security duplicate", rawURL, entries)
		}
	}
	// Cross-source separator variants collide too.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a?user_id=1", 200, "userId=2"),
		ex("alice", "POST", "https://api.example.test/v1/b?tenant_id=1", 200, `{"tenantId":2}`),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-source separator variants: %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictCrossSource || !e.Loud {
			t.Errorf("want loud cross-source: %+v", e)
		}
	}
	// Same value across spellings stays benign; indexed
	// array elements stay quiet inventory at most.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?user_id=1&userId=1", 200, ""),
	}); len(got) != 0 {
		t.Errorf("same-value separator variants must stay quiet: %+v", got)
	}
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?id[0]=1&id[1]=2", 200, ""),
	})
	for _, e := range got {
		if e.Loud {
			t.Errorf("indexed array elements must not be loud: %+v", e)
		}
	}
}

func TestH19SecurityVocabulary(t *testing.T) {
	// Identity/money/navigation names sibling inventories
	// already treat as security-relevant must not read as
	// quiet inventory when duplicated.
	for _, name := range []string{
		"tenant_id", "tenantId", "owner_id", "is_admin", "isAdmin",
		"access_token", "auth_token", "session_id", "password",
		"return_url", "callback_url", "next", "org_id",
		"workspace_id", "customer_id", "account", "user",
		"balance", "total", "discount", "permission", "scope",
		"email", "username", "verified", "csrf_token",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=1&"+name+"=2", 200, ""),
		})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Verdict != VerdictSecurityDuplicated {
			t.Errorf("%s: entries=%+v, want loud security duplicate", name, entries)
		}
	}
	// Lookalikes stay quiet inventory.
	for _, name := range []string{"tag", "colour", "identity", "tokenize", "nextpage", "scopes_count"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=1&"+name+"=2", 200, ""),
		})
		if len(entries) != 1 || entries[0].Loud {
			t.Errorf("%s: entries=%+v, want quiet duplicate", name, entries)
		}
	}
}

func TestH19ParamNameLeakage(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?password%3Ds3cr3tvalue=1&password%3Ds3cr3tvalue=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/b?sk-live-abc123=1&sk-live-abc123=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/c?alice%40example.test=1&alice%40example.test=2", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/d", 200,
			`{"token:s3cr3tvalue":1,"token:s3cr3tvalue":2}`),
	})
	if len(entries) != 4 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		blob := e.Param + "|" + e.Detail()
		for _, secret := range []string{"s3cr3tvalue", "sk-live", "alice@example.test"} {
			if strings.Contains(blob, secret) {
				t.Errorf("param name leaked %q: %+v detail=%s", secret, e, e.Detail())
			}
		}
	}
}

func TestH19TemplateHygiene(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders/42:cancel?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/orders/43:cancel?id=3&id=4", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/x;jsessionid=s3cr3tvalue?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/password=s3cr3tvalue?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/{sk-live-0123456789abcdef}?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/pro\u202ejects?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/"+strings.Repeat("a", 500)+"?id=1&id=2", 200, ""),
	})
	for _, e := range entries {
		blob := e.Template + "|" + e.Detail()
		for _, secret := range []string{"s3cr3tvalue", "sk-live", "\u202e", "/42", "/43"} {
			if strings.Contains(blob, secret) {
				t.Errorf("template leaked %q: %+v", secret, e)
			}
		}
		if len(e.Template) > 600 {
			t.Errorf("template unbounded: %d chars", len(e.Template))
		}
	}
	// Colon custom-method IDs group under one template.
	var cancel *Entry
	for i := range entries {
		if strings.Contains(entries[i].Template, "cancel") {
			cancel = &entries[i]
		}
	}
	if cancel == nil || cancel.Hits != 2 || cancel.Template != "/v1/orders/{id}:cancel" {
		t.Errorf("colon-ID template must group: %+v", entries)
	}
}

func TestH19EmptyContentTypeInfersShape(t *testing.T) {
	// A recorded but empty content-type is no information;
	// it must not blind body parsing.
	entries := Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/a", 200, `{"id":1,"id":2}`, ""),
		exCT("alice", "POST", "https://api.example.test/v1/b", 200, "id=1&id=2", "  "),
	})
	if find(entries, VerdictSecurityDuplicated, "id", SourceJSON) == nil ||
		find(entries, VerdictSecurityDuplicated, "id", SourceBody) == nil {
		t.Errorf("empty content-type hid body duplicates: %+v", entries)
	}
}

func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Template: "/v1/password=s3cr3tvalue", Method: "Bearer sk-live-0123456789abcdef",
		Verdict: VerdictSecurityDuplicated, Loud: true,
		Param: "sk-live-abc123", Source: SourceQuery, MaxCopies: 2,
		Identities: []string{"ghp_0123456789abcdefghij0123456789abcd", "alice\nforged"},
		Hits:       1, Statuses: []int{200},
	}
	d := e.Detail()
	for _, secret := range []string{"s3cr3tvalue", "sk-live", "ghp_", "\n"} {
		if strings.Contains(d, secret) {
			t.Errorf("hand-built Detail leaked %q: %s", secret, d)
		}
	}
}
