package actionlevel

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func h19Ex(id, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method, URL: url, Status: status}
}

func h19Only(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

func TestH19IdentityFoldingAndLeakage(t *testing.T) {
	// Case/fullwidth/homoglyph/format spellings of the owner
	// must not fabricate a cross-identity write.
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
		h19Ex("Alice", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("ａlice", "PATCH", "http://lab/api/docs/9", 200),
		h19Ex("аlice", "DELETE", "http://lab/api/docs/9", 200), // Cyrillic а
		h19Ex("alice\u00ad", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("alice\u2060", "PUT", "http://lab/api/docs/9", 200),
	}))
	if f.Verdict != VerdictOwnOnly || len(f.Identities) != 1 || f.Identities[0] != "alice" {
		t.Fatalf("owner spellings fabricated cross write: %+v", f)
	}
	// Secret/email/long labels never print, and distinct
	// secret labels stay distinct identities (cross counts).
	secret := "sk-live-FAKEFAKEFAKE1234"
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex(secret, "GET", "http://lab/api/docs/9", 200),
		h19Ex("ghp_FAKEFAKEFAKEFAKE1234", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("alice@example.test", "GET", "http://lab/api/docs/9", 200),
		h19Ex(strings.Repeat("x", 500), "GET", "http://lab/api/docs/9", 200),
	}))
	rendered := fmt.Sprintf("%+v %s", f, f.Detail())
	for _, leak := range []string{secret, "ghp_FAKE", "alice@example.test", strings.Repeat("x", 200)} {
		if strings.Contains(rendered, leak) {
			t.Fatalf("identity label leaked %q: %s", leak, rendered)
		}
	}
	if f.Verdict != VerdictCrossWriteSucceeded || len(f.Identities) != 4 {
		t.Fatalf("distinct secret labels merged or cross lost: %+v", f)
	}
}

func TestH19MethodLookalikesAndOverride(t *testing.T) {
	for _, method := range []string{"ＰＵＴ", "PUT\u200b", "PUT\u00ad"} {
		f := h19Only(t, Analyze([]models.Exchange{
			h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
			h19Ex("bob", method, "http://lab/api/docs/9", 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || len(f.Verbs) != 1 || f.Verbs[0].Verb != "PUT" {
			t.Fatalf("method %q missed: %+v", method, f)
		}
	}
	// Method-override tunnelling: the effective verb is the
	// write that was exercised.
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
		h19Ex("bob", "GET", "http://lab/api/docs/9?_method=DELETE", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
		t.Fatalf("GET _method=DELETE tunnel missed: %+v", f)
	}
	body := h19Ex("bob", "POST", "http://lab/api/docs/9", 200)
	body.RequestBody = `{"_method":"DELETE"}`
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200), body,
	}))
	if len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
		t.Fatalf("body _method=DELETE recorded as %+v", f.Verbs)
	}
	form := h19Ex("bob", "POST", "http://lab/api/docs/9", 200)
	form.RequestBody = "method_override=PATCH&title=x"
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200), form,
	}))
	if len(f.Verbs) != 1 || f.Verbs[0].Verb != "PATCH" {
		t.Fatalf("form method_override recorded as %+v", f.Verbs)
	}
	// Override to a safe verb does not erase a POST write,
	// and a junk override on GET stays a read.
	body2 := h19Ex("bob", "POST", "http://lab/api/docs/9?_method=GET", 200)
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200), body2,
		h19Ex("alice", "GET", "http://lab/api/docs/9?_method=JUNK", 200),
	}))
	if len(f.Verbs) != 1 || f.Verbs[0].Verb != "POST" || f.Reads != 2 {
		t.Fatalf("safe/junk override mishandled: %+v", f)
	}
}

func TestH19OriginSeparationAndSpelling(t *testing.T) {
	// Same path+ID on different hosts is a different object:
	// merging fabricates a cross-identity write.
	fams := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://a.example.test/api/docs/9", 200),
		h19Ex("bob", "PUT", "http://b.example.test/api/docs/9", 200),
	})
	if len(fams) != 2 {
		t.Fatalf("cross-host families merged: %+v", fams)
	}
	for _, f := range fams {
		if f.CrossWrites != 0 || f.Verdict == VerdictCrossWriteSucceeded {
			t.Fatalf("cross-host write fabricated: %+v", f)
		}
	}
	// Spellings of one origin aggregate.
	for _, pair := range [][2]string{
		{"https://lab:0443/api/docs/9", "https://lab/api/docs/9"},
		{"http://lab.:80/api/docs/9", "http://lab/api/docs/9"},
		{"http://localhost/api/docs/9", "http://127.0.0.1/api/docs/9"},
		{"http://[::1]/api/docs/9", "http://localhost/api/docs/9"},
		{"http://ｌab/api/docs/9", "http://lab/api/docs/9"},
		{"http://user:pass@lab/api/docs/9", "http://lab/api/docs/9"},
	} {
		f := h19Only(t, Analyze([]models.Exchange{
			h19Ex("alice", "GET", pair[0], 200),
			h19Ex("bob", "PUT", pair[1], 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
			t.Fatalf("origin spellings %v split: %+v", pair, f)
		}
		if strings.Contains(f.Detail(), "pass") {
			t.Fatalf("userinfo leaked: %q", f.Detail())
		}
	}
	// Out-of-range port is a malformed recording, not a family.
	if fams := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab:99999/api/docs/9", 200),
	}); len(fams) != 0 {
		t.Fatalf("invalid port inventoried: %+v", fams)
	}
}

func TestH19IDSpellings(t *testing.T) {
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	for _, pair := range [][2]string{
		{"9:cancel", "9"},
		{"9.json", "9"},
		{"{" + uuid + "}", uuid},
		{"urn:uuid:" + uuid, uuid},
		{"９", "9"}, // fullwidth digit
		{"+9", "9"},
		{"0x2a", "42"},
		{"(9)", "9"},
	} {
		f := h19Only(t, Analyze([]models.Exchange{
			h19Ex("alice", "GET", "http://lab/api/docs/"+pair[0], 200),
			h19Ex("bob", "PUT", "http://lab/api/docs/"+pair[1], 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
			t.Fatalf("ID spellings %v split/missed: %+v", pair, f)
		}
	}
	// Prefixed/small-negative IDs name objects too.
	for _, id := range []string{"usr_41", "doc-9", "-42", "inv-2026-001"} {
		f := h19Only(t, Analyze([]models.Exchange{
			h19Ex("alice", "GET", "http://lab/api/docs/"+id, 200),
			h19Ex("bob", "PUT", "http://lab/api/docs/"+id, 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || !strings.Contains(f.Template, "{id}") {
			t.Fatalf("id %q family = %+v", id, f)
		}
		if strings.Contains(fmt.Sprintf("%+v", f), id) {
			t.Fatalf("id %q printed verbatim: %+v", id, f)
		}
	}
}

func TestH19TemplateHygieneLookalikes(t *testing.T) {
	// Bidi/fullwidth route words aggregate with the plain
	// spelling and never ride into the template.
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/do\u202ecs/9", 200),
		h19Ex("bob", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("alice", "GET", "http://lab/api/ｄocs/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || f.Template != "/api/docs/{id}" {
		t.Fatalf("lookalike route split family: %+v", f)
	}
	// Param-wrapped and credential-pair segments never print.
	secret := "sk-live-FAKEFAKEFAKE1234"
	for _, fam := range Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/reset/{"+secret+"}/9", 200),
		h19Ex("alice", "GET", "http://lab/api/password="+secret+"/9", 200),
	}) {
		if strings.Contains(fmt.Sprintf("%+v %s", fam, fam.Detail()), secret) {
			t.Fatalf("secret segment leaked: %+v", fam)
		}
	}
	// Oversized route segment is bounded in the template.
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/"+strings.Repeat("a", 5000)+"/9", 200),
	}))
	if len(f.Template) > 512 {
		t.Fatalf("template unbounded: %d chars", len(f.Template))
	}
}

func TestH19RereadRefusedDoesNotVerify(t *testing.T) {
	exchanges := []models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
		h19Ex("bob", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("alice", "GET", "http://lab/api/docs/9", 403),
	}
	f := h19Only(t, Analyze(exchanges))
	if f.RereadAfterCrossWrite {
		t.Fatalf("refused re-read counted as verification: %+v", f)
	}
	exchanges = append(exchanges, h19Ex("alice", "GET", "http://lab/api/docs/9", 200))
	f = h19Only(t, Analyze(exchanges))
	if !f.RereadAfterCrossWrite {
		t.Fatalf("served re-read missed: %+v", f)
	}
}
