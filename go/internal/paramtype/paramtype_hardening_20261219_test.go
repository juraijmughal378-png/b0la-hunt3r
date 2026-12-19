package paramtype

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: identity/method/param leakage and
// lookalike splitting, cross-host family merging, operator
// vocabulary, malformed-pair carrier loss, JSON-string
// bodies read as form, single embedded-JSON sighting
// fabricating multi-type, template hygiene.

func h19All(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Method + " " + e.Template + " " + e.Param + " " +
			strings.Join(e.Identities, ",") + " " + e.Detail() + "\n")
	}
	return b.String()
}

func TestH19IdentityMethodLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "sk-live-FAKEFAKEFAKE1234", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$ne]=1"},
		{IdentityLabel: "alice@example.test", Method: "Bearer sk-live-FAKEFAKEFAKE1234",
			Status: 200, URL: "https://api.example.test/users?id[$ne]=1"},
		{IdentityLabel: "Alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id=42"},
		{IdentityLabel: "ａｌｉｃｅ", Method: "ＧＥＴ", Status: 200,
			URL: "https://api.example.test/orders?id[value]=42"},
		{IdentityLabel: "alice\u202e", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id[value]=43"},
	})
	all := h19All(entries)
	for _, secret := range []string{"sk-live-FAKEFAKEFAKE1234", "alice@example.test", "\u202e"} {
		if strings.Contains(all, secret) {
			t.Fatalf("leaked %q:\n%s", secret, all)
		}
	}
	// Fullwidth method + lookalike identities must group
	// with the plain spellings: one loud multi-type entry
	// whose identities fold to a single alice.
	by := verdicts(entries)
	e, ok := by[VerdictMultiType+" id"]
	if !ok || !e.Loud {
		t.Fatalf("lookalike spellings split multi-type: %+v", entries)
	}
	if len(e.Identities) != 1 {
		t.Fatalf("identities split: %+v", e.Identities)
	}
}

func TestH19ParamLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/x?id=42"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/x?ｉｄ[value]=42"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/y?alice%40example.test[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/y?password%3Dhunter2secretvalue[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/y?id\u202e[$ne]=1"},
	})
	all := h19All(entries)
	for _, secret := range []string{"alice@example.test", "hunter2secretvalue", "\u202e"} {
		if strings.Contains(all, secret) {
			t.Fatalf("leaked %q:\n%s", secret, all)
		}
	}
	if _, ok := verdicts(entries)[VerdictMultiType+" id"]; !ok {
		t.Fatalf("fullwidth param split multi-type: %+v", entries)
	}
	// Distinct overlong parameter names must not merge
	// into one folded bucket and fabricate multi-type.
	longA := strings.Repeat("a", 70)
	longB := strings.Repeat("b", 70)
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/z?" + longA + "=1"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/z?" + longB + "[value]=1"},
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("distinct long params merged loud: %+v", entries)
		}
	}
}

func TestH19CrossHostNotMulti(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://a.example.test/orders?id=42"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://b.example.test/orders?id[value]=42"},
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("cross-host fabricated loud: %+v", entries)
		}
	}
	// Same host, default-port spelling variant: still loud.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://a.example.test/orders?id=42"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://a.example.test:0443/orders?id[value]=42"},
	})
	if _, ok := verdicts(entries)[VerdictMultiType+" id"]; !ok {
		t.Fatalf("same-host multi-type missed: %+v", entries)
	}
}

func TestH19OperatorVocabulary(t *testing.T) {
	for _, op := range []string{"$not", "$nor", "$elemMatch", "$size", "$all", "$type", "$mod", "$expr"} {
		entries := Analyze(hardURL("https://api.example.test/users?id[" + op + "]=1"))
		if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
			t.Fatalf("operator %s missed: %+v", op, entries)
		}
	}
}

func TestH19CarrierLoss(t *testing.T) {
	// One malformed pair must not discard the whole query.
	entries := Analyze(hardURL("https://api.example.test/users?x=%zz&id[$ne]=1"))
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("malformed query pair discarded operator: %+v", entries)
	}
	// Same for a form body.
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		Status: 200, URL: "https://api.example.test/users",
		RequestBody: "x=%zz&id[$ne]=1"}})
	if _, ok := verdicts(entries)[VerdictOperatorObject+" id"]; !ok {
		t.Fatalf("malformed form pair discarded operator: %+v", entries)
	}
	// A JSON string body is not form data.
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		Status: 200, URL: "https://api.example.test/users",
		RequestBody: `"id[$ne]=1"`}})
	if len(entries) != 0 {
		t.Fatalf("JSON string body read as form: %+v", entries)
	}
	// Leading whitespace in a form body must not split the
	// first parameter name from its plain spelling.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", RequestBody: "user=alice"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://api.example.test/login", RequestBody: " user[name]=bob"},
	})
	if _, ok := verdicts(entries)[VerdictMultiType+" user"]; !ok {
		t.Fatalf("padded form param split multi-type: %+v", entries)
	}
}

func TestH19EmbeddedJSONSingleSighting(t *testing.T) {
	// One embedded-JSON value alone is one family sighting;
	// it must not fabricate a scalar family beside itself.
	entries := Analyze(hardURL(
		"https://api.example.test/search?filter=%7B%22role%22%3A%22admin%22%7D"))
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("single embedded JSON fabricated loud: %+v", entries)
		}
	}
	// Embedded beside a plain scalar in one exchange is
	// still two families.
	entries = Analyze(hardURL(
		"https://api.example.test/search?filter=recent&filter=%7B%22role%22%3A%22admin%22%7D"))
	if _, ok := verdicts(entries)[VerdictMultiType+" filter"]; !ok {
		t.Fatalf("embedded+plain multi-type missed: %+v", entries)
	}
}

func TestH19TemplateHygiene(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?id=42"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://api.example.test/ｏｒｄｅｒｓ?id[value]=42"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/pro\u202ejects?x[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/" + strings.Repeat("a", 500) + "?x[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/password=hunter2secretvalue?x[$ne]=1"},
	})
	if _, ok := verdicts(entries)[VerdictMultiType+" id"]; !ok {
		t.Fatalf("fullwidth route split multi-type: %+v", entries)
	}
	all := h19All(entries)
	if strings.Contains(all, "\u202e") || strings.Contains(all, "hunter2secretvalue") ||
		strings.Contains(all, strings.Repeat("a", 500)) {
		t.Fatalf("template leakage/spoofing:\n%s", all)
	}
}
