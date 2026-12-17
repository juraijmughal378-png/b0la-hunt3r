package workflow

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 62. Angles: identity/method padding must
// aggregate instead of fabricating a second identity (and an
// unnamed recording must not prove a cross), matrix-parameter
// and name=value session values must never reach a template,
// encoded spellings of one route must merge while lookalikes
// stay quiet, cross-host / cross-tenant grouping must not
// fabricate a cross verdict, and control characters must not
// inject lines into a template or Detail.

// Padding around an identity label or a method is recording
// noise, not a second identity or a non-state-changing verb.
// An empty/whitespace label is an unknown identity: it counts
// as served, but it cannot prove a cross-identity verdict and
// is not listed in ServedBy. Case still distinguishes labels.
func TestWave62IdentityAndMethodPaddingAggregation(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex(" alice ", " POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "post ", "http://lab/orders/1001/cancel", 200),
		ex("\talice\n", "\tPoSt\n", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.Hits != 3 || entry.Served != 3 || entry.CrossObjects != 0 ||
		entry.Verdict != VerdictServed || !reflect.DeepEqual(entry.ServedBy, []string{"alice"}) {
		t.Fatalf("padded identity/method entry = %+v, want one identity, no cross", entry)
	}
	// Unnamed next to named is not a proven cross.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("", "POST", "http://lab/orders/1001/cancel", 200),
		ex("   ", "POST", "http://lab/orders/1001/cancel", 200),
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.Served != 3 || entry.CrossObjects != 0 || entry.Verdict != VerdictServed ||
		!reflect.DeepEqual(entry.ServedBy, []string{"alice"}) {
		t.Fatalf("unnamed+named entry = %+v, want served, no cross, ServedBy [alice]", entry)
	}
	// Only unnamed recordings: served, but nobody to list.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("", "POST", "http://lab/orders/1001/cancel", 200),
		ex(" \t ", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.Served != 2 || entry.CrossObjects != 0 || len(entry.ServedBy) != 0 ||
		entry.Verdict != VerdictServed {
		t.Fatalf("unnamed-only entry = %+v, want served with empty ServedBy", entry)
	}
	// Case variants remain distinct identities.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("Alice", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.CrossObjects != 1 || entry.Verdict != VerdictCrossServed {
		t.Fatalf("case-variant identities = %+v, want cross", entry)
	}
	// Padding is trimmed, but a method with internal junk is
	// still not a state-changing verb.
	for _, method := range []string{"PO ST", "POST\nFAKE", "POSTS", " POST X"} {
		if entries := Analyze([]models.Exchange{
			ex("alice", method, "http://lab/orders/1001/cancel", 200),
		}); len(entries) != 0 {
			t.Errorf("method %q: entries = %+v, want none", method, entries)
		}
	}
}

// Matrix parameters (;jsessionid=...) and name=value segments
// carry session/identifier values: the value half must never
// print in a template or Detail, and a matrix parameter must
// not hide the transition or the object ID in front of it.
// ID values glued to an extension, a hyphen part, or a minus
// sign fold the same way a bare ID segment does.
func TestWave62MatrixAndSessionValuesNeverInTemplate(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001;jsessionid=SECRETVALUE123/cancel;foo=bar", 200),
		ex("bob", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.Template != "/orders/{id}/cancel" || entry.CrossObjects != 1 ||
		entry.Verdict != VerdictCrossServed {
		t.Fatalf("matrix-param entry = %+v, want merged cross on clean template", entry)
	}
	for _, leaked := range []string{"SECRETVALUE123", "jsessionid", "foo=bar", "1001"} {
		if strings.Contains(entry.Template, leaked) || strings.Contains(entry.Detail(), leaked) {
			t.Errorf("%q leaked into template %q / detail %q", leaked, entry.Template, entry.Detail())
		}
	}
	// Encoded matrix separator (%3b) decodes before parsing,
	// so it is stripped the same way.
	template, transition, objectID := parsePath("http://lab/orders/1001/cancel%3bjsessionid%3dSECRETVALUE123")
	if template != "/orders/{id}/cancel" || transition != "cancel" || objectID != "1001" {
		t.Fatalf("encoded matrix parse = (%q, %q, %q)", template, transition, objectID)
	}
	// A short session value in a name=value segment is not
	// token-shaped, but it is still a value: redact it, keep
	// the name as route structure, and do not treat it as an
	// object (no cross can be proven from it).
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/session=abc12345/cancel", 200),
		ex("bob", "POST", "http://lab/orders/session=xyz98765/cancel", 200),
	}))
	if entry.Template != "/orders/session={redacted}/cancel" || entry.DistinctObjects != 0 ||
		entry.CrossObjects != 0 || strings.Contains(entry.Detail(), "abc12345") ||
		strings.Contains(entry.Detail(), "xyz98765") {
		t.Fatalf("name=value entry = %+v detail %q", entry, entry.Detail())
	}
	// Glued ID shapes fold and still identify the object.
	for _, tc := range []struct{ segment, template, objectID string }{
		{"1001.json", "/orders/{id}.json/cancel", "1001"},
		{"-1001", "/orders/{id}/cancel", "-1001"},
		{"order-1001", "/orders/order-{id}/cancel", "1001"},
	} {
		template, transition, objectID := parsePath("http://lab/orders/" + tc.segment + "/cancel")
		if template != tc.template || transition != "cancel" || objectID != tc.objectID {
			t.Errorf("segment %q: parse = (%q, %q, %q), want (%q, cancel, %q)",
				tc.segment, template, transition, objectID, tc.template, tc.objectID)
		}
	}
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001-cancel", 200),
		ex("bob", "POST", "http://lab/orders/1001-cancel", 200),
	}))
	if entry.Template != "/orders/{id}-cancel" || entry.CrossObjects != 1 ||
		strings.Contains(entry.Template, "1001") {
		t.Fatalf("hyphen-glued ID entry = %+v, want folded cross", entry)
	}
}

// Encoded/obfuscated spellings of the same route merge:
// backslash separators, a tab browsers strip from the URL,
// an encoded hyphen, and case variants of the transition
// word and of hex object IDs. Lookalikes stay quiet: a
// transition word with a suffix, double encoding, homoglyph
// or zero-width spellings, an extension, a name=value action,
// or a matrix parameter with no route word in front of it.
func TestWave62EncodedSpellingsAndLookalikesQuiet(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", `http://lab/orders%5c1001%5ccancel`, 200),
		ex("carol", "POST", "http://lab/orders/1001/can\tcel", 200),
	}))
	if entry.Template != "/orders/{id}/cancel" || entry.CrossObjects != 1 ||
		!reflect.DeepEqual(entry.ServedBy, []string{"alice", "bob", "carol"}) {
		t.Fatalf("obfuscated-spelling entry = %+v, want one merged cross", entry)
	}
	// Transition-word case canonicalises in the template, so
	// CANCEL and cancel are one route and can cross.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/force%2dCANCEL", 200),
		ex("bob", "POST", "http://lab/orders/1001/force-cancel", 200),
	}))
	if entry.Template != "/orders/{id}/force-cancel" || entry.CrossObjects != 1 {
		t.Fatalf("transition-case entry = %+v, want merged cross", entry)
	}
	// Hex object IDs are case-insensitive identifiers: the
	// upper/lower spellings of one UUID or ObjectId merge.
	for _, pair := range [][2]string{
		{"550E8400-E29B-41D4-A716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
		{"507F1F77BCF86CD799439011", "507f1f77bcf86cd799439011"},
	} {
		entry = hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/orders/"+pair[0]+"/cancel", 200),
			ex("bob", "POST", "http://lab/orders/"+pair[1]+"/cancel", 200),
		}))
		if entry.DistinctObjects != 1 || entry.CrossObjects != 1 {
			t.Errorf("hex case pair %q/%q: entry = %+v, want one crossed object", pair[0], pair[1], entry)
		}
	}
	for _, rawURL := range []string{
		"http://lab/orders/1001/cancellation",
		"http://lab/orders/1001/cancel2",
		"http://lab/orders/1001/xcancel",
		"http://lab/orders/1001/cancel.json",
		"http://lab/orders/1001/%2563ancel",    // double-encoded
		"http://lab/orders/1001/ｃancel",        // fullwidth homoglyph
		"http://lab/orders/1001/can\u200bcel",  // zero-width joiner
		"http://lab/orders/1001/action=cancel", // name=value, not a route word
		"http://lab/orders/1001/;cancel",       // matrix param only
		"http://lab/orders/1001/cancel%20now",  // encoded space
		"http://lab/orders/1001/cancel%00",     // trailing NUL
		"http://lab/orders/1001/cancel%0a",     // trailing newline
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)}); len(entries) != 0 {
			t.Errorf("lookalike %q: entries = %+v, want none", rawURL, entries)
		}
	}
}

// The same path on two hosts is two object spaces: grouping
// by path alone fabricates a cross out of two unrelated
// objects that share a trailing ID. Host spelling (case,
// trailing dot, default port) still merges, a relative URL
// (unknown host) groups separately, and ancestor ID segments
// scope the object, so cross-tenant IDs do not cross either.
func TestWave62CrossHostAndTenantScopeNoFabricatedCross(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/orders/1001/cancel", 200),
		ex("bob", "POST", "http://other.example.test:8443/orders/1001/cancel", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host entries = %+v, want 2 separate", entries)
	}
	for _, e := range entries {
		if e.Template != "/orders/{id}/cancel" || e.CrossObjects != 0 ||
			e.Verdict != VerdictServed || e.Hits != 1 {
			t.Fatalf("cross-host entry = %+v, want served, no cross", e)
		}
		if !strings.Contains(e.Detail(), e.Host+"/orders/{id}/cancel") {
			t.Fatalf("detail %q does not name its host %q", e.Detail(), e.Host)
		}
	}
	if entries[0].Host != "api.example.test" || entries[1].Host != "other.example.test:8443" {
		t.Fatalf("hosts = %q, %q, want sorted api/other:8443", entries[0].Host, entries[1].Host)
	}
	// Same host, different spellings: case, trailing dot and
	// the scheme's default port are one host and do cross.
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://LAB.example.test.:443/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab.example.test/orders/1001/cancel", 200),
	}))
	if entry.Host != "lab.example.test" || entry.CrossObjects != 1 {
		t.Fatalf("same-host spellings = %+v, want merged cross", entry)
	}
	// Unknown host (relative URL) does not merge with a known
	// one, so it cannot fabricate a cross either.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "orders/1001/cancel", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("relative+absolute entries = %+v, want 2", entries)
	}
	for _, e := range entries {
		if e.CrossObjects != 0 {
			t.Fatalf("relative+absolute entry crossed: %+v", e)
		}
	}
	// Ancestor IDs scope the object: same order ID under two
	// tenants is two objects; under one tenant it crosses.
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/tenants/111/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/tenants/222/orders/1001/cancel", 200),
	}))
	if entry.DistinctObjects != 2 || entry.CrossObjects != 0 || entry.Verdict != VerdictServed {
		t.Fatalf("cross-tenant entry = %+v, want 2 objects, no cross", entry)
	}
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/tenants/111/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/tenants/111/orders/1001/cancel", 200),
	}))
	if entry.DistinctObjects != 1 || entry.CrossObjects != 1 {
		t.Fatalf("same-tenant entry = %+v, want one crossed object", entry)
	}
	// Determinism: reversed input, identical output, hosts
	// included in the ordering tiebreak.
	mixed := []models.Exchange{
		ex("alice", "POST", "https://b.example.test/orders/1001/cancel", 200),
		ex("bob", "POST", "https://a.example.test/orders/1001/cancel", 403),
		ex("alice", "POST", "https://a.example.test/orders/1002/refund", 200),
		ex("bob", "POST", "https://a.example.test/orders/1002/refund", 200),
		ex("carol", "POST", "orders/1003/approve", 500),
	}
	first := Analyze(mixed)
	reversed := make([]models.Exchange, len(mixed))
	for i, e := range mixed {
		reversed[len(mixed)-1-i] = e
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input changed output:\n got %+v\nwant %+v", got, first)
	}
}

// Control characters decoded from %0a/%0d/%1b/%00 segments or
// carried in an identity label must not inject extra lines
// (or terminal escapes) into a template or Detail; they
// render as visible %XX escapes. Empty/malformed inputs stay
// quiet, and deeply percent-nested or huge segments neither
// hang (quadratic decode) nor print verbatim.
func TestWave62ControlInjectionAndHugeInputs(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice\nforged line", "POST", "http://lab/foo%0abar%0d%1b[31m%00/orders/1001/cancel", 200),
	}))
	for _, bad := range []string{"\n", "\r", "\x1b", "\x00"} {
		if strings.Contains(entry.Template, bad) || strings.Contains(entry.Detail(), bad) {
			t.Fatalf("control %q survived in template %q / detail %q", bad, entry.Template, entry.Detail())
		}
	}
	if !strings.Contains(entry.Template, "foo%0abar%0d%1b[31m%00") {
		t.Fatalf("template = %q, want controls as %%XX escapes", entry.Template)
	}
	if !strings.Contains(entry.Detail(), "served to alice forged line") {
		t.Fatalf("detail = %q, want collapsed identity on one line", entry.Detail())
	}
	// Detail itself is safe even for a hand-built entry.
	manual := Entry{
		Host: "lab\nforged", Template: "/orders/{id}/cancel\rforged",
		Transitions: []string{"cancel"}, Hits: 1, Served: 1,
		ServedBy: []string{"alice\nforged"},
	}.Detail()
	if strings.ContainsAny(manual, "\n\r") {
		t.Fatalf("manual Detail injected a line: %q", manual)
	}
	for _, rawURL := range []string{
		"", " ", "/", "http://lab", "://bad url",
		"http://lab/orders/%zz/cancel", "http://lab/orders/1001/%",
		"http://lab/orders/1001/cancel\x00", "\x00\x01\x02",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "POST", rawURL, 200)}); len(entries) != 0 {
			t.Errorf("malformed %q: entries = %+v, want none", rawURL, entries)
		}
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(nil) = %#v, want non-nil empty", got)
	}
	// Deeply percent-nested segment: one decode layer per
	// recursion in the shared token rule made this quadratic
	// (seconds at this size); it must fold, not print, and
	// return promptly.
	nested := "%25" + strings.Repeat("25", 20000) + "63ancel"
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel/"+nested, 200),
	}))
	if entry.Template != "/orders/{id}/cancel/{redacted}" {
		t.Fatalf("nested-encoding template = %.80q..., want folded {redacted}", entry.Template)
	}
	// Many segments and a huge identity label stay linear and
	// exact; the label is whitespace-collapsed, not truncated
	// into a different identity.
	bigLabel := strings.Repeat("alice ", 20000)
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex(bigLabel, "POST", "http://lab/"+strings.Repeat("seg/", 20000)+"1001/cancel", 200),
	}))
	if entry.Hits != 1 || entry.Served != 1 || len(entry.ServedBy) != 1 ||
		entry.ServedBy[0] != strings.TrimSpace(bigLabel) {
		t.Fatalf("huge-input entry hits/served/servedBy = %d/%d/%d labels",
			entry.Hits, entry.Served, len(entry.ServedBy))
	}
	if !strings.HasSuffix(entry.Template, "/{id}/cancel") {
		t.Fatalf("huge template suffix = %.40q", entry.Template[len(entry.Template)-40:])
	}
}
