package enumeration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: identity/family folding must not
// split one walk (case, fullwidth, homoglyph, format
// characters) or fabricate one (invisible labels, decimal
// segments); secret-shaped labels and over-long segments
// must never print; query-carried IDs must not be masked
// by a constant path number; backslash and loopback /
// trailing-dot host spellings group like a browser sees
// them; prefixed and slug numeric IDs walk.

func h19Walk(identity, urlFmt string, ids ...int) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range ids {
		out = append(out, ex(identity, fmt.Sprintf(urlFmt, id), 200))
	}
	return out
}

func TestH19IdentityFolding(t *testing.T) {
	// Case, word-joiner, soft-hyphen, fullwidth and
	// Cyrillic-homoglyph spellings are one identity:
	// split, no part reaches MinDistinct.
	exchanges := h19Walk("Alice", "http://lab/api/users/%d", 1, 2)
	exchanges = append(exchanges, h19Walk("alice\u2060", "http://lab/api/users/%d", 3)...)
	exchanges = append(exchanges, h19Walk("alice\u00ad", "http://lab/api/users/%d", 4)...)
	exchanges = append(exchanges, h19Walk("\uff41lice", "http://lab/api/users/%d", 5)...)
	exchanges = append(exchanges, h19Walk("\u0430lice", "http://lab/api/users/%d", 6)...)
	e := only(t, Analyze(exchanges))
	if e.Identity != "alice" || e.Verdict != VerdictWalk || e.DistinctIDs != 6 {
		t.Fatalf("identity spellings split the walk: %+v", e)
	}
	// Invisible-only labels are unattributed, exactly
	// like the empty label: they must not aggregate
	// into a fabricated walk.
	for _, label := range []string{"\u2060", "\u202e", "\u00ad", "\u2066\u2069", "\u034f"} {
		if entries := Analyze(h19Walk(label, "http://lab/api/users/%d", 1, 2, 3, 4, 5, 6)); len(entries) != 0 {
			t.Fatalf("invisible label %q fabricated an entry: %+v", label, entries)
		}
	}
}

func TestH19SecretAndLongIdentityLabel(t *testing.T) {
	// A secret-shaped label is tracked but never printed.
	secret := "sk-live-9f8e7d6c5b4a3210"
	e := only(t, Analyze(h19Walk(secret, "http://lab/api/users/%d", 1, 2, 3, 4, 5)))
	if e.Identity != "{redacted}" || strings.Contains(e.Detail(), secret) {
		t.Fatalf("secret label leaked: %+v detail=%q", e, e.Detail())
	}
	// Two different secret labels must not merge under
	// the redaction placeholder into a fabricated walk.
	exchanges := h19Walk(secret, "http://lab/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		h19Walk("ghp_9f8e7d6c5b4a3210fedc", "http://lab/api/users/%d", 4, 5, 6)...)
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("distinct secret labels merged: %+v", entries)
	}
	// An email-shaped label is redacted too.
	e = only(t, Analyze(h19Walk("alice@example.test", "http://lab/api/users/%d", 1, 2, 3, 4, 5)))
	if e.Identity != "{redacted}" || strings.Contains(e.Detail(), "alice@example.test") {
		t.Fatalf("email label leaked: %+v detail=%q", e, e.Detail())
	}
	// An over-long label is bounded in output.
	long := strings.Repeat("a", 500)
	e = only(t, Analyze(h19Walk(long, "http://lab/api/users/%d", 1, 2, 3, 4, 5)))
	if len([]rune(e.Identity)) > 129 || strings.Contains(e.Detail(), long) {
		t.Fatalf("long label unbounded: identity runes=%d", len([]rune(e.Identity)))
	}
}

func TestH19FamilyFoldingAndLeakage(t *testing.T) {
	// Format characters and fullwidth letters in a
	// route segment must not split the family, and no
	// bidi/format character may reach Family/Detail.
	urls := []string{
		"http://lab/api/projects/1",
		"http://lab/api/pro\u200bjects/2",
		"http://lab/api/pro\u2060jects/3",
		"http://lab/api/\uff50rojects/4",
		"http://lab/api/\u202eprojects/5",
		"http://lab/api/projects/6",
	}
	exchanges := []models.Exchange{}
	for _, u := range urls {
		exchanges = append(exchanges, ex("alice", u, 200))
	}
	e := only(t, Analyze(exchanges))
	if e.Family != "/api/projects/{id}" || e.Verdict != VerdictWalk || e.DistinctIDs != 6 {
		t.Fatalf("family spellings split: %+v", e)
	}
	for _, r := range e.Family + e.Detail() {
		if r == 0x200b || r == 0x2060 || r == 0x202e {
			t.Fatalf("format character reached output: %q", e.Family)
		}
	}
	// Secret-shaped segments before the numeric ID fold,
	// including param-wrapped and name=value / name:value
	// spellings with no digit to trip the short-ID rule.
	for _, seg := range []string{
		"{sk-live-abcdef}", "password=secretvalue",
		"token:abcdef", "sk-live-abcdef",
	} {
		e := only(t, Analyze(h19Walk("alice",
			"http://lab/api/"+seg+"/users/%d", 1, 2, 3, 4, 5)))
		if strings.Contains(e.Family, "secretvalue") ||
			strings.Contains(e.Family, "sk-live") ||
			strings.Contains(e.Family, "abcdef") {
			t.Errorf("family %q leaks segment %q", e.Family, seg)
		}
	}
	// An over-long segment is bounded, never printed whole.
	long := strings.Repeat("a", 5000)
	e = only(t, Analyze(h19Walk("alice",
		"http://lab/api/"+long+"/users/%d", 1, 2, 3, 4, 5)))
	if len(e.Family) > 300 || strings.Contains(e.Family, long) {
		t.Fatalf("long segment unbounded in family: len=%d", len(e.Family))
	}
}

func TestH19DecimalSegmentsAreNotIDs(t *testing.T) {
	// 1.5, 2.5, ... are decimal values, not integer IDs
	// 1, 2, ... with an extension: no walk may be
	// fabricated from the integer part.
	exchanges := []models.Exchange{}
	for i := 1; i <= 6; i++ {
		exchanges = append(exchanges,
			ex("alice", fmt.Sprintf("http://lab/api/users/%d.5", i), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("decimal segments fabricated a walk: %+v", entries)
	}
	// A real extension suffix still walks.
	e := only(t, Analyze(h19Walk("alice", "http://lab/api/users/%d.json", 1, 2, 3, 4, 5)))
	if e.Verdict != VerdictWalk {
		t.Fatalf(".json ID walk missed: %+v", e)
	}
}

func TestH19PrefixedAndSlugIDs(t *testing.T) {
	// Prefixed numeric IDs (user-1, doc_1) walk.
	for _, format := range []string{
		"http://lab/api/users/user-%d",
		"http://lab/api/documents/doc_%d",
		"http://lab/api/posts/%d-hello-world",
	} {
		entries := Analyze(h19Walk("alice", format, 1, 2, 3, 4, 5))
		if len(entries) != 1 || entries[0].Verdict != VerdictWalk || entries[0].DistinctIDs != 5 {
			t.Errorf("%s walk missed: %+v", format, entries)
		}
	}
	// A date segment is not a slug ID.
	exchanges := []models.Exchange{}
	for day := 1; day <= 6; day++ {
		exchanges = append(exchanges, ex("alice",
			fmt.Sprintf("http://lab/api/archive/2026-12-%02d", day), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("date segments fabricated a walk: %+v", entries)
	}
}

func TestH19QueryIDCarriers(t *testing.T) {
	// A constant non-final path number (tenant) must not
	// mask a varying query-carried object ID.
	e := only(t, Analyze(h19Walk("alice",
		"http://lab/api/tenants/9/users?id=%d", 1, 2, 3, 4, 5, 6)))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 6 {
		t.Fatalf("query ID masked by tenant number: %+v", e)
	}
	// A final path ID still wins over a constant query ID.
	e = only(t, Analyze(h19Walk("alice",
		"http://lab/api/users/%d?id=99", 1, 2, 3, 4, 5)))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 5 || e.Family != "/api/users/{id}" {
		t.Fatalf("final path ID lost to query: %+v", e)
	}
	// Generic *_id / *Id / *ID and case-variant ID
	// parameters carry walks; a lookalike name does not.
	for _, format := range []string{
		"http://lab/api/documents?document_id=%d",
		"http://lab/api/accounts?accountId=%d",
		"http://lab/api/accounts?accountID=%d",
		"http://lab/api/users?ID=%d",
		"http://lab/api/users?Id=%d",
	} {
		entries := Analyze(h19Walk("alice", format, 1, 2, 3, 4, 5))
		if len(entries) != 1 || entries[0].Verdict != VerdictWalk {
			t.Errorf("%s walk missed: %+v", format, entries)
		}
	}
	if entries := Analyze(h19Walk("alice",
		"http://lab/api/users?valid=%d", 1, 2, 3, 4, 5)); len(entries) != 0 {
		t.Fatalf("lookalike query name fabricated a walk: %+v", entries)
	}
}

func TestH19BackslashAndHostSpellings(t *testing.T) {
	// Browsers treat backslash as a path separator on
	// http(s) URLs, including the percent-encoded form.
	exchanges := []models.Exchange{}
	for _, u := range []string{
		`http://lab/api\users\1`,
		`http://lab/api\users\2`,
		"http://lab/api%5cusers%5c3",
		"http://lab/api/users/4",
		"http://lab/api/users/5",
		"http://lab/api/users/6",
	} {
		exchanges = append(exchanges, ex("alice", u, 200))
	}
	e := only(t, Analyze(exchanges))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 6 {
		t.Fatalf("backslash spellings split the walk: %+v", e)
	}
	// Trailing-dot and loopback host spellings are one
	// origin; split, neither half reaches MinDistinct.
	exchanges = h19Walk("alice", "http://lab./api/users/%d", 1, 2, 3)
	exchanges = append(exchanges, h19Walk("alice", "http://lab/api/users/%d", 4, 5, 6)...)
	if e := only(t, Analyze(exchanges)); e.DistinctIDs != 6 {
		t.Fatalf("trailing-dot host split: %+v", e)
	}
	exchanges = h19Walk("alice", "http://localhost/api/users/%d", 1, 2)
	exchanges = append(exchanges, h19Walk("alice", "http://127.0.0.1/api/users/%d", 3, 4)...)
	exchanges = append(exchanges, h19Walk("alice", "http://[::1]/api/users/%d", 5, 6)...)
	if e := only(t, Analyze(exchanges)); e.DistinctIDs != 6 || e.Verdict != VerdictWalk {
		t.Fatalf("loopback spellings split: %+v", e)
	}
}
