package signals

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 17A hardening: token leak at the roll-up boundary.
// The pre-filter was not a superset of the shared path
// rule (upper+lower-only tokens and short JWTs leaked),
// and prose shapes the path rule keeps as route structure
// (16+ mixed-class, 24+ two-class, separator-split or
// slug-embedded values, context-named short values)
// leaked with them. Every planted value below is
// assembled at runtime from short parts — no
// credential-shaped literal sits in this file.
func w17aJoin(parts ...string) string { return strings.Join(parts, "") }

func TestWave17ACleanSignalFieldTokenLeaks(t *testing.T) {
	upperLower := w17aJoin("QwErTyUi", "OpAsDfGh", "JkLzXcVb", "NmQwErTy", "UiOp")
	lowerDigit := w17aJoin("q7w8e9r0", "t1y2u3i4", "o5p6a7s8", "d9f0")
	mixed20 := w17aJoin("Qw3Er5Ty", "7Ui9Op2A", "s4Df")
	mixed12 := w17aJoin("Qw3Er5", "Ty7Ui9")
	jwtShort := w17aJoin("ey", "Jh", ".", "QwEr", ".", "TyUi")

	var pct, entity, fullwidth strings.Builder
	for i := 0; i < len(mixed20); i++ {
		fmt.Fprintf(&pct, "%%%02x", mixed20[i])
		fmt.Fprintf(&entity, "&#%d;", mixed20[i])
		fullwidth.WriteRune(rune(mixed20[i]) + 0xfee0)
	}

	leaks := map[string]string{
		"upper+lower only":  upperLower,
		"lower+digit 28":    lowerDigit,
		"upper+digit 28":    strings.ToUpper(lowerDigit),
		"mixed 20":          mixed20,
		"mixed 20 glued":    "field=" + mixed20,
		"short JWT":         jwtShort,
		"short JWT glued":   "auth:" + jwtShort,
		"short JWT pct dot": strings.ReplaceAll(jwtShort, ".", "%2e"),
		"split halves":      mixed20 + " " + mixed20,
		"nbsp glued":        "id\u00a0" + mixed20 + mixed20,
		"quoted":            `"` + mixed20 + mixed20 + `"`,
		"slug embedded":     "prefix_" + mixed20 + "_suffix",
		"hyphen parts": w17aJoin("Qw3Er5Ty", "-", "7Ui9Op2A", "-",
			"s4Df6Gh8", "-", "Jk0Lz2Xc"),
		"query value":     "/x?token=" + lowerDigit,
		"percent encoded": pct.String(),
		"entity encoded":  entity.String(),
		"fullwidth":       fullwidth.String(),
		"bearer short":    "Bearer " + mixed12,
		"context short":   "token=" + mixed12,
		"context colon":   "api_key:" + mixed12,
	}
	for name, planted := range leaks {
		in := "detail " + planted + " end"
		got := cleanSignalField(in)
		// The planted spelling (or, for split halves, each
		// half) must not survive; a redaction marker must.
		for _, piece := range strings.Fields(planted) {
			if piece == "Bearer" {
				continue // the context word itself may stay
			}
			if strings.Contains(got, piece) {
				t.Errorf("%s: cleanSignalField(%q) leaked %q: %q",
					name, in, piece, got)
			}
		}
		if !strings.Contains(got, "{redacted}") &&
			!strings.Contains(got, "{id}") {
			t.Errorf("%s: cleanSignalField(%q) = %q, want a marker",
				name, in, got)
		}
	}

	// Ordinary prose, verdicts, slugs, templates, hosts,
	// filenames, field names and ID shapes stay identical.
	uuid := w17aJoin("550e8400", "-", "e29b", "-", "41d4", "-",
		"a716", "-", "44665544", "0000")
	objectID := w17aJoin("507f1f77", "bcf86cd7", "99439011")
	for _, in := range []string{
		"cross_identity_key_served",
		"GET /v1/products/search",
		"GET /api/v1/user-profile-settings",
		"password-reset-confirmation",
		"content-security-policy",
		"api.example.test",
		"bundle.min.2026.js",
		"accessTokenValue",
		"bearer auth required",
		"token in URL",
		"identities alice, statuses 200",
		"id " + uuid + " end",
		"id " + objectID + " end",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}

	// End to end: a two-class token as identity label on a
	// served wildcard search never reaches the roll-up.
	found := Collect([]models.Exchange{{
		IdentityLabel: lowerDigit, Method: "GET", Status: 200,
		URL: "https://x.test/search?q=*",
	}}, nil)
	seen := false
	for _, s := range found {
		if s.Module == "searchfilter" {
			seen = true
		}
		if strings.Contains(s.Subject, lowerDigit) ||
			strings.Contains(s.Detail, lowerDigit) {
			t.Fatalf("token identity leaked into roll-up: %+v", s)
		}
	}
	if !seen {
		t.Fatalf("searchfilter signal missing: %+v", found)
	}
}

// Exact-duplicate collapse (2026-12-22 final
// verification): redaction can make two distinct
// findings byte-identical (both object IDs redact to
// {redacted}), and identical exchanges emit the same
// signal twice. Collect must collapse exact duplicates
// so text and JSON counts agree, while signals that
// differ in any field are kept.
func TestCollectCollapsesExactDuplicates(t *testing.T) {
	body := `[{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}, {"id": 5}, {"id": 6}, {"id": 7}, {"id": 8}, {"id": 9}, {"id": 10}, {"id": 11}]`
	exchange := models.Exchange{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "http://127.0.0.1:8888/api/posts", ResponseBody: body,
	}
	found := Collect([]models.Exchange{exchange, exchange}, nil)
	pageable := 0
	seen := map[Signal]bool{}
	for _, s := range found {
		if seen[s] {
			t.Fatalf("exact duplicate survived Collect: %+v in %+v", s, found)
		}
		seen[s] = true
		if s.Module == "pageable" {
			pageable++
		}
	}
	if pageable != 1 {
		t.Fatalf("pageable signals = %d, want 1 deduped: %+v", pageable, found)
	}
}
