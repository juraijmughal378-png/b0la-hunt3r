package versiondrift

// Hardening 2026-12-19: format/control/fullwidth spellings
// splitting families or spoofing reports, secret-shaped
// identity labels and methods leaking into output, origin
// spelling splits (leading-zero ports), malformed ports
// fabricating families, unbounded variant/segment length,
// and cross-origin sort nondeterminism.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func renderedAll(families []Family) string {
	var b strings.Builder
	for _, f := range families {
		b.WriteString(f.Template)
		b.WriteString(f.Detail())
		for _, v := range f.Variants {
			b.WriteString(v.Name)
			b.WriteString(strings.Join(v.Identities, ","))
			b.WriteString(strings.Join(v.Methods, ","))
		}
	}
	return b.String()
}

func TestH19FormatCharsInPathDoNotSplitOrSpoof(t *testing.T) {
	// Bidi override / zero-width / soft hyphen inside a
	// route word must neither split the family (missed
	// asymmetry) nor ride into the template (report
	// spoofing).
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/us\u202eers/4", 200),
		ex("alice", "GET", "http://lab/api/v1/pro\u200bjects/4", 200),
		ex("alice", "GET", "http://lab/api/v2/projects/4", 403),
		ex("alice", "GET", "http://lab/api/v1/repo\u00adrts/4", 200),
		ex("alice", "GET", "http://lab/api/v2/reports/4", 403),
	})
	if len(families) != 3 {
		t.Fatalf("families = %+v, want 3 grouped families", families)
	}
	for _, fam := range families {
		if fam.Verdict != VerdictAsymmetry {
			t.Errorf("family %s verdict = %s, want asymmetry", fam.Template, fam.Verdict)
		}
	}
	rendered := renderedAll(families)
	for _, bad := range []string{"\u202e", "\u200b", "\u00ad"} {
		if strings.Contains(rendered, bad) {
			t.Errorf("format char %q leaked into %q", bad, rendered)
		}
	}
	// Percent-encoded control characters in a segment
	// must not inject lines or NULs into the report.
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/docs%0aFAKE-LINE/4", 200),
		ex("alice", "GET", "http://lab/api/v2/docs%00x/4", 403),
		ex("alice", "GET", "http://lab/api/v1/docs/4", 200),
		ex("alice", "GET", "http://lab/api/v2/docs/4", 403),
	})
	rendered = renderedAll(families)
	if strings.ContainsAny(rendered, "\n\r\x00") {
		t.Fatalf("control char leaked into %q", rendered)
	}
}

func TestH19FullwidthAndHomoglyphSpellingsGroup(t *testing.T) {
	// Fullwidth version segment and route word, and a
	// Cyrillic homoglyph identity, are the same variant /
	// route / identity as their ASCII spellings (shadow
	// precedent); splitting them misses the asymmetry.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/ｖ２/users/4", 403),
		ex("alice", "GET", "http://lab/api/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1/ｕｓｅｒｓ/4", 200),
		ex("аlice", "GET", "http://lab/api/v2/users/4", 403),
	})
	if len(families) != 1 {
		t.Fatalf("families = %+v, want one grouped family", families)
	}
	f := families[0]
	if f.Template != "/api/users/{id}" || f.Verdict != VerdictAsymmetry {
		t.Fatalf("family = %+v, want asymmetry on /api/users/{id}", f)
	}
	// The fullwidth v2 row joins the v2 variant (2 hits),
	// it is not dropped as a separate unversioned route.
	for _, v := range f.Variants {
		if v.Name == "v2" && v.Hits != 2 {
			t.Errorf("v2 hits = %d, want 2 (fullwidth spelling grouped)", v.Hits)
		}
	}
	for _, v := range f.Variants {
		if !reflect.DeepEqual(v.Identities, []string{"alice"}) {
			t.Errorf("variant %s identities = %q, want [alice]", v.Name, v.Identities)
		}
	}
}

func TestH19IdentityLabelSecretAndFolding(t *testing.T) {
	// Case and format-char spellings of one identity
	// aggregate; a secret-shaped label (bare or glued)
	// never prints.
	f := only(t, Analyze([]models.Exchange{
		ex("Alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice\u2066", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice\u00ad", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
	}))
	for _, v := range f.Variants {
		if !reflect.DeepEqual(v.Identities, []string{"alice"}) {
			t.Errorf("variant %s identities = %q, want [alice]", v.Name, v.Identities)
		}
	}
	for _, label := range []string{
		"sk-live-9f8e7d6c5b4a3b2c",
		"alice:sk-live-9f8e7d6c5b4a3b2c",
		"alice/sk-live-9f8e7d6c5b4a3b2c",
		"ghp_9f8e7d6c5b4a3b2c1d0e",
	} {
		families := Analyze([]models.Exchange{
			ex(label, "GET", "http://lab/api/v1/users/4", 200),
			ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		})
		rendered := renderedAll(families)
		if strings.Contains(rendered, "9f8e7d6c") || strings.Contains(rendered, "sk-live") ||
			strings.Contains(rendered, "ghp_") {
			t.Errorf("label %q leaked into %q", label, rendered)
		}
	}
}

func TestH19MethodSecretFullwidthAndLength(t *testing.T) {
	// A credential recorded as the method must not print
	// (even upper-cased), a fullwidth method aggregates
	// with its ASCII spelling, and method length is
	// bounded.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "sk-live-9f8e7d6c5b4a3b2c", "http://lab/api/v1/users/4", 200),
		ex("alice", "ＧＥＴ", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", strings.Repeat("X", 500), "http://lab/api/v2/users/4", 403),
	}))
	rendered := renderedAll([]Family{f})
	if strings.Contains(strings.ToLower(rendered), "9f8e7d6c") ||
		strings.Contains(strings.ToLower(rendered), "sk-live") {
		t.Fatalf("method secret leaked into %q", rendered)
	}
	for _, v := range f.Variants {
		for _, m := range v.Methods {
			if len(m) > 32 {
				t.Errorf("variant %s method length %d unbounded: %q", v.Name, len(m), m)
			}
		}
		if v.Name == "v1" && !reflect.DeepEqual(v.Methods, []string{"GET", "{redacted}"}) &&
			!reflect.DeepEqual(v.Methods, []string{"GET"}) {
			t.Errorf("v1 methods = %q, want GET plus redacted/dropped secret", v.Methods)
		}
	}
}

func TestH19OriginPortSpellings(t *testing.T) {
	// Leading-zero port spellings are the same service:
	// :0443 is the https default, :08443 is :8443.
	// Splitting them misses the asymmetry.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.example.test:0443/api/v2/users/4", 403),
		ex("alice", "GET", "https://lab.example.test/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("default-port spelling split: %+v", f)
	}
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.example.test:08443/api/v2/users/4", 403),
		ex("alice", "GET", "https://lab.example.test:8443/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("non-default port spelling split: %+v", f)
	}
	// An out-of-range port is not a recording of a real
	// service; it must not fabricate a family.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.example.test:99999/api/v2/users/4", 403),
		ex("alice", "GET", "https://lab.example.test:99999/api/users/4", 200),
	})
	if len(families) != 0 {
		t.Fatalf("bogus port fabricated family: %+v", families)
	}
}

func TestH19UnboundedVariantAndSegmentLength(t *testing.T) {
	// A version segment with thousands of digits and a
	// multi-kilobyte route segment must not bloat the
	// report verbatim.
	hugeVersion := "v" + strings.Repeat("9", 5000)
	hugeSegment := strings.Repeat("a", 5000)
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/"+hugeVersion+"/users/4", 403),
		ex("alice", "GET", "http://lab/api/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1/"+hugeSegment+"/4", 200),
		ex("alice", "GET", "http://lab/api/v2/"+hugeSegment+"/4", 403),
	})
	rendered := renderedAll(families)
	if strings.Contains(rendered, strings.Repeat("9", 100)) ||
		strings.Contains(rendered, strings.Repeat("a", 200)) {
		t.Fatalf("unbounded segment printed verbatim (rendered %d bytes)", len(rendered))
	}
	for _, fam := range families {
		if len(fam.Template) > 512 {
			t.Errorf("template length %d unbounded", len(fam.Template))
		}
		for _, v := range fam.Variants {
			if len(v.Name) > 32 {
				t.Errorf("variant name length %d unbounded", len(v.Name))
			}
		}
	}
}

func TestH19CrossOriginSortDeterminism(t *testing.T) {
	// Same template and verdict on two origins: output
	// order must not depend on map iteration.
	input := []models.Exchange{
		ex("alice", "GET", "https://a.example.test/api/v1/users/4", 200),
		ex("alice", "GET", "https://a.example.test/api/v2/users/4", 403),
		ex("bob", "GET", "https://b.example.test/api/v1/users/4", 200),
		ex("bob", "GET", "https://b.example.test/api/v2/users/4", 403),
	}
	first := Analyze(input)
	if len(first) != 2 {
		t.Fatalf("families = %+v, want 2 origins", first)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d order differs:\n%+v\n%+v", i, got, first)
		}
	}
}
