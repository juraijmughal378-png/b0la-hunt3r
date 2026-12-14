package styleguard

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// @import references that cannot be classified as http(s)
// stylesheet loads are ignored, not inventoried: a
// non-http(s) scheme, an unparseable reference, and an
// http(s) reference with no host. A valid import beside
// them is still recorded, and the same holds for plain
// url() references on an https page.
func TestHardeningUnclassifiableImportsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", `<style>
			@import "ftp://cdn.other.test/theme.css";
			@import "%zz.css";
			@import "https:///theme.css";
			@import "javascript:alert(1)";
			@import "/base.css";
			body { background: url(ftp://cdn.other.test/bg.png); }
			div { background: url(%zz); }
			span { background: url(https:///bg.png); }
		</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginImport ||
		entries[0].Hits != 1 ||
		entries[0].Shapes[0] != "style-block:import:same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

// A set of quiet same-method entries orders by template,
// and entries sharing method and template order by
// verdict. Each homogeneous set forces the comparator
// down the branch under test.
func TestHardeningSortTemplateThenVerdict(t *testing.T) {
	var exchanges []models.Exchange
	for i := 11; i >= 0; i-- {
		exchanges = append(exchanges, page(
			fmt.Sprintf("https://app.example.test/p%02d", i),
			`<style>@import "/base.css";</style>`))
	}
	entries := Analyze(exchanges)
	if len(entries) != 12 {
		t.Fatalf("entries = %+v", entries)
	}
	for i, e := range entries {
		if want := fmt.Sprintf("/p%02d", i); e.Template != want {
			t.Fatalf("entries[%d].Template = %q, want %q (all: %+v)",
				i, e.Template, want, entries)
		}
	}

	// Same method and template, quiet verdicts only: the
	// verdict tiebreak decides the order.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/same",
			`<style>@import "/base.css";
			@import "https://fonts.other.test/f.css";
			body { background: url(http://cdn.other.test/bg.png); }</style>`),
	})
	if len(entries) != 3 ||
		entries[0].Verdict != VerdictCrossOriginImport ||
		entries[1].Verdict != VerdictHTTPURLInHTTPS ||
		entries[2].Verdict != VerdictSameOriginImport {
		t.Fatalf("verdict-order entries = %+v", entries)
	}
}
