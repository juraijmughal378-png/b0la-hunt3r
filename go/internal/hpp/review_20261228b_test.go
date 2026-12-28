package hpp

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: duplicate elements in
// an XML body were never parsed, so the XML spelling of
// ?id=1&id=2 evaded the inventory entirely (declared by
// content-type or inferred from shape).
func TestReview20261228bXMLBodyDuplicates(t *testing.T) {
	for _, e := range []models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/a",
			200, `<request><id>1001</id><id>2002</id></request>`,
			"application/xml"),
		ex("alice", "POST", "https://api.example.test/v1/a",
			200, `<?xml version="1.0"?><request><id>1001</id><id>2002</id></request>`),
	} {
		entries := Analyze([]models.Exchange{e})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Param != "id" || entries[0].Source != SourceBody {
			t.Fatalf("XML duplicate evaded: %+v", entries)
		}
	}
	// Cross-source: query id against XML body id.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a?id=1001",
			200, `<request><id>2002</id></request>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossSource {
		t.Fatalf("query/XML collision evaded: %+v", entries)
	}
	// Positive controls: same-value XML duplicates, a
	// repeated list item (nested, not a top-level field)
	// and a non-security duplicate staying quiet.
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a",
			200, `<request><id>1001</id><id>1001</id></request>`),
	}); len(entries) != 0 {
		t.Fatalf("same-value XML duplicate flagged: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a",
			200, `<request><item><id>1001</id></item><item><id>2002</id></item></request>`),
	}); len(entries) != 0 {
		t.Fatalf("nested XML list flagged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a",
			200, `<request><colour>red</colour><colour>blue</colour></request>`),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("non-security XML duplicate must stay quiet: %+v", entries)
	}
}

// Review 2026-12-28 second pass: host/hostname (the
// reset-link host), redirect_to (navigation) and the
// is_staff/is_superuser privilege flags duplicated with
// different values stayed quiet inventory.
func TestReview20261228bHostAndPrivilegeNamesLoud(t *testing.T) {
	for _, name := range []string{
		"host", "hostname", "redirect_to", "is_staff", "is_superuser",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/a?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s duplicated stayed quiet: %+v", name, entries)
		}
	}
	// Positive controls: lookalikes stay quiet.
	for _, name := range []string{"ghost", "hosting", "staffing"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/a?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if len(entries) != 1 || entries[0].Loud {
			t.Fatalf("%s must stay quiet: %+v", name, entries)
		}
	}
}
