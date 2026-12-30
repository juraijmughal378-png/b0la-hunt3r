package xxe

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6 2026-12-30 (lane AR): a percent-encoded secret
// identity slipped the raw prefix checks and printed
// verbatim — trivially decodable credential material in
// the report. The decoded spelling must judge like the
// plain one.
func TestWave6PercentEncodedSecretIdentityRedacted(t *testing.T) {
	encoded := []string{
		"%73" + "k-" + "live-" + "zz9",   // %73 = s
		"sk%2D" + "live-" + "zz9",        // %2D = -
		"%2573" + "k-" + "live-" + "zz9", // double-encoded s
		"a%40b.test",                     // %40 = @ (email)
		"token%3Dzz9",                    // %3D = = (credential pair)
	}
	for _, id := range encoded {
		entries := Analyze([]models.Exchange{
			ex(id, "POST", "https://api.example.test/import", 200, xmlExternalSystem),
		})
		if len(entries) != 1 {
			t.Fatalf("identity %q: entries = %+v, want one", id, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + " " + entries[0].Detail()
		if strings.Contains(joined, "zz9") || strings.Contains(joined, "%40") ||
			strings.Contains(joined, "%3D") {
			t.Errorf("identity %q leaked encoded value: %q", id, joined)
		}
	}
	// Positive controls: ordinary identities, including a
	// harmless percent escape, still print.
	for _, id := range []string{"alice", "alice%2Dbob"} {
		entries := Analyze([]models.Exchange{
			ex(id, "POST", "https://api.example.test/import", 200, xmlExternalSystem),
		})
		if len(entries) != 1 || len(entries[0].Identities) != 1 ||
			entries[0].Identities[0] != id {
			t.Errorf("control identity %q: %+v", id, entries)
		}
	}
}

// Wave 6 2026-12-30 (lane AR): an inclusion element whose
// href is empty or fragment-only names the current
// document — no external document is fetched, so it is
// not an external-include marker. The href value was
// never read, only its presence.
func TestWave6EmptyOrFragmentHrefNotExternalInclude(t *testing.T) {
	for _, body := range []string{
		`<r><xi:include href=""/></r>`,
		`<r><xi:include href="   "/></r>`,
		`<r><xi:include href="#frag"/></r>`,
		`<r><xi:include href=' #frag '/></r>`,
		`<r><xi:include href="&#35;frag"/></r>`, // &#35; = #
		`<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href=""/></xsl:stylesheet>`,
		`<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:import href="#frag"/></xsl:stylesheet>`,
		`<r xmlns="http://www.w3.org/2001/XInclude"><include href="#frag"/></r>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("body %q invented include: %+v", body, entries)
		}
	}
	// Positive controls: a real document reference —
	// absolute, relative, query-bearing, or a percent-
	// encoded '#' (path data, not a fragment delimiter)
	// — still flags.
	for _, body := range []string{
		`<r><xi:include href="file:///etc/passwd"/></r>`,
		`<r><xi:include href="other.xml"/></r>`,
		`<r><xi:include href="?q=1"/></r>`,
		`<r><xi:include href="%23frag"/></r>`,
		`<r><xi:include href="other.xml#frag"/></r>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalInclude {
			t.Errorf("body %q: %+v, want one include marker", body, entries)
		}
	}
}
