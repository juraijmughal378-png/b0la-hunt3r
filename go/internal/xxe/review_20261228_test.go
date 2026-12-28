package xxe

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review28Entries(body string) []Entry {
	return Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/import", Status: 200, RequestBody: body}})
}

// XInclude and XSLT include/import fetch an external
// document the sender chose: same surface, own marker.
func TestReview28ExternalInclude(t *testing.T) {
	for _, body := range []string{
		`<r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text"/></r>`,
		`<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="http://169.254.169.254/x.xsl"/></xsl:stylesheet>`,
		`<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:import href="file:///etc/passwd"/></xsl:stylesheet>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalInclude ||
			entries[0].Verdict != VerdictExternalEntityServed {
			t.Fatalf("body %q: %+v", body, entries)
		}
		if strings.Contains(entries[0].Detail(), "passwd") {
			t.Fatalf("detail leaked body: %s", entries[0].Detail())
		}
	}
	// Quoted in a comment it resolves nothing.
	entries := review28Entries(`<r><!-- <xi:include href="file:///etc/passwd"/> --></r>`)
	if len(entries) != 0 {
		t.Fatalf("comment include invented: %+v", entries)
	}
}
