package hostinject

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: the XML body scan read
// element text only, so a host carried as an XML
// attribute or in a CDATA section evaded it.
func TestReview20261228bXMLAttributeAndCDATA(t *testing.T) {
	for _, body := range []string{
		`<request host="evil.example.test"/>`,
		`<request><config domain_name='evil.example.test'/></request>`,
		`<request><host><![CDATA[evil.example.test]]></host></request>`,
	} {
		e := only(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://app.example.test/reset", 200, body),
		}))
		if e.Verdict != VerdictHostParamServed {
			t.Fatalf("body %q: %+v", body, e)
		}
	}
	// Positive controls: a non-host attribute, an empty
	// host attribute, and attribute-shaped element text
	// stay quiet.
	for _, body := range []string{
		`<request colour="red"/>`,
		`<request host=""/>`,
		`<request><note>host="evil.example.test"</note></request>`,
	} {
		if entries := Analyze([]models.Exchange{
			exBody("alice", "POST", "https://app.example.test/reset", 200, body),
		}); len(entries) != 0 {
			t.Fatalf("body %q inventoried: %+v", body, entries)
		}
	}
}

// Review 2026-12-28 second pass: boundary-suffixed
// *_host / *_domain names and the app_url/canonical_url
// base-URL kin evaded the inventory, although
// domain_name and base_url were already judged.
func TestReview20261228bBoundaryHostNames(t *testing.T) {
	for _, name := range []string{
		"tenant_host", "custom-host", "tenantHost",
		"shop_domain", "storeDomain", "app_url", "canonical_url",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?"+name+"=evil.example.test", 200),
		}))
		if e.Verdict != VerdictHostParamServed {
			t.Fatalf("%s: %+v", name, e)
		}
	}
	// Positive controls: no-boundary lookalikes and a
	// navigation parameter (not host trust) stay quiet.
	for _, name := range []string{"myhost", "ghost", "localhost", "redirect_url"} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?"+name+"=evil.example.test", 200),
		}); len(entries) != 0 {
			t.Fatalf("%s inventoried as host param: %+v", name, entries)
		}
	}
}
