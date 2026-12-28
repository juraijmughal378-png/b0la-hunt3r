package ssrf

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// metadata.google is the GCP metadata alias, and
// lvh.me/localtest.me resolve to loopback by design:
// neither is an ordinary external hostname.
func TestReview28bMetadataAliasAndLoopbackNames(t *testing.T) {
	cases := map[string]string{
		"http://metadata.google/computeMetadata/v1/": VerdictMetadataEndpointReferenced,
		"http://lvh.me/admin":                        VerdictInternalHostReferenced,
		"http://app.lvh.me/admin":                    VerdictInternalHostReferenced,
		"http://localtest.me/admin":                  VerdictInternalHostReferenced,
		"http://app.localtest.me/admin":              VerdictInternalHostReferenced,
		"http://notlvh.me/":                          VerdictURLParamServed,
		"http://metadata.google.example/":            VerdictURLParamServed,
	}
	for value, want := range cases {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example/import?url=" + url.QueryEscape(value), Status: 200}})
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Fatalf("value %q: got %+v want %s", value, entries, want)
		}
	}
}
