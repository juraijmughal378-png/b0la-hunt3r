package ssrf

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review28Ex(body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/import", Status: 200, RequestBody: body}
}

// Wildcard-DNS names that encode the address they resolve
// to (nip.io/sslip.io style) judge by the encoded address,
// not as ordinary external hostnames.
func TestReview28EmbeddedIPWildcardDNS(t *testing.T) {
	cases := map[string]string{
		"http://169.254.169.254.nip.io/latest/meta-data/": VerdictMetadataEndpointReferenced,
		"http://169-254-169-254.sslip.io/":                VerdictMetadataEndpointReferenced,
		"http://127.0.0.1.nip.io/admin":                   VerdictInternalHostReferenced,
		"http://10-0-0-5.sslip.io/":                       VerdictInternalHostReferenced,
		"http://8.8.8.8.nip.io/":                          VerdictURLParamServed,
		"http://app.169.254.169.254.example/":             VerdictURLParamServed,
	}
	for value, want := range cases {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example/import?url=" + url.QueryEscape(value), Status: 200}})
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Fatalf("value %q: got %+v want %s", value, entries, want)
		}
	}
}

// IPv6 transition forms embedding an IPv4 address (Teredo,
// ISATAP, IPv4-translated SIIT) and the documentation
// TEST-NET ranges are not external destinations.
func TestReview28EmbeddedAndDocumentationRanges(t *testing.T) {
	cases := map[string]string{
		// Teredo: last 32 bits are the client IPv4 XORed
		// with ffffffff; ~169.254.169.254 = 86.1.86.1.
		"http://[2001:0:4136:e378:8000:63bf:5601:5601]/": VerdictMetadataEndpointReferenced,
		"http://[::ffff:0:a9fe:a9fe]/":                   VerdictMetadataEndpointReferenced,
		"http://[2001:db8::5efe:169.254.169.254]/":       VerdictMetadataEndpointReferenced,
		"http://192.0.2.10/":                             VerdictInternalHostReferenced,
		"http://198.51.100.10/":                          VerdictInternalHostReferenced,
		"http://203.0.113.10/":                           VerdictInternalHostReferenced,
		"http://[2001:db8::1]/":                          VerdictInternalHostReferenced,
		"http://8.8.8.8/":                                VerdictURLParamServed,
	}
	for value, want := range cases {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example/import?url=" + url.QueryEscape(value), Status: 200}})
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Fatalf("value %q: got %+v want %s", value, entries, want)
		}
	}
}

// A destination nested deeper than six JSON levels is
// still a destination parameter.
func TestReview28DeepJSONDestination(t *testing.T) {
	body := `{"url":"http://169.254.169.254/"}`
	for i := 0; i < 12; i++ {
		body = `{"a":` + body + `}`
	}
	entries := Analyze([]models.Exchange{review28Ex(body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictMetadataEndpointReferenced {
		t.Fatalf("deep JSON: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "169.254") {
		t.Fatalf("detail leaked value: %s", entries[0].Detail())
	}
}
