package ssrf

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: an IPv6 zone identifier spelled with a
// bare "%" (http://[::1%lo]/) is the form a recorded value
// carries after one round of query decoding (%25 -> %).
// Fetchers that accept zone IDs dereference the loopback /
// link-local address; the inventory dropped the value
// entirely because url.Parse rejects the bare-% authority.
func TestLaneKZoneIDHosts20261229(t *testing.T) {
	cases := []struct{ body, want string }{
		{`{"url":"http://[::1%lo]/admin"}`, VerdictInternalHostReferenced},
		{`{"url":"http://[fe80::1%eth0]/admin"}`, VerdictInternalHostReferenced},
		{`{"url":"http://[fd00:ec2::254%lo]/latest/"}`, VerdictMetadataEndpointReferenced},
		// Positive controls: the %25 spelling already worked,
		// and a public address with a zone stays external.
		{`{"url":"http://[::1%25lo]/admin"}`, VerdictInternalHostReferenced},
		{`{"url":"http://[2606:4700:4700::1111%eth0]/dns"}`, VerdictURLParamServed},
		{`{"url":"http://[2606:4700:4700::1111]/dns"}`, VerdictURLParamServed},
	}
	for _, c := range cases {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example.test/fetch", Status: 200,
			RequestBody: c.body,
		}})
		if len(es) != 1 || es[0].Verdict != c.want {
			t.Errorf("body %s: got %v, want one %s entry", c.body, es, c.want)
		}
	}
}
