package webhook

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: 100.64.0.0/10 is RFC 6598 shared
// (CGNAT) address space, not a public destination — the
// ssrf package already judges it internal. A callback
// into it was classified external and served quiet.
func TestReview20261228CGNATCallbackIsInternal(t *testing.T) {
	for _, value := range []string{
		"http://100.64.0.1/hook",
		"http://100.127.255.254/hook",
		"http://[64:ff9b::6440:1]/hook", // NAT64 embedding 100.64.0.1
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/webhooks", 201,
				`{"callback_url":"`+value+`"}`, `{}`),
		})
		if verdicts(entries)[VerdictInternalCallback] == nil {
			t.Errorf("callback %s not internal: %+v", value, entries)
		}
	}
	// Positive controls: the Alibaba metadata address inside
	// the range stays metadata, and the public addresses
	// either side of /10 stay external.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/webhooks", 201,
			`{"callback_url":"http://100.100.100.200/latest/meta-data/"}`, `{}`),
	})
	if verdicts(entries)[VerdictMetadataCallback] == nil {
		t.Errorf("metadata control lost: %+v", entries)
	}
	for _, value := range []string{
		"http://100.63.255.255/hook",
		"http://100.128.0.1/hook",
		"https://hooks.example.test/hook",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/webhooks", 201,
				`{"callback_url":"`+value+`"}`, `{}`),
		})
		if verdicts(entries)[VerdictCallbackServed] == nil ||
			verdicts(entries)[VerdictInternalCallback] != nil {
			t.Errorf("public callback %s not external-quiet: %+v", value, entries)
		}
	}
}
