package xxe

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised spellings must aggregate
// with the plain form; secret-shaped labels/segments
// never print; hand-built Detail claims only what its
// own fields support.

const reviewXXEBody = `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`

func reviewXXE(label, method, raw string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: raw,
		Status: status, RequestBody: reviewXXEBody}
}

func TestReviewDisguisedSpellings(t *testing.T) {
	// Math identity twin and math method aggregate with
	// the plain spellings instead of splitting the group.
	entries := Analyze([]models.Exchange{
		reviewXXE("alice", "POST", "https://api.example.test/xml", 200),
		reviewXXE("𝐚lice", "𝐏𝐎𝐒𝐓", "https://api.example.test/xml", 200),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 || entries[0].Hits != 2 {
		t.Fatalf("math twin/method split group: %+v", entries)
	}
	// Punycode and unicode spellings of one host group;
	// a homograph host never pools with the Latin host.
	entries = Analyze([]models.Exchange{
		reviewXXE("alice", "POST", "https://xn--mnchen-3ya.test/xml", 200),
		reviewXXE("bob", "POST", "https://münchen.test/xml", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("punycode/unicode split one origin: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewXXE("alice", "POST", "https://example.test/xml", 200),
		reviewXXE("bob", "POST", "https://еxample.test/xml", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("homograph host pooled: %+v", entries)
	}
	// Positive control: genuine marker still served-loud.
	entries = Analyze([]models.Exchange{
		reviewXXE("alice", "POST", "https://api.example.test/xml", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExternalEntityServed {
		t.Fatalf("genuine marker lost: %+v", entries)
	}
}

func TestReviewSecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{
		"whsec_abc123secret", "npm_abc123secret", "hf_abc123secret",
		"password=hunter2secret", "alice@localhost",
	} {
		for _, entry := range Analyze([]models.Exchange{
			reviewXXE(label, "POST", "https://api.example.test/xml", 200),
		}) {
			joined := strings.Join(entry.Identities, ",") + entry.Detail()
			for _, leak := range []string{"whsec_", "npm_", "hf_abc", "hunter2secret", "alice@localhost"} {
				if strings.Contains(joined, leak) {
					t.Fatalf("label %q leaked %q: %s", label, leak, joined)
				}
			}
		}
	}
	for _, seg := range []string{"usr_41", "42.json", "doc-9", "-42", "alice@localhost", "whsec_abc123secret"} {
		for _, entry := range Analyze([]models.Exchange{
			reviewXXE("alice", "POST", "https://api.example.test/"+seg+"/xml", 200),
		}) {
			if strings.Contains(entry.Endpoint, seg) {
				t.Fatalf("segment %q printed: %+v", seg, entry)
			}
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Method: "POST", Endpoint: "https://api.example.test/xml",
		Verdict: VerdictExternalEntityServed, Marker: MarkerXMLExternalEntity,
		Identities: []string{"alice", "alice"}, Hits: -4,
		Statuses: []int{403, 403}}.Detail()
	if strings.Contains(d, "served 2xx") || strings.Contains(d, "-4") ||
		strings.Contains(d, "alice, alice") || strings.Contains(d, "403, 403") {
		t.Fatalf("refuted served Detail: %s", d)
	}
	d = Entry{Method: "POST", Endpoint: "https://api.example.test/xml",
		Verdict: VerdictMarkerRefused, Marker: MarkerXMLExternalEntity,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}.Detail()
	if strings.Contains(d, "every recorded attempt was refused") {
		t.Fatalf("refuted refused Detail: %s", d)
	}
	d = Entry{Method: "POST", Endpoint: "https://api.example.test/xml",
		Verdict: VerdictExternalEntityServed, Marker: MarkerXMLExternalEntity,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}.Detail()
	if !strings.Contains(d, "served 2xx") {
		t.Fatalf("consistent Detail lost: %s", d)
	}
}
