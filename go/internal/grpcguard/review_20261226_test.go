package grpcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised spellings must judge and
// aggregate with the plain form; secret-shaped labels
// never print; hand-built Detail claims only what its
// own fields support.

func reviewGRPC(label, method, raw string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: raw, Status: status}
}

func reviewVerdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestReviewDisguisedSpellings(t *testing.T) {
	// Math method must not evade the canonical path rule.
	entries := Analyze([]models.Exchange{
		reviewGRPC("alice", "𝐏𝐎𝐒𝐓", "https://api.example.test/pkg.Svc/GetUser", 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictMethod]; !ok {
		t.Fatalf("math POST evaded: %+v", entries)
	}
	// Pinned: protobuf names are exact identifiers, so a
	// math/fullwidth method spelling is a different
	// method and must not flag sensitive/reflection.
	entries = Analyze([]models.Exchange{
		reviewGRPC("alice", "POST", "https://api.example.test/pkg.Svc/𝐃eleteUser", 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictSensitive]; ok {
		t.Fatalf("math method name flagged sensitive: %+v", entries)
	}
	// Disguised content-type name/value and grpc-message
	// header name must not evade detection.
	e := reviewGRPC("alice", "POST", "https://api.example.test/rpc", 200)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "ｃontent-type", Value: "application/grpc", Present: true},
	}
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "grpc-𝐦essage", Present: true},
	}
	v := reviewVerdicts(Analyze([]models.Exchange{e}))
	if _, ok := v[VerdictMethod]; !ok {
		t.Fatalf("fullwidth content-type name evaded: %+v", v)
	}
	if _, ok := v[VerdictError]; !ok {
		t.Fatalf("math grpc-message name evaded: %+v", v)
	}
	e = reviewGRPC("alice", "POST", "https://api.example.test/rpc", 200)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Value: "application/𝐠rpc", Present: true},
	}
	if _, ok := reviewVerdicts(Analyze([]models.Exchange{e}))[VerdictMethod]; !ok {
		t.Fatal("math content-type value evaded")
	}
	// Math identity twin must not fabricate the
	// multiple-identities sensitive claim.
	entries = Analyze([]models.Exchange{
		reviewGRPC("alice", "POST", "https://api.example.test/pkg.Svc/DeleteUser", 200),
		reviewGRPC("𝐚lice", "POST", "https://api.example.test/pkg.Svc/DeleteUser", 200),
	})
	sens := reviewVerdicts(entries)[VerdictSensitive]
	if len(sens.Identities) != 1 || strings.Contains(sens.Detail(), "multiple identities") {
		t.Fatalf("math twin fabricated multiple identities: %+v", sens)
	}
	// Positive control: genuine sensitive serve still loud.
	entries = Analyze([]models.Exchange{
		reviewGRPC("alice", "POST", "https://api.example.test/pkg.Svc/DeleteUser", 200),
		reviewGRPC("bob", "POST", "https://api.example.test/pkg.Svc/DeleteUser", 200),
	})
	sens = reviewVerdicts(entries)[VerdictSensitive]
	if !sens.Loud || !strings.Contains(sens.Detail(), "multiple identities") {
		t.Fatalf("genuine sensitive serve lost: %+v", sens)
	}
}

func TestReviewSecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{
		"whsec_abc123secret", "npm_abc123secret",
		"password=hunter2secret", "alice,bob", "alice@localhost",
	} {
		e := reviewGRPC(label, "POST", "https://api.example.test/pkg.Svc/GetUser", 200)
		for _, entry := range Analyze([]models.Exchange{e}) {
			joined := strings.Join(entry.Identities, ",") + entry.Detail()
			for _, leak := range []string{"whsec_", "npm_", "hunter2secret", "alice,bob", "alice@localhost"} {
				if strings.Contains(joined, leak) {
					t.Fatalf("label %q leaked %q: %s", label, leak, joined)
				}
			}
		}
	}
	// ID-suffix and email segments never print in template.
	e := reviewGRPC("alice", "POST", "https://api.example.test/usr_41/pkg.Svc/GetUser", 200)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Value: "application/grpc", Present: true},
	}
	for _, entry := range Analyze([]models.Exchange{e}) {
		if strings.Contains(entry.Template, "usr_41") {
			t.Fatalf("ID segment printed: %+v", entry)
		}
	}
	e = reviewGRPC("alice", "POST", "https://api.example.test/alice@localhost/pkg.Svc/GetUser", 200)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Value: "application/grpc", Present: true},
	}
	for _, entry := range Analyze([]models.Exchange{e}) {
		if strings.Contains(entry.Template, "alice@localhost") {
			t.Fatalf("email segment printed: %+v", entry)
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Template: "/pkg.Svc/DeleteUser", Method: "POST", Verdict: VerdictSensitive,
		Loud: true, Service: "pkg.Svc", RPCMethod: "DeleteUser", Keyword: "delete",
		Identities: []string{"alice", "alice", "whsec_abc123secret"},
		Hits:       -2, Statuses: []int{500, 500}}.Detail()
	if strings.Contains(d, "served 2xx") || strings.Contains(d, "multiple identities") ||
		strings.Contains(d, "whsec_") || strings.Contains(d, "-2") ||
		strings.Contains(d, "alice, alice") || strings.Contains(d, "500,500") {
		t.Fatalf("refuted hand-built Detail: %s", d)
	}
	// Positive control: consistent Detail keeps its claim.
	d = Entry{Template: "/pkg.Svc/DeleteUser", Method: "POST", Verdict: VerdictSensitive,
		Loud: true, Service: "pkg.Svc", RPCMethod: "DeleteUser", Keyword: "delete",
		Identities: []string{"alice", "bob"}, Hits: 2, Statuses: []int{200}}.Detail()
	if !strings.Contains(d, "served 2xx") || !strings.Contains(d, "multiple identities") {
		t.Fatalf("consistent Detail lost: %s", d)
	}
}
