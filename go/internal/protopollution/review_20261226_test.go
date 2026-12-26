package protopollution

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: `{"__proto__":{"x":1}}`}
}

func TestReviewIdentityMethodEndpoint(t *testing.T) {
	got := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://api.example.test/usr_41/42.json/doc-9/alice@localhost", 200),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐏𝐎𝐒𝐓", "https://api.example.test/usr_41/42.json/doc-9/alice@localhost", 200),
	})
	if len(got) != 1 || got[0].Hits != 2 ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" ||
		got[0].Method != "POST" {
		t.Fatalf("twin split: %+v", got)
	}
	if got[0].Endpoint != "https://api.example.test/{id}/{id}.json/{id}/{redacted}" {
		t.Fatalf("endpoint leak: %s", got[0].Endpoint)
	}
	for _, label := range []string{
		"whsec_1234567890abcdef", "alice,bob", "alice@localhost",
		"password=hunter2secret", "npm_1234567890abcdef",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx(label, "POST", "https://api.example.test/x", 200),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries %+v", label, entries)
		}
		blob := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(blob, label) || strings.Contains(blob, "hunter2") {
			t.Fatalf("label %q leaked: %s", label, blob)
		}
	}
	// Punycode and unicode spellings of one host aggregate;
	// a secret-shaped host label never prints.
	puny := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://xn--mnchen-3ya.example.test/x", 200),
		reviewEx("alice", "POST", "https://münchen.example.test/x", 200),
	})
	if len(puny) != 1 || puny[0].Hits != 2 {
		t.Fatalf("punycode split: %+v", puny)
	}
	secret := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://whsec_1234567890abcdef.example.test/x", 200),
	})
	if len(secret) != 1 || strings.Contains(secret[0].Endpoint+secret[0].Detail(), "whsec_") {
		t.Fatalf("host leaked: %+v", secret)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	// Served claim refuted by 403-only statuses; secret fields
	// scrub; counts clamp/dedupe/filter.
	e := Entry{
		Method: "whsec_1234567890abcdef", Endpoint: "https://whsec_1234567890abcdef.example.test/usr_41",
		Verdict: VerdictProtoKeyServed, Key: "whsec_1234567890abcdef", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{403, 403, 99999, -1},
	}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-3", "99999", "alice,bob",
		"served 2xx"} {
		if strings.Contains(d, bad) {
			t.Fatalf("detail contains %q: %s", bad, d)
		}
	}
	if strings.Count(d, "403") != 1 {
		t.Fatalf("statuses not deduped/filtered: %s", d)
	}
	// Refused claim refuted by a 200.
	r := Entry{Method: "POST", Endpoint: "https://api.example.test/x",
		Verdict: VerdictProtoKeyRefused, Key: KeyProto, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if d := r.Detail(); strings.Contains(d, "every recorded attempt was refused") {
		t.Fatalf("refused claim beside 200: %s", d)
	}
	// Unknown verdict claims neither served nor refused.
	u := Entry{Method: "POST", Endpoint: "https://api.example.test/x",
		Verdict: "bogus_verdict", Key: KeyProto, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if d := u.Detail(); strings.Contains(d, "served 2xx") ||
		strings.Contains(d, "every recorded attempt was refused") {
		t.Fatalf("unknown verdict claim: %s", d)
	}
}

func TestReviewPositiveControls(t *testing.T) {
	served := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://api.example.test/settings", 200),
	})
	if len(served) != 1 || served[0].Verdict != VerdictProtoKeyServed ||
		served[0].Identities[0] != "alice" ||
		!strings.Contains(served[0].Detail(), "served 2xx") {
		t.Fatalf("served control: %+v", served)
	}
	refused := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://api.example.test/settings", 403),
	})
	if len(refused) != 1 || refused[0].Verdict != VerdictProtoKeyRefused ||
		!strings.Contains(refused[0].Detail(), "every recorded attempt was refused") {
		t.Fatalf("refused control: %+v", refused)
	}
}
