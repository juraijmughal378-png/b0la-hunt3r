package findingstore

// Lane F 2026-12-31: exact credential-name parity
// and identity folding residuals.
//
//   - cvc/assertion/client_assertion/saml_response/
//     refresh/code/hmac assignments persisted
//     verbatim in stored titles while cvv,
//     recovery_code and friends already redacted —
//     the same exact names evidence/proofcontract
//     bind as credential carriers.
//   - Identity labels in NFC vs NFD spelling
//     (josé vs jose+combining acute), ligature
//     (ﬀ vs ff), Kelvin sign (Kate vs Kate),
//     halfwidth katakana, subscript digits and
//     Roman numerals fingerprinted apart, splitting
//     one hole into two findings. Labels stay
//     case-significant (pinned): Alice != alice.
//
// All credential values are runtime-constructed
// fakes, never static secret-shaped literals.

import (
	"strings"
	"testing"
)

func laneFFake() string {
	return strings.Join([]string{"fake", "value", "0123456789"}, "-")
}

func TestLaneF20261231TitleExactNameParity(t *testing.T) {
	fake := laneFFake()
	for _, n := range []string{
		"cvc", "assertion", "client_assertion",
		"saml_response", "refresh", "code", "hmac",
		"passphrase", "totp", "cvv", "recovery_code",
		"backup_code", "database_url", "connection_string",
		"dsn", "signature", "key", "jsessionid",
	} {
		s := New()
		s.Add(Finding{
			Title: "saw " + n + "=" + fake, Class: "bola",
			OwnerLabel: "alice", AccessedAs: "bob", Method: "GET",
			URL: "https://lab.example.com/notes/1",
		})
		if got := s.All()[0].Title; strings.Contains(got, fake) {
			t.Errorf("%s: stored title leaks the credential: %q", n, got)
		}
	}
	// Positive controls: ordinary vocabulary titles
	// persist readable.
	for _, title := range []string{
		"monkey=banana route reached",
		"keyboard=qwerty layout note",
		"view=full object listing",
	} {
		s := New()
		s.Add(Finding{
			Title: title, Class: "bola", OwnerLabel: "alice",
			AccessedAs: "bob", Method: "GET",
			URL: "https://lab.example.com/notes/1",
		})
		if got := s.All()[0].Title; got != title {
			t.Errorf("ordinary title rewritten: %q -> %q", title, got)
		}
	}
}

func TestLaneF20261231IdentityFoldingResiduals(t *testing.T) {
	base := Finding{
		Class: "bola", OwnerLabel: "alice", AccessedAs: "bob",
		Method: "GET", URL: "https://lab.example.com/notes/1",
	}
	for name, pair := range map[string][2]string{
		"nfc vs nfd":      {"josé", "jose\u0301"},
		"ligature ff":     {"ff", "\ufb00"},
		"ligature fi":     {"file", "\ufb01le"},
		"kelvin":          {"Kate", "\u212aate"},
		"halfwidth kana":  {"\u30a2\u30a4", "\uff71\uff72"},
		"subscript digit": {"user1", "user\u2081"},
		"roman numeral":   {"XII", "\u216b"},
		"math bold":       {"ALICE", "\U0001d400\U0001d40b\U0001d408\U0001d402\U0001d404"},
	} {
		a, b := base, base
		a.OwnerLabel, b.OwnerLabel = pair[0], pair[1]
		if Fingerprint(a) != Fingerprint(b) {
			t.Errorf("%s: %q and %q fingerprint apart", name, pair[0], pair[1])
		}
		s := New()
		if !s.Add(a) || s.Add(b) || s.Len() != 1 {
			t.Errorf("%s: folded twin stored as a second finding (len %d)", name, s.Len())
		}
	}
	// Positive controls: case stays significant and
	// distinct labels stay distinct.
	a, b := base, base
	b.OwnerLabel = "Alice"
	if Fingerprint(a) == Fingerprint(b) {
		t.Error("case-significant labels folded together")
	}
	b.OwnerLabel = "carol"
	if Fingerprint(a) == Fingerprint(b) {
		t.Error("distinct labels folded together")
	}
}

func TestLaneF20261231SaveLoadRoundtripNoLeak(t *testing.T) {
	fake := laneFFake()
	s := New()
	f := Finding{
		Title: "saw assertion=" + fake, Class: "bola",
		OwnerLabel: "josé", AccessedAs: "bob", Method: "GET",
		URL: "https://lab.example.com/notes/1?assertion=" + fake,
	}
	s.Add(f)
	data, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), fake) {
		t.Errorf("saved store leaks the credential: %s", data)
	}
	loaded := New()
	if err := loaded.Load(data); err != nil {
		t.Fatal(err)
	}
	if loaded.Len() != 1 {
		t.Fatalf("loaded %d findings, want 1", loaded.Len())
	}
	// The NFD spelling of the owner dedupes against
	// the loaded NFC finding.
	twin := f
	twin.OwnerLabel = "jose\u0301"
	twin.Title = "another title"
	if loaded.Add(twin) {
		t.Error("NFD twin stored as a second finding after Load")
	}
	// Positive control: a genuinely new finding adds.
	other := f
	other.OwnerLabel = "carol"
	other.Title = "clean title"
	if !loaded.Add(other) {
		t.Error("distinct finding refused after Load")
	}
}

func TestLaneF20261231TitleDisguisedParityNames(t *testing.T) {
	fake := laneFFake()
	for name, title := range map[string]string{
		"json assertion":  `saw {"assertion":"` + fake + `"}`,
		"json refresh":    `saw {"refresh":"` + fake + `"}`,
		"colon hmac":      "saw hmac: " + fake,
		"quoted code":     `saw code="` + fake + `"`,
		"camel assertion": "saw clientAssertion=" + fake,
		"fullwidth":       "saw ａｓｓｅｒｔｉｏｎ＝" + fake,
		"zero-width":      "saw asser\u200btion=" + fake,
	} {
		s := New()
		s.Add(Finding{
			Title: title, Class: "bola", OwnerLabel: "alice",
			AccessedAs: "bob", Method: "GET",
			URL: "https://lab.example.com/notes/1",
		})
		if got := s.All()[0].Title; strings.Contains(got, fake) {
			t.Errorf("%s: stored title leaks the credential: %q", name, got)
		}
	}
}
