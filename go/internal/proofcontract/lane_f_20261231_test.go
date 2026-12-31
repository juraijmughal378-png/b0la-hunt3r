package proofcontract

// Lane F 2026-12-31: exact credential-name parity,
// identity folding residuals, forged verdicts.
//
//   - Names other surfaces bind as credential
//     carriers (cvv/cvc/recovery_code/backup_code/
//     database_url/connection_string/dsn in
//     findingstore, assertion/refresh/code in the
//     evidence URL scrubber, hmac in packverify echo
//     patterns) validated in exchange URLs and in
//     oracle.detail free text; signature/key bound
//     in URLs but not in free text.
//   - Identity labels spelled with subscript digits,
//     halfwidth katakana or Roman numerals folded to
//     different strings than the plain spelling, so
//     a self-replay under such a spelling passed as
//     a distinct identity.
//   - Forged-verdict probes (status, second-run
//     flag, state-rule proof kind) turned out to be
//     design-pinned behaviour, pinned here as
//     controls: a 403 error body leaking the marker
//     confirms, legacy prose-rule packs carry
//     second_run_confirmed on either verdict side,
//     and a state_deleted_by_other decision binds
//     the canary marker hash it removed, so
//     proof.kind canary_marker beside it is the
//     producer's honest label.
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

func TestLaneF20261231CredentialNameParity(t *testing.T) {
	fake := laneFFake()
	for _, n := range []string{
		"cvv", "cvc", "recovery_code", "backup_code",
		"assertion", "client_assertion", "saml_response",
		"refresh", "code", "database_url",
		"connection_string", "dsn", "hmac",
	} {
		pack := laneMPack()
		pack.Exchanges[1].URL = "https://lab.example.com/api/notes/1?" + n + "=" + fake
		if res := Validate(pack); res.Valid {
			t.Errorf("URL parameter %s=%s validated", n, fake)
		}
	}
	for _, n := range []string{
		"cvv", "cvc", "recovery_code", "backup_code",
		"assertion", "client_assertion", "saml_response",
		"refresh", "database_url", "connection_string",
		"dsn", "hmac", "signature", "key",
	} {
		for shape, detail := range map[string]string{
			"assign": "saw " + n + "=" + fake,
			"xml":    "saw <" + n + ">" + fake + "</" + n + ">",
		} {
			pack := laneMPack()
			pack.Oracle.Detail = detail
			res := Validate(pack)
			if res.Valid {
				t.Errorf("free-text %s %s validated", n, shape)
			}
			for _, problem := range res.Problems {
				if strings.Contains(problem, fake) {
					t.Errorf("free-text %s %s: problem echoes the credential", n, shape)
				}
			}
		}
	}
	// Positive controls: metadata compounds and
	// ordinary parameters stay valid.
	pack := laneMPack()
	pack.Exchanges[1].URL = "https://lab.example.com/api/notes/1?monkey=banana&author=alice&view=full&code_type=oauth"
	if res := Validate(pack); !res.Valid {
		t.Errorf("ordinary URL parameters rejected: %v", res.Problems)
	}
	for name, detail := range map[string]string{
		"key type":       "saw key_type=rsa-4096-bit-key",
		"signature type": "saw signature_type=rsa-sha256-scheme",
		"monkey":         "saw monkey=banana-example-value",
		"keyboard":       "saw keyboard=qwerty-layout-value",
		"refresh rate":   "saw refresh_interval=thirty-seconds",
		"hmac algo":      "saw hmac_algorithm=sha256-digest",
	} {
		pack := laneMPack()
		pack.Oracle.Detail = detail
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s rejected: %v", name, res.Problems)
		}
	}
}

func TestLaneF20261231IdentityFoldingResiduals(t *testing.T) {
	for name, pair := range map[string][2]string{
		"subscript digit":   {"user1", "user\u2081"},
		"subscript digits":  {"user42", "user\u2084\u2082"},
		"halfwidth kana":    {"\u30a2\u30a4", "\uff71\uff72"},
		"halfwidth small":   {"\u30a1", "\uff67"},
		"roman numeral":     {"xii", "\u216b"},
		"roman numeral low": {"iv", "\u2173"},
	} {
		if FoldIdentityLabel(pair[0]) != FoldIdentityLabel(pair[1]) {
			t.Errorf("%s: %q folds to %q, %q folds to %q",
				name, pair[0], FoldIdentityLabel(pair[0]),
				pair[1], FoldIdentityLabel(pair[1]))
		}
		pack := laneMPack()
		pack.Identities.Owner = pair[0]
		pack.Identities.AccessedAs = pair[1]
		for i := range pack.Exchanges {
			if pack.Exchanges[i].Role == RoleOwnerBaseline {
				pack.Exchanges[i].Identity = pair[0]
			} else {
				pack.Exchanges[i].Identity = pair[1]
			}
		}
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: self-replay under a folded spelling validated", name)
		}
	}
	// Positive control: genuinely distinct labels
	// still fold apart.
	if FoldIdentityLabel("alice") == FoldIdentityLabel("bob") {
		t.Error("distinct identities folded together")
	}
}

func TestLaneF20261231VerdictBindingControls(t *testing.T) {
	h := strings.Repeat("a", 64)
	// A 403 error body that leaks the marker still
	// confirms (oracle design): status alone never
	// refutes a deterministic proof.
	for _, status := range []int{200, 201, 204, 207, 403, 500} {
		pack := laneMPack()
		pack.Exchanges[1].Status = status
		pack.Exchanges[2].Status = status
		if res := Validate(pack); !res.Valid {
			t.Errorf("confirmed pack with status %d rejected: %v", status, res.Problems)
		}
	}
	// Legacy control: second_run_confirmed beside a
	// refused verdict is pinned valid for prose-rule
	// packs (binding review 2026-12-23), so it is
	// not a forged-verdict signal on its own.
	pack := laneMPack()
	pack.Oracle.Verdict = VerdictRefused
	pack.Oracle.Rule = "access_refused"
	pack.Exchanges[1].Status = 403
	pack.Exchanges[2].Status = 403
	if res := Validate(pack); !res.Valid {
		t.Errorf("honest refused pack rejected: %v", res.Problems)
	}
	pack = laneMPack()
	pack.Oracle.Rule = "state_deleted_by_other"
	pack.Proof = &Proof{Kind: ProofKindStateChange, ValueSHA256: h}
	pack.Safety.WritesExcluded = false
	pack.Safety.Methods = []string{"GET", "DELETE"}
	pack.Write = &Write{
		Method: "DELETE", PreStateSHA256: strings.Repeat("b", 64),
		PostStateSHA256: strings.Repeat("c", 64),
		PreStatus:       200, PostStatus: 404,
	}
	if res := Validate(pack); !res.Valid {
		t.Errorf("state pack with state_change proof rejected: %v", res.Problems)
	}
}

func TestLaneF20261231HashAndVerdictBindingControls(t *testing.T) {
	// Hash binding: the proof hash must equal the
	// legacy canary slot, however the rule is spelled.
	pack := laneMPack()
	pack.Proof.ValueSHA256 = strings.Repeat("b", 64)
	if res := Validate(pack); res.Valid {
		t.Error("proof hash forked from canary slot validated")
	}
	// A state rule beside the canary proof it
	// removed is the producer's shape (see header).
	pack = laneMPack()
	pack.Oracle.Rule = "State_Deleted_By_Other"
	if res := Validate(pack); !res.Valid {
		t.Errorf("state rule beside canary proof rejected: %v", res.Problems)
	}
	// Verdict spelling is exact: a capitalised
	// verdict is not the confirmed verdict.
	pack = laneMPack()
	pack.Oracle.Verdict = "CONFIRMED"
	if res := Validate(pack); res.Valid {
		t.Error("capitalised verdict validated")
	}
	// Exchange identity binds exactly: a folded
	// spelling of the accessed-as label on the
	// accessed leg is a different recorded identity.
	pack = laneMPack()
	pack.Exchanges[1].Identity = "ｂｏｂ"
	if res := Validate(pack); res.Valid {
		t.Error("folded exchange identity validated")
	}
	// Positive control: the untouched pack binds.
	if res := Validate(laneMPack()); !res.Valid {
		t.Errorf("baseline pack rejected: %v", res.Problems)
	}
}

func TestLaneF20261231CredentialDisguisedParity(t *testing.T) {
	fake := laneFFake()
	for name, url := range map[string]string{
		"percent name":   "https://lab.example.com/api/notes/1?passphras%65=" + fake,
		"fullwidth name": "https://lab.example.com/api/notes/1?ｐａｓｓｐｈｒａｓｅ=" + fake,
		"carried assign": "https://lab.example.com/api/notes/1?assertion%3D" + fake,
		"matrix totp":    "https://lab.example.com/api/notes/1;totp=" + fake,
		"fragment cvv":   "https://lab.example.com/api/notes/1#cvv=" + fake,
	} {
		pack := laneMPack()
		pack.Exchanges[1].URL = url
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: credential parameter validated", name)
		}
	}
	for name, detail := range map[string]string{
		"percent separator": "saw passphrase%3D" + fake,
		"entity separator":  "saw assertion&#61;" + fake,
		"escaped separator": `saw recovery_code\u003d` + fake,
		"double percent":    "saw dsn%253D" + fake,
	} {
		pack := laneMPack()
		pack.Oracle.Detail = detail
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: disguised credential validated in free text", name)
		}
	}
}
