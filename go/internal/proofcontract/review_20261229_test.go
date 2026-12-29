package proofcontract

// Adversarial review 2026-12-29 (lane U): credential
// carriers the earlier lanes did not spell.
//
//   - Quoted-name assignments: the free-text scan knew
//     name=value and name: value, so a JSON/XML snippet
//     pasted into oracle.detail ("token": "...",
//     <password>...</password>) validated and shipped
//     the live value.
//   - Passphrase / TOTP names: passphrase is a password
//     synonym and totp/mfa_code are one-time-code
//     carriers, but none bound as credential names in
//     exchange URLs or free text, while otp_code did.
//   - Credential echo: Validate quotes some pack values
//     in its problems (severity, identities, ...), and
//     only raw markers were scrubbed from that echo, so
//     a credential-shaped value in a quoted field was
//     repeated back into the report it was flagged in.
//
// All credential values below are runtime-constructed
// fakes, never static secret-shaped literals.

import (
	"strings"
	"testing"
)

func review20261229Fake() string {
	return strings.Join([]string{"fake", "value", "0123456789"}, "-")
}

func TestReview20261229QuotedAndXMLCredentialCarriers(t *testing.T) {
	fake := review20261229Fake()
	for name, detail := range map[string]string{
		"json token":       `saw {"token": "` + fake + `"} in the body`,
		"json password":    `saw {"password": "` + fake + `"} in the body`,
		"json api key":     `saw {"api_key": "` + fake + `"} in the body`,
		"single-quoted":    `saw {'password': '` + fake + `'} in the body`,
		"xml password":     `saw <password>` + fake + `</password> in the body`,
		"xml token":        `saw <token>` + fake + `</token> in the body`,
		"passphrase JSON":  `saw {"passphrase": "` + fake + `"} in the body`,
		"passphrase plain": `saw passphrase=` + fake + ` in the trace`,
	} {
		pack := laneMPack()
		pack.Oracle.Detail = detail
		res := Validate(pack)
		if res.Valid {
			t.Errorf("%s: credential material validated in oracle.detail", name)
		}
		for _, problem := range res.Problems {
			if strings.Contains(problem, fake) {
				t.Errorf("%s: validation problem echoes the credential", name)
			}
		}
	}
	// Positive controls: redacted placeholders and
	// metadata names in the same spellings stay valid.
	for name, detail := range map[string]string{
		"json redacted":     `saw {"token": "<redacted>"} in the body`,
		"xml redacted":      `saw <password><redacted></password> in the body`,
		"json token_type":   `saw {"token_type": "bearer"} in the body`,
		"json pass hint":    `saw {"password_hint": "first-pet-name"} in the body`,
		"json phrase hint":  `saw {"passphrase_hint": "first-pet-name"} in the body`,
		"xml token type":    `saw <token_type>bearer-value</token_type> in the body`,
		"passphrase policy": `the passphrase policy requires rotation`,
	} {
		pack := laneMPack()
		pack.Oracle.Detail = detail
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s rejected: %v", name, res.Problems)
		}
	}
}

func TestReview20261229PassphraseAndTotpParams(t *testing.T) {
	fake := review20261229Fake()
	for name, suffix := range map[string]string{
		"passphrase":      "?passphrase=" + fake,
		"user_passphrase": "?user_passphrase=" + fake,
		"userPassphrase":  "?userPassphrase=" + fake,
		"totp":            "?totp=" + fake,
		"mfa_code":        "?mfa_code=" + fake,
	} {
		pack := laneMPack()
		pack.Exchanges[1].URL += suffix
		pack.Exchanges[2].URL += suffix
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: credential parameter validated in an exchange URL", name)
		}
	}
	// Positive controls: metadata compounds stay ordinary.
	pack := laneMPack()
	pack.Exchanges[1].URL += "?passphrase_hint=first-pet&totp_enabled=true&view=full"
	pack.Exchanges[2].URL += "?passphrase_hint=first-pet&totp_enabled=true&view=full"
	if res := Validate(pack); !res.Valid {
		t.Errorf("metadata parameters rejected: %v", res.Problems)
	}
}

func TestReview20261229ProblemsDoNotEchoCredentials(t *testing.T) {
	fake := review20261229Fake()
	for name, mutate := range map[string]func(*Pack){
		"bearer in severity": func(p *Pack) {
			p.Finding.Severity = "Bearer " + fake
		},
		"assignment in owasp": func(p *Pack) {
			p.Finding.OWASP = "password=" + fake
		},
		"encoded assignment in cwe": func(p *Pack) {
			p.Finding.CWE = "password%3D" + fake
		},
		"quoted assignment in severity": func(p *Pack) {
			p.Finding.Severity = `{"token": "` + fake + `"}`
		},
		"credential identity quoted on mismatch": func(p *Pack) {
			p.Identities.Owner = "token=" + fake
			// Exchanges still name the old owner, so the
			// identity-mismatch problem quotes this value.
		},
	} {
		pack := laneMPack()
		mutate(&pack)
		res := Validate(pack)
		if res.Valid {
			t.Errorf("%s: pack validated", name)
		}
		for _, problem := range res.Problems {
			if strings.Contains(problem, fake) {
				t.Errorf("%s: validation problem echoes the credential: %s", name, problem)
			}
		}
	}
	// Positive control: an ordinary bogus value is still
	// quoted, so diagnostics keep naming what was wrong.
	pack := laneMPack()
	pack.Finding.Severity = "bogus"
	res := Validate(pack)
	found := false
	for _, problem := range res.Problems {
		if strings.Contains(problem, `"bogus"`) {
			found = true
		}
	}
	if res.Valid || !found {
		t.Errorf("ordinary bogus severity not quoted in problems: %v", res.Problems)
	}
}
