package proofcontract

// Adversarial review 2026-12-28 (wave A, lane 2):
// proofcontract honesty holes not covered by the
// 2026-12-26 lane.
//
//   - Function rule/proof-kind binding: validateProof
//     bound only the object-level private/canary rules,
//     so a function_state_effect_verified pack could
//     carry a canary_marker/private_value proof (or no
//     proof section at all in v2, leaving the state
//     hash in the legacy canary slot), and a
//     function_privileged_proof pack could carry a
//     state_change proof — each mislabels what the
//     bound hash is a hash of.
//   - Credential shapes in free text: the 2026-12-27
//     scan knew Bearer/Basic and a few provider
//     prefixes, so a bare "Authorization: <token>",
//     "Cookie: session=<value>", "token=<value>" or a
//     PEM private-key block in oracle.detail validated
//     and shipped.
//   - Credential parameter names: password_hash,
//     token_hash, otp_code, cookie_value and friends
//     carried live secrets in exchange URLs while
//     token_type/password_hint metadata stayed (and
//     must stay) ordinary.
//   - Class phrases in the title: only a BFLA/BOLA
//     prefix bound the class, so a "Broken Function
//     Level Authorization" title over an API1 mapping
//     (or the object-level phrase over API5) mislabelled
//     the proven class exactly as the prefix does.

import (
	"strings"
	"testing"
)

func review20261228Pack() Pack {
	p := laneMPack()
	p.Exchanges = append([]Exchange{}, p.Exchanges...)
	p.Safety.Methods = append([]string{}, p.Safety.Methods...)
	p.Safety.ScopeHosts = append([]string{}, p.Safety.ScopeHosts...)
	proof := *p.Proof
	p.Proof = &proof
	return p
}

func TestReview20261228FunctionRuleProofKindBinding(t *testing.T) {
	for name, mutate := range map[string]func(*Pack){
		"state rule, canary proof": func(p *Pack) {
			p.Oracle.Rule = "function_state_effect_verified"
		},
		"state rule, private proof": func(p *Pack) {
			p.Oracle.Rule = "function_state_effect_verified"
			p.Proof.Kind, p.Proof.Field = "private_value", "email"
		},
		"state rule, no proof section": func(p *Pack) {
			p.Oracle.Rule = "function_state_effect_verified"
			p.Proof = nil
		},
		"privileged-proof rule, state proof": func(p *Pack) {
			p.Oracle.Rule = "function_privileged_proof"
			p.Proof.Kind = "state_change"
		},
	} {
		pack := review20261228Pack()
		mutate(&pack)
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: mislabelled proof binding validated", name)
		}
	}
	// Positive controls: the honest pairings validate.
	for name, mutate := range map[string]func(*Pack){
		"state rule, state proof": func(p *Pack) {
			p.Finding.Title = "BFLA: bob achieved an admin function"
			p.Finding.OWASP = "API5:2023"
			p.Oracle.Rule = "function_state_effect_verified"
			p.Proof.Kind = "state_change"
		},
		"privileged-proof rule, private proof": func(p *Pack) {
			p.Finding.Title = "BFLA: bob read the admin function"
			p.Finding.OWASP = "API5:2023"
			p.Oracle.Rule = "function_privileged_proof"
			p.Proof.Kind, p.Proof.Field = "private_value", "email"
		},
		"privileged-proof rule, canary proof": func(p *Pack) {
			p.Finding.Title = "BFLA: bob read the admin function"
			p.Finding.OWASP = "API5:2023"
			p.Oracle.Rule = "function_privileged_proof"
		},
	} {
		pack := review20261228Pack()
		mutate(&pack)
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s rejected: %v", name, res.Problems)
		}
	}
}

func TestReview20261228CredentialShapesInFreeText(t *testing.T) {
	for name, detail := range map[string]string{
		"bare authorization": "saw Authorization: SUPERSECRETVALUE123 in the response",
		"cookie header":      "saw Cookie: session=SUPERSECRETVALUE123 in the response",
		"api key header":     "saw X-Api-Key: SUPERSECRETVALUE123 in the response",
		"token assignment":   "the link carried token=SUPERSECRETVALUE123 for bob",
		"password field":     "password: SUPERSECRETVALUE123 was accepted",
		"pem private key":    "leaked -----BEGIN PRIVATE KEY----- material",
		"stripe live key":    "saw sk_live_SUPERSECRETVALUE123 in the body",
		"bearer tab":         "saw Bearer\tSUPERSECRETVALUE123 in the response",
	} {
		pack := review20261228Pack()
		pack.Oracle.Detail = detail
		res := Validate(pack)
		if res.Valid {
			t.Errorf("%s: credential material validated in oracle.detail", name)
		}
		for _, problem := range res.Problems {
			if strings.Contains(problem, "SUPERSECRETVALUE123") {
				t.Errorf("%s: validation problem echoes the credential", name)
			}
		}
	}
	// Positive controls: redacted placeholders and prose
	// about credentials stay valid.
	for name, detail := range map[string]string{
		"redacted bearer":  "Authorization: Bearer <redacted> was presented",
		"redacted cookie":  "Cookie: session=<redacted> was presented",
		"redacted token":   "the link carried token=REDACTED for bob",
		"prose":            "rotate the authorization header value and the session cookie",
		"token_type prose": "the response named token_type=bearer only",
	} {
		pack := review20261228Pack()
		pack.Oracle.Detail = detail
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s rejected: %v", name, res.Problems)
		}
	}
}

func TestReview20261228CredentialParamNameGaps(t *testing.T) {
	for name, suffix := range map[string]string{
		"password_hash": "?password_hash=SUPERSECRETVALUE",
		"token_hash":    "?token_hash=SUPERSECRETVALUE",
		"secret_hash":   "?secret_hash=SUPERSECRETVALUE",
		"otp_code":      "?otp_code=SUPERSECRETVALUE",
		"reset_code":    "?reset_code=SUPERSECRETVALUE",
		"cookie_value":  "?cookie_value=SUPERSECRETVALUE",
		"session_value": "?session_value=SUPERSECRETVALUE",
		"auth_value":    "?auth_value=SUPERSECRETVALUE",
	} {
		pack := review20261228Pack()
		pack.Exchanges[1].URL += suffix
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: credential parameter %q validated in an exchange URL", name, suffix)
		}
	}
	// Positive controls: metadata compounds stay ordinary.
	pack := review20261228Pack()
	pack.Exchanges[1].URL += "?token_type=bearer&password_hint=first-pet&view=full"
	pack.Exchanges[2].URL += "?token_type=bearer&password_hint=first-pet&view=full"
	if res := Validate(pack); !res.Valid {
		t.Errorf("metadata parameters rejected: %v", res.Problems)
	}
}

func TestReview20261228TitleClassPhrasesBind(t *testing.T) {
	for name, mutate := range map[string]func(*Pack){
		"function phrase, API1": func(p *Pack) {
			p.Finding.Title = "Broken Function Level Authorization: bob ran an admin function"
		},
		"function-level phrase, API1": func(p *Pack) {
			p.Finding.Title = "Function-level authorization bypass in the admin API"
		},
		"object phrase, API5": func(p *Pack) {
			p.Finding.Title = "Broken Object Level Authorization: bob read alice's object"
			p.Finding.OWASP = "API5:2023"
		},
	} {
		pack := review20261228Pack()
		mutate(&pack)
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: class-mislabelled pack validated", name)
		}
	}
	// Positive controls: the honest phrase/mapping pairs.
	for name, mutate := range map[string]func(*Pack){
		"function phrase, API5": func(p *Pack) {
			p.Finding.Title = "Broken Function Level Authorization: bob ran an admin function"
			p.Finding.OWASP = "API5:2023"
		},
		"object phrase, API1": func(p *Pack) {
			p.Finding.Title = "Broken Object Level Authorization: bob read alice's object"
		},
	} {
		pack := review20261228Pack()
		mutate(&pack)
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s rejected: %v", name, res.Problems)
		}
	}
}
