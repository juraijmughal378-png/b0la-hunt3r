package negtest

import (
	"fmt"
	"regexp"
	"strings"
)

// Secret-shaped descriptor guard (wave3A 2026-12-22).
//
// The field allowlists stop code injection, but several
// charsets happily admit a pasted credential: an identity
// or object id can be a ghp_ token, a canary/base env name
// can be an AKIA key id, a case id can be an sk- key, and
// the request body is embedded verbatim (quoted) in all
// three artefacts. Those artefacts are meant to be
// committed, so a secret-shaped value in any descriptor
// field is refused up front — before the per-field
// validators, whose errors quote the offending value —
// and the refusal names only the field and the shape kind,
// never the value. This mirrors reportlint's redacted-
// location discipline; the shapes are the strong provider
// forms, so dummy test data ({"password":"changeme"})
// stays legal while a real token cannot ship.

var descriptorSecretPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\bgh[opusr]_[A-Za-z0-9]{20,}\b`)},
	{"github_token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
	{"sk_secret_key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
	{"stripe_secret_key", regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{30,}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{"private_key", regexp.MustCompile(`-----` + `BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----`)},
	{"basic_auth_url", regexp.MustCompile(`(?i)\bhttps?://[^\s/@:]+:[^\s/@]{4,}@`)},
}

// descriptorSecretKind returns the shape kind of the first
// secret-shaped match in value, or "". A bearer token is
// vetted like reportlint's: prose ("Bearer authentication")
// is not a leak, a long token-charset value is.
func descriptorSecretKind(value string) string {
	for _, p := range descriptorSecretPatterns {
		if p.re.MatchString(value) {
			return p.kind
		}
	}
	// Every bearer occurrence is vetted, not just the
	// first (lane G 2026-12-23): prose first ("Bearer
	// authentication ...") must not shield a real token
	// later in the same field.
	for _, loc := range bearerRE.FindAllStringSubmatch(value, -1) {
		if bearerTokenLike(loc[1]) {
			return "bearer_token"
		}
	}
	return ""
}

var bearerRE = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})`)

func bearerTokenLike(tok string) bool {
	tok = strings.TrimRight(tok, ".,;:)")
	if len(tok) < 12 {
		return false
	}
	var digit, symbol, upper, lower bool
	for _, r := range tok {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case strings.ContainsRune("._~+/=", r):
			symbol = true
		}
	}
	return digit || symbol || (upper && lower && len(tok) >= 20) ||
		len(tok) >= 28
}

// checkDescriptorSecrets refuses secret-shaped values in
// every finding/options field that reaches an artefact or
// an error message. Field order is fixed so the refusal is
// deterministic.
func checkDescriptorSecrets(findings []Finding, opts Options) error {
	for _, field := range []struct{ name, value string }{
		{"package name", opts.PackageName},
		{"base URL env var", opts.BaseURLEnv},
	} {
		if kind := descriptorSecretKind(field.value); kind != "" {
			return fmt.Errorf("negtest: %s contains a secret-shaped string (%s) [value withheld]; descriptors carry env var names, never secret values", field.name, kind)
		}
	}
	for i, f := range findings {
		for _, field := range []struct{ name, value string }{
			{"id", f.ID},
			{"method", f.Method},
			{"url template", f.URLTemplate},
			{"object id", f.ObjectID},
			{"owner identity", f.Owner},
			{"attacker identity", f.Attacker},
			{"canary env var", f.CanaryEnv},
			{"content type", f.ContentType},
			{"request body", f.RequestBody},
		} {
			if kind := descriptorSecretKind(field.value); kind != "" {
				return fmt.Errorf("negtest: finding %d: %s contains a secret-shaped string (%s) [value withheld]; descriptors carry env var names, never secret values", i, field.name, kind)
			}
		}
	}
	return nil
}
