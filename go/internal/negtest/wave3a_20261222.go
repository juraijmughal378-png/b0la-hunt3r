package negtest

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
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
	kind  string
	re    *regexp.Regexp
	check func(m []string) bool
}{
	// Adversarial review: the canonical AWS docs example
	// (…EXAMPLE), sk- package names and npm_ identifiers
	// are dummy data; webhook/SendGrid/Twilio/xapp/age
	// shapes reportlint already refused shipped here.
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		func(m []string) bool {
			return !strings.HasSuffix(m[0], "EXAMPLE")
		}},
	{"github_token", regexp.MustCompile(`\bgh[opusr]_[A-Za-z0-9]{20,}\b`), nil},
	{"github_token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), nil},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`), nil},
	{"sk_secret_key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		advSKLike},
	{"stripe_secret_key", regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`), nil},
	{"slack_token", regexp.MustCompile(`\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]{10,}\b`), nil},
	{"slack_config_token", regexp.MustCompile(`\bxoxe(?:\.xox[bp])?-[A-Za-z0-9-]{10,}\b`), nil},
	{"slack_webhook", regexp.MustCompile(`(?i)hooks\.slack\.com/services/[A-Za-z0-9/]{20,}`), nil},
	{"discord_webhook", regexp.MustCompile(`(?i)(?:discord|discordapp)\.com/api/webhooks/[0-9]{10,}/[A-Za-z0-9_-]{20,}`), nil},
	{"sendgrid_key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`), nil},
	{"twilio_api_key", regexp.MustCompile(`\bSK[0-9a-f]{32}\b`), nil},
	{"age_secret_key", regexp.MustCompile(`\bAGE-SECRET-KEY-1[AC-HJ-NP-Z02-9]{40,}\b`), nil},
	{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("npm_")},
	{"google_api_key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{30,}\b`), nil},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), nil},
	{"private_key", regexp.MustCompile(`-----` + `BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----`), nil},
	{"basic_auth_url", regexp.MustCompile(`(?i)\bhttps?://([^\s/@:]+):([^\s/@]{4,})@([^\s/@:]+)?`),
		func(m []string) bool {
			return advUserinfoLike(m[1], m[2], m[3])
		}},
}

// descriptorSecretKind returns the shape kind of the first
// secret-shaped match in value, or "". A bearer token is
// vetted like reportlint's: prose ("Bearer authentication")
// is not a leak, a long token-charset value is.
func descriptorSecretKind(value string) string {
	// Wave3 lane P 2026-12-25: a raw canary marker in
	// any descriptor field (body, object id, identity,
	// template, case id — all charsets admit it) was
	// embedded verbatim in the committed artefacts; the
	// marker value must travel only via its env var.
	// MaskMarkers recognises every spelling, so any
	// change it makes means a marker was present.
	if canary.MaskMarkers(value) != value {
		return "canary_marker"
	}
	return descriptorSecretKindDepth(value, 0)
}

func descriptorSecretKindDepth(value string, depth int) string {
	// Lane E 2026-12-23: judge the decoded/folded view
	// too, so an encoded or lookalike spelling cannot
	// ship in a committed artefact.
	for _, view := range laneENormalizedViews(value) {
		for _, p := range descriptorSecretPatterns {
			if p.check == nil {
				if p.re.MatchString(view) {
					return p.kind
				}
				continue
			}
			for rest := view; rest != ""; {
				loc := p.re.FindStringSubmatchIndex(rest)
				if loc == nil {
					break
				}
				m := make([]string, len(loc)/2)
				for i := range m {
					if loc[2*i] >= 0 {
						m[i] = rest[loc[2*i]:loc[2*i+1]]
					}
				}
				if p.check(m) {
					return p.kind
				}
				rest = rest[loc[0]+1:]
			}
		}
		// Every bearer occurrence is vetted, not just the
		// first (lane G 2026-12-23): prose first ("Bearer
		// authentication ...") must not shield a real token
		// later in the same field.
		for _, loc := range bearerRE.FindAllStringSubmatch(view, -1) {
			if bearerTokenLike(loc[1]) {
				return "bearer_token"
			}
		}
	}
	if kind := laneEExtraDescriptorSecretKind(value); kind != "" {
		return kind
	}
	if depth < 2 {
		// Quoted-printable extra view and base64/hex/
		// base32-wrapped secrets, rescanned decoded.
		if qp := advQPDecode(value); qp != value {
			if kind := descriptorSecretKindDepth(
				qp, depth+1); kind != "" {
				return kind
			}
		}
		return advEncodedKind(value, func(decoded string) string {
			return descriptorSecretKindDepth(decoded, depth+1)
		})
	}
	return ""
}

// Adversarial review: the colon/quoted Bearer forms
// reportlint already refused shipped here.
var bearerRE = regexp.MustCompile(`(?i)\bbearer\s*[:=]?\s*["']?([A-Za-z0-9._~+/=-]{8,})`)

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
			{"verdict", f.Verdict},
			{"rule", f.Rule},
		} {
			if kind := descriptorSecretKind(field.value); kind != "" {
				return fmt.Errorf("negtest: finding %d: %s contains a secret-shaped string (%s) [value withheld]; descriptors carry env var names, never secret values", i, field.name, kind)
			}
		}
	}
	return nil
}
