// Package apikeyleak is the API-key / token leakage
// inventory over recorded traffic: credential-shaped
// values turning up where they can be logged, cached or
// read by the wrong identity.
//
// Why its own module rather than folded into safetypolicy
// or errorleak: safetypolicy judges replay hazards by
// parameter name (a secret-shaped name in a URL), and
// errorleak judges verbose-error categories. This module
// judges the value's shape — known provider prefix
// formats and labelled secret fields — wherever it
// appears (request URL, request/response body, error
// response), and, crucially, whose key it is: the same
// hashed value sent by one identity and later served to
// another is a different signal from a server echoing a
// caller its own key, and neither is visible to a
// name-only or category-only scan.
//
// Patterns are prefix shapes, never values. Recognised:
// AWS access key IDs, GitHub tokens, GitLab personal
// access tokens, Slack tokens, Stripe live secret /
// restricted keys, Google API keys and OAuth client
// secrets, OpenAI-style secret keys, SendGrid, npm,
// PyPI, DigitalOcean, Shopify, Hugging Face and Groq
// tokens, PEM
// private-key headers, and labelled fields
// (api_key, client_secret, secret_key, access_token,
// auth_token, …) carrying a long opaque value. Stripe
// test keys and placeholder values (example, redacted,
// changeme, …) are not inventoried: they are not
// credentials. A bare "token" field is not labelled
// either — login responses legitimately mint session
// tokens, and JWT shape is jwtalg's axis.
//
// Ownership is by hash: a value is hashed (SHA-256) at
// scan time and only the hash is compared across
// exchanges; the value itself is never stored in an
// entry, printed, or included in a detail line. An entry
// keeps the pattern kind and location only.
//
// Verdicts, loudest first:
//
//   - cross_identity_key_served: a value one identity
//     sent (request URL or body) was served 2xx in a
//     response to a different identity.
//   - public_endpoint_key_exposure: a key-shaped value
//     was served 2xx to an anonymous-like identity
//     (anonymous/public/guest/…), on a path with a
//     "public" segment, or the same value was served to
//     two or more identities with no sender recorded —
//     the public/shared exposure shape.
//   - key_in_error_response: a key-shaped value in a
//     response body with status >= 400 — errors get
//     logged, pasted into tickets and shown to callers
//     who should never see a credential.
//   - key_in_url_served: a key-shaped value in the
//     request URL of a 2xx exchange — URLs land in logs,
//     history, referers and caches.
//   - key_in_response_body: a key-shaped value served
//     2xx to one identity that never sent it. This may
//     be legitimate issuance of the caller's own new key;
//     inventoried non-loud for review.
//   - own_key_echo: the response echoes a value the
//     same identity sent. Inventoried quiet, omitted
//     from the signals roll-up.
//   - key_in_request_body / key_in_url_unserved /
//     key_in_response_unserved: inventoried quiet.
//
// A verdict is a signal, never a finding: shape is not
// validity (a revoked, fake or honeypot key matches the
// same prefixes), a "cross-identity" serve may be a
// deliberately shared team key, and a public-endpoint
// key may be a publishable key by design. Confirmation
// is a live, authorised check; the oracle decides.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, values never
// recorded — pattern kind, location and endpoint
// template (query and userinfo stripped) only.
package apikeyleak

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossIdentityServed = "cross_identity_key_served"
	VerdictPublicExposure      = "public_endpoint_key_exposure"
	VerdictErrorResponse       = "key_in_error_response"
	VerdictURLServed           = "key_in_url_served"
	VerdictResponseBody        = "key_in_response_body"
	VerdictOwnKeyEcho          = "own_key_echo"
	VerdictRequestBody         = "key_in_request_body"
	VerdictURLUnserved         = "key_in_url_unserved"
	VerdictResponseUnserved    = "key_in_response_unserved"
)

// Pattern kinds. These are all that is ever kept about a
// value: which shape it matched, never the value or any
// part of it beyond the generic format name.
const (
	PatternAWSAccessKeyID    = "aws_access_key_id"
	PatternGitHubToken       = "github_token"
	PatternGitLabToken       = "gitlab_token"
	PatternSlackToken        = "slack_token"
	PatternStripeLiveSecret  = "stripe_live_secret"
	PatternGoogleAPIKey      = "google_api_key"
	PatternOpenAISecret      = "openai_secret_key"
	PatternPrivateKeyPEM     = "private_key_pem"
	PatternGoogleOAuthSecret = "google_oauth_secret"
	PatternSendGridKey       = "sendgrid_key"
	PatternNPMToken          = "npm_token"
	PatternPyPIToken         = "pypi_token"
	PatternDigitalOceanToken = "digitalocean_token"
	PatternShopifyToken      = "shopify_token"
	PatternHuggingFaceToken  = "huggingface_token"
	PatternGroqAPIKey        = "groq_api_key"
	PatternSlackWebhook      = "slack_webhook"
	PatternDiscordWebhook    = "discord_webhook"
	PatternTelegramBotToken  = "telegram_bot_token"
	PatternLinearAPIKey      = "linear_api_key"
	PatternSquareAccessToken = "square_access_token"
	PatternXAIKey            = "xai_api_key"
	PatternPerplexityKey     = "perplexity_api_key"
	PatternReplicateToken    = "replicate_token"
	PatternSupabaseKey       = "supabase_key"
	PatternSentryToken       = "sentry_auth_token"
	PatternGoogleOAuthToken  = "google_oauth_token"
	PatternMailgunKey        = "mailgun_key"
	PatternLabelledSecret    = "labelled_secret_field"
)

// Locations a pattern can be observed in.
const (
	LocationRequestURL    = "request_url"
	LocationRequestBody   = "request_body"
	LocationResponseBody  = "response_body"
	LocationErrorResponse = "error_response"
)

type patternDef struct {
	kind string
	// hints are literals at least one of which must
	// appear for re to match; they let benign bodies
	// skip the regex entirely (exact prefilter).
	hints []string
	re    *regexp.Regexp
}

// Provider prefix shapes. Lengths follow each provider's
// documented format; the boundary guards keep a prefix
// inside a longer identifier from matching.
var providerPatterns = []patternDef{
	{PatternAWSAccessKeyID, []string{"AKIA", "ASIA"}, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{PatternGitHubToken, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)},
	{PatternGitLabToken, []string{"glpat-", "glrt-", "gldt-", "glsoat-", "glagent-"}, regexp.MustCompile(`\b(?:glpat|glrt|gldt|glsoat|glagent)-[A-Za-z0-9_-]{20,}\b`)},
	{PatternSlackToken, []string{"xox", "xapp-"}, regexp.MustCompile(`\b(?:xox[baprs]|xapp|xoxe)-[A-Za-z0-9-]{10,}\b`)},
	{PatternStripeLiveSecret, []string{"k_live_", "whsec_"}, regexp.MustCompile(`\b(?:[rs]k_live|whsec)_[A-Za-z0-9]{16,}\b`)},
	{PatternGoogleAPIKey, []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{PatternOpenAISecret, []string{"sk-"}, regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
	{PatternGoogleOAuthSecret, []string{"GOCSPX-"}, regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{20,}\b`)},
	{PatternSendGridKey, []string{"SG."}, regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
	{PatternNPMToken, []string{"npm_"}, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{PatternPyPIToken, []string{"pypi-"}, regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{32,}\b`)},
	{PatternDigitalOceanToken, []string{"dop_v1_", "doo_v1_", "dor_v1_"}, regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}\b`)},
	{PatternShopifyToken, []string{"shp"}, regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}\b`)},
	{PatternHuggingFaceToken, []string{"hf_"}, regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`)},
	{PatternGroqAPIKey, []string{"gsk_"}, regexp.MustCompile(`\bgsk_[A-Za-z0-9]{40,}\b`)},
	// A Slack incoming-webhook URL is itself the
	// credential: anyone holding it can post
	// (2026-12-26).
	{PatternSlackWebhook, []string{"hooks.slack.com"}, regexp.MustCompile(`\bhttps://hooks\.slack\.com/services/T[A-Za-z0-9]{8,}/B[A-Za-z0-9]{8,}/[A-Za-z0-9]{24}\b`)},
	// A Discord incoming-webhook URL is likewise itself
	// the credential, and a Telegram bot token
	// (<bot id>:<35-char secret>) is one bare, with no
	// label needed (2026-12-28).
	{PatternDiscordWebhook, []string{"discord"}, regexp.MustCompile(`\bhttps://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{30,}`)},
	{PatternTelegramBotToken, []string{":"}, regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_-]{35,}`)},
	// Distinct-prefix provider keys (2026-12-28b):
	// Linear personal API keys and Square access tokens.
	{PatternLinearAPIKey, []string{"lin_api_"}, regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`)},
	{PatternSquareAccessToken, []string{"sq0atp-"}, regexp.MustCompile(`\bsq0atp-[A-Za-z0-9_-]{22}\b`)},
	// Distinct-prefix provider keys (2026-12-29):
	// xAI, Perplexity, Replicate, Supabase (PAT and
	// secret key), Sentry auth tokens, Google OAuth
	// access tokens and Mailgun keys, all served bare.
	{PatternXAIKey, []string{"xai-"}, regexp.MustCompile(`\bxai-[A-Za-z0-9]{40,}\b`)},
	{PatternPerplexityKey, []string{"pplx-"}, regexp.MustCompile(`\bpplx-[A-Za-z0-9]{40,}\b`)},
	{PatternReplicateToken, []string{"r8_"}, regexp.MustCompile(`\br8_[A-Za-z0-9]{30,}\b`)},
	{PatternSupabaseKey, []string{"sbp_", "sb_secret_"}, regexp.MustCompile(`\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,})\b`)},
	{PatternSentryToken, []string{"sntrys_"}, regexp.MustCompile(`\bsntrys_eyJ[A-Za-z0-9_-]{20,}\b`)},
	{PatternGoogleOAuthToken, []string{"ya29."}, regexp.MustCompile(`\bya29\.[A-Za-z0-9_-]{20,}\b`)},
	{PatternMailgunKey, []string{"key-"}, regexp.MustCompile(`\bkey-[a-f0-9]{32}\b`)},
	{PatternPrivateKeyPEM, []string{"PRIVATE KEY"}, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:[ \t]*\n[A-Za-z][A-Za-z-]*:[^\n]*)*(?:[A-Za-z0-9+/=\s]{16,})?`)},
}

// labelledRe matches a secret-named field carrying a long
// opaque value, in JSON, form, query, Ruby/PHP hash
// (=>), XML (element text or CDATA) or YAML block-scalar
// spelling; the value may be backtick- or smart-quoted
// as copied out of a document. The value is captured
// only to hash and placeholder-check it; it is never
// retained.
// A version suffix (api_key_v2), a bare digit suffix
// (api_key2) or array index (api_key[0]=) still names
// the secret; an identifier suffix (api_key_id,
// access_token_expiry) does not and stays quiet. Values
// may carry symbols — real secrets do, including a
// leading -/_/+/ (base64 alphabets) and an interior
// colon (bot-token shape) — but not quotes, whitespace
// or form delimiters.
var labelledRe = regexp.MustCompile(
	"(?i)(?:api[_. -]?keys?|apikey|api[_. -]?secret|api[_. -]?token|app[_. -]?secret|bearer[_. -]?token|client[_. -]?secret|consumer[_. -]?secret|master[_. -]?key|oauth[_. -]?token|service[_. -]?key|session[_. -]?secret|session[_. -]?token|shared[_. -]?secret|webhook[_. -]?secret|secret[_. -]?key|secret[_. -]?token|access[_. -]?key|auth[_. -]?key|access[_. -]?token|auth[_. -]?token|refresh[_. -]?token|private[_. -]?key|private[_. -]?token|encryption[_. -]?key|signing[_. -]?key|aws[_. -]?secret[_. -]?access[_. -]?key|recovery[_. -]?phrase|backup[_. -]?phrase|master[_. -]?seed|backup[_. -]?seed|seed[_. -]?words|hmac[_. -]?key|aes[_. -]?key|pgp[_. -]?key|deploy[_. -]?key|pre[_. -]?shared[_. -]?key)(?:[_. -]?v\\d+|\\d+)?(?:\\[\\d*\\])?(?:[\"'`\u201c\u201d\u2018\u2019]?\\s*(?:=>|[:=])\\s*(?:\\[\\s*)?[\"'`\u201c\u201d\u2018\u2019]?|[:=]\\s*[>|][+-]?[ \\t]*\\r?\\n[ \\t]*[\"']?|>\\s*(?:<!\\[CDATA\\[)?)([A-Za-z0-9!#$%^*~\\-+/_][A-Za-z0-9._\\-+/=:!#$%^*~@]{15,})")

// arrayValueRe continues a labelled array value:
// api_keys: ["first", "second", …] — every element is
// the same labelled secret, not only the first.
var arrayValueRe = regexp.MustCompile(
	"\\A\\s*,\\s*[\"'`\u201c\u2018]?([A-Za-z0-9!#$%^*~\\-+/_][A-Za-z0-9._\\-+/=:!#$%^*~@]{15,})")

// labelledArrayOpenRe distinguishes a value array
// (api_keys: ["a", …]) from an index (api_key[0]=…):
// only the former labels the following elements.
var labelledArrayOpenRe = regexp.MustCompile(
	"(?:=>|[:=])\\s*\\[\\s*[\"'`\u201c\u2018]?\\z")

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
	// stripeNonSecretRe matches Stripe test secret /
	// restricted keys and publishable keys (live or
	// test): shapes that are not credentials.
	stripeNonSecretRe = regexp.MustCompile(`^(?:[rs]k_test|pk_(?:live|test))_[A-Za-z0-9]{8,}$`)
)

// placeholderFragments mark values that are documentation
// or redaction, not credentials.
var placeholderFragments = []string{
	"example", "placeholder", "redacted", "changeme",
	"your-", "your_", "dummy", "xxxx", "00000000",
	"12345678", "abcdefgh",
}

var anonymousIdentities = map[string]bool{
	"": true, "anonymous": true, "anon": true,
	"public": true, "guest": true,
	"unauthenticated": true, "none": true,
	"guest-user": true, "anon-user": true,
	"unauthenticated-user": true, "visitor": true,
	"logged-out": true, "signed-out": true,
	"null": true, "nobody": true,
	"anonymous-user": true, "public-user": true,
}

// isAnonymousIdentity judges a normalised label against
// the anonymous-like set, folding underscore separators
// and trailing punctuation (guest_user, anon.) so
// spelling variants cannot dodge the public-exposure
// verdict. Whole-label only: guesthouse-admin is a real
// identity.
func isAnonymousIdentity(label string) bool {
	canonical := strings.ReplaceAll(label, "_", "-")
	canonical = strings.TrimRight(canonical, ".-")
	return anonymousIdentities[canonical]
}

// Entry is one (method, endpoint template, verdict,
// pattern, location) inventory row. No part of any key
// value is recorded.
type Entry struct {
	Method     string   // uppercased recorded method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Pattern    string   // one of the Pattern* constants; shape only
	Location   string   // one of the Location* constants
	Identities []string // identities the shape was observed for, sorted
	Hits       int      // recorded exchanges in the group carrying the shape
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: pattern kind and location only.
func (e Entry) Detail() string {
	// Scrub at render time so a hand-built entry cannot
	// leak a key-shaped identity/endpoint or inject
	// control junk; Analyze-produced entries are already
	// clean and render unchanged.
	endpoint := cleanDetailField(e.Endpoint)
	if strings.Contains(endpoint, " ") || carriesKeyShape(endpoint) {
		endpoint = "{redacted}"
	}
	// Method and pattern print too: a key-shaped value
	// parked in either field of a hand-built entry must
	// not ride out through the detail line.
	method := normaliseMethod(e.Method)
	if carriesKeyShape(method) {
		method = "{redacted}"
	}
	pattern := cleanDetailField(e.Pattern)
	if pattern == "" || strings.Contains(pattern, " ") ||
		carriesKeyShape(pattern) {
		pattern = "{redacted}"
	}
	identities := []string{}
	seenIdentity := map[string]bool{}
	for _, identity := range e.Identities {
		// Normalise as Analyze does: one token, so a
		// comma/space spelling cannot fake a second
		// identity in the rendered line.
		identity = normaliseIdentity(identity)
		if identity == "" || strings.Contains(identity, "@") ||
			carriesKeyShape(identity) || digitHeavy(identity) ||
			seenIdentity[identity] {
			continue
		}
		seenIdentity[identity] = true
		identities = append(identities, identity)
	}
	where := fmt.Sprintf("%s %s carried a %s-shaped value in the %s",
		method, endpoint, pattern,
		locationLabel(e.Location))
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; value not recorded",
		e.Hits, strings.Join(identities, ", "), joinStatuses(e.Statuses))
	fix := "fix if confirmed: revoke and rotate the exposed credential, stop returning key material in responses, and keep secrets out of URLs and error bodies"
	switch e.Verdict {
	case VerdictCrossIdentityServed:
		return fmt.Sprintf("%s and the same value (compared by hash) was served to a different identity than the one that sent it (%s) — signal only: shape is not validity and a shared team key looks identical; %s",
			where, seen, fix)
	case VerdictPublicExposure:
		return fmt.Sprintf("%s on a public-shaped surface (anonymous identity, public path segment, or the same value served to multiple identities) (%s) — signal only: a publishable key by design looks identical; %s",
			where, seen, fix)
	case VerdictErrorResponse:
		return fmt.Sprintf("%s (%s) — signal only: errors are logged and pasted into tickets; %s",
			where, seen, fix)
	case VerdictURLServed:
		return fmt.Sprintf("%s of a served exchange (%s) — signal only: URLs land in logs, history and referers; move the credential to a header and rotate it if it was ever real",
			where, seen)
	case VerdictResponseBody:
		return fmt.Sprintf("%s served to an identity that never sent it (%s) — inventoried for review: legitimate issuance of the caller's own new key looks identical",
			where, seen)
	case VerdictOwnKeyEcho:
		return fmt.Sprintf("%s echoing a value the same identity sent, compared by hash (%s) — inventoried quiet",
			where, seen)
	case VerdictRequestBody, VerdictURLUnserved, VerdictResponseUnserved:
		return fmt.Sprintf("%s (%s) — inventoried quiet", where, seen)
	default:
		return fmt.Sprintf("%s (%s) — unknown verdict, could not be judged", where, seen)
	}
}

// digitHeavy reports whether a label carries seven or
// more digits — phone/SSN/account-number shaped. Such a
// label is personal data, not a name to print (the
// piileak inventory applies the same rule); ownership
// comparison still uses the full label internally.
func digitHeavy(label string) bool {
	digits := 0
	for _, r := range label {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits >= 7
}

// cleanDetailField drops control/format runes from a
// string about to be printed in a detail line.
func cleanDetailField(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func locationLabel(location string) string {
	switch location {
	case LocationRequestURL:
		return "request URL"
	case LocationRequestBody:
		return "request body"
	case LocationErrorResponse:
		return "error response"
	default:
		return "response body"
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

type occurrence struct {
	exchange int
	pattern  string
	location string
	hash     [sha256.Size]byte
	// comparable is false when the match carries no
	// value material to compare ownership by (a PEM
	// header with no key body): such occurrences are
	// inventoried but never prove who sent what.
	comparable bool
}

// Analyze inventories key-shaped values in recorded
// URLs and bodies, loudest verdict first. Ownership is
// resolved across the whole recording by value hash:
// who sent a value (request URL/body) versus who was
// served it (response body).
func Analyze(exchanges []models.Exchange) []Entry {
	var occs []occurrence
	senders := map[[sha256.Size]byte]map[string]bool{}
	servedTo := map[[sha256.Size]byte]map[string]bool{}
	for i, ex := range exchanges {
		// A URL fragment is never sent to the server:
		// a key carried only there was not in the
		// served URL (2026-12-26, jwtalg rule).
		requestURL := ex.URL
		if j := strings.Index(requestURL, "#"); j >= 0 {
			requestURL = requestURL[:j]
		}
		for _, occ := range scan(requestURL, LocationRequestURL) {
			occ.exchange = i
			occs = append(occs, occ)
			if occ.comparable {
				addIdentity(senders, occ.hash, normaliseIdentity(ex.IdentityLabel))
			}
		}
		for _, occ := range scan(ex.RequestBody, LocationRequestBody) {
			occ.exchange = i
			occs = append(occs, occ)
			if occ.comparable {
				addIdentity(senders, occ.hash, normaliseIdentity(ex.IdentityLabel))
			}
		}
		location := LocationResponseBody
		if ex.Status >= 400 {
			location = LocationErrorResponse
		}
		for _, occ := range scan(ex.ResponseBody, location) {
			occ.exchange = i
			occs = append(occs, occ)
			if occ.comparable && ex.Status >= 200 && ex.Status < 300 {
				addIdentity(servedTo, occ.hash, normaliseIdentity(ex.IdentityLabel))
			}
		}
	}

	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		seenIn     map[int]bool // one hit per exchange per group
	}
	groups := map[string]*entryAgg{}
	for _, occ := range occs {
		ex := exchanges[occ.exchange]
		verdict := classify(ex, occ, senders[occ.hash], servedTo[occ.hash])
		method := normaliseMethod(ex.Method)
		endpoint := endpointTemplate(ex.URL)
		key := strings.Join([]string{method, endpoint, verdict, occ.pattern, occ.location}, "\x00")
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry: Entry{Method: method, Endpoint: endpoint,
					Verdict: verdict, Pattern: occ.pattern, Location: occ.location},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				seenIn:     map[int]bool{},
			}
			groups[key] = agg
		}
		if !agg.seenIn[occ.exchange] {
			agg.seenIn[occ.exchange] = true
			agg.entry.Hits++
		}
		if label := normaliseIdentity(ex.IdentityLabel); label != "" &&
			!strings.Contains(label, "@") && !carriesKeyShape(label) &&
			!digitHeavy(label) {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		if out[i].Pattern != out[j].Pattern {
			return out[i].Pattern < out[j].Pattern
		}
		return out[i].Location < out[j].Location
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictCrossIdentityServed:
		return 0
	case VerdictPublicExposure:
		return 1
	case VerdictErrorResponse:
		return 2
	case VerdictURLServed:
		return 3
	case VerdictResponseBody:
		return 4
	case VerdictOwnKeyEcho:
		return 5
	case VerdictRequestBody:
		return 6
	case VerdictURLUnserved:
		return 7
	default: // VerdictResponseUnserved
		return 8
	}
}

// classify judges one occurrence. Response occurrences
// are judged against who sent the same hashed value and
// who else was served it; request occurrences against
// where the value travelled.
func classify(ex models.Exchange, occ occurrence, sentBy, served map[string]bool) string {
	served2xx := ex.Status >= 200 && ex.Status < 300
	switch occ.location {
	case LocationRequestURL:
		if served2xx {
			return VerdictURLServed
		}
		return VerdictURLUnserved
	case LocationRequestBody:
		return VerdictRequestBody
	case LocationErrorResponse:
		recipient := normaliseIdentity(ex.IdentityLabel)
		realSender := false
		for sender := range sentBy {
			if !isAnonymousIdentity(sender) && sender != recipient {
				realSender = true
			}
		}
		if realSender {
			return VerdictCrossIdentityServed
		}
		return VerdictErrorResponse
	}
	// Response body.
	if !served2xx {
		return VerdictResponseUnserved
	}
	recipient := normaliseIdentity(ex.IdentityLabel)
	realSender := false
	anonSender := false
	for sender := range sentBy {
		if isAnonymousIdentity(sender) {
			anonSender = true
		} else if sender != recipient {
			realSender = true
		}
	}
	// A real other sender wins over own-echo: alice and
	// bob both sent the same value and alice is served
	// it — the cross-identity shape must not be masked
	// quiet just because the recipient also sent it
	// (the error-response branch already judges so).
	if realSender {
		return VerdictCrossIdentityServed
	}
	// Public/anonymous surface wins over own-echo
	// (review 2026-12-27).
	if isAnonymousIdentity(recipient) {
		return VerdictPublicExposure
	}
	if sentBy[recipient] && recipient != "" {
		return VerdictOwnKeyEcho
	}
	if anonSender || isAnonymousIdentity(recipient) ||
		hasPublicSegment(ex.URL) ||
		(len(sentBy) == 0 && len(served) >= 2) {
		return VerdictPublicExposure
	}
	return VerdictResponseBody
}

func addIdentity(m map[[sha256.Size]byte]map[string]bool, hash [sha256.Size]byte, identity string) {
	set, ok := m[hash]
	if !ok {
		set = map[string]bool{}
		m[hash] = set
	}
	set[identity] = true
}

// scan finds key-shaped values in one text. Each distinct
// (pattern, value hash) is returned once; a labelled
// field whose value already matched a provider pattern
// is not double-counted. Values are hashed immediately
// and never retained.
func scan(text, location string) []occurrence {
	if text == "" {
		return nil
	}
	text = decodeVariants(text)
	seen := map[string]bool{}
	var out []occurrence
	add := func(pattern, value string) {
		hash := hashValue(value)
		comparable := true
		if pattern == PatternPrivateKeyPEM {
			// Ownership compares key material, not the
			// header line every private key shares, and
			// not prose the greedy body match swallowed
			// after the material when no END line
			// stopped it: the same key sent with a
			// trailing comment and served bare is the
			// same credential.
			if material := pemMaterial(value); material != "" {
				hash = hashValue(material)
				alnum := 0
				for _, r := range material {
					if unicode.IsLetter(r) || unicode.IsDigit(r) {
						alnum++
					}
				}
				comparable = alnum >= 16
			} else {
				comparable = false
			}
		}
		key := pattern + "\x00" + string(hash[:])
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, occurrence{pattern: pattern, location: location,
			hash: hash, comparable: comparable})
	}
	providerHashes := map[[sha256.Size]byte]bool{}
	for _, def := range providerPatterns {
		hinted := false
		for _, hint := range def.hints {
			if strings.Contains(text, hint) {
				hinted = true
				break
			}
		}
		if !hinted {
			continue
		}
		for _, value := range def.re.FindAllString(text, -1) {
			if isPlaceholder(value) {
				continue
			}
			providerHashes[hashValue(value)] = true
			add(def.kind, value)
		}
	}
	lowered := strings.ToLower(text)
	hasLabelWord := strings.Contains(lowered, "key") ||
		strings.Contains(lowered, "secret") ||
		strings.Contains(lowered, "token") ||
		// Compound labels with no trigger word
		// (2026-12-29b).
		strings.Contains(lowered, "phrase") ||
		strings.Contains(lowered, "seed")
	addLabelled := func(value string) {
		value = strings.TrimRight(value, ".,;!")
		// Stripe test keys and publishable keys are not
		// credentials (package doc): the provider pattern
		// already excludes them, so a secret-named field
		// must not re-add them as labelled secrets.
		if stripeNonSecretRe.MatchString(value) {
			return
		}
		// A URL parked in a secret-named field is an
		// endpoint, not a credential (the interior
		// colon the bot-token shape needs would
		// otherwise capture the whole URL).
		if isPlaceholder(value) || isJWTShaped(value) ||
			strings.Contains(value, "://") {
			return
		}
		if providerHashes[hashValue(value)] {
			return
		}
		add(PatternLabelledSecret, value)
	}
	var labelledMatches [][]int
	if hasLabelWord {
		labelledMatches = labelledRe.FindAllStringSubmatchIndex(text, -1)
	}
	for _, m := range labelledMatches {
		addLabelled(text[m[2]:m[3]])
		// A labelled array (api_keys: ["a", "b"]) labels
		// every element: continue past each comma until
		// the closing bracket, so ownership of the
		// second key is not invisible. The opening
		// bracket is in the match before the value.
		if !labelledArrayOpenRe.MatchString(text[m[0]:m[2]]) {
			continue
		}
		rest := text[m[3]:]
		for {
			// Skip the closing quote of the element just
			// read before looking for the comma.
			trimmed := strings.TrimLeft(rest,
				"\"'`\u201d\u2019 \t")
			next := arrayValueRe.FindStringSubmatchIndex(trimmed)
			if next == nil {
				break
			}
			addLabelled(trimmed[next[2]:next[3]])
			rest = trimmed[next[3]:]
		}
	}
	// Whole-value base64/hex encodings of a credential
	// (2026-12-28): decoded scan-time only, hashed by
	// add/addLabelled, never retained.
	scanEmbeddedCredentials(text, addLabelled)
	scanEncodedValues(text, add, addLabelled)
	return out
}

// pemMaterial extracts the base64 key material from a
// matched PEM block: the leading run of pure-base64
// lines after the header (PEM header lines such as
// Proc-Type: are skipped before the material starts).
// The first prose line ends the material, so trailing
// commentary swallowed by the body match cannot split
// ownership. Empty when the match is a bare header.
func pemMaterial(value string) string {
	rest := value
	if i := strings.Index(rest, "-----"); i >= 0 {
		if j := strings.Index(rest[i+5:], "-----"); j >= 0 {
			rest = rest[i+5+j+5:]
		}
	}
	var material strings.Builder
	for _, line := range strings.Split(rest, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		token := fields[0]
		if material.Len() == 0 && strings.Contains(token, ":") {
			continue // PEM header line, not material
		}
		// A material line is a base64 line: length a
		// multiple of four, and a line carrying prose
		// after the token only counts when the token
		// itself is material-sized — a prose line's
		// first word is base64-shaped too and must not
		// be appended to the material.
		if !isBase64Token(token) || len(token)%4 != 0 ||
			(material.Len() == 0 && len(token) < 16) ||
			(material.Len() > 0 && len(token) < 4) ||
			(len(fields) > 1 && len(token) < 16) {
			break
		}
		material.WriteString(token)
		if len(fields) > 1 {
			break // prose follows the material on this line
		}
	}
	return material.String()
}

func isBase64Token(token string) bool {
	for _, r := range token {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '+' || r == '/' || r == '=') {
			return false
		}
	}
	return token != ""
}

// hashValue hashes a matched value for ownership
// comparison. Trailing base64 padding is spelling, not
// material: a value sent padded and served unpadded is
// the same credential.
func hashValue(value string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.TrimRight(value, "=")))
}

// isPlaceholder reports whether a value is documentation
// or redaction rather than a credential. The PEM header
// is a shape with no value, never a placeholder.
func isPlaceholder(value string) bool {
	if strings.HasPrefix(value, "-----BEGIN") {
		return false
	}
	lowered := strings.ToLower(value)
	// A short unit repeated to fill the value
	// (aaaa…, abab…, nullnull…) is filler, not a
	// credential: no real key is exactly periodic.
	if len(lowered) >= 16 {
		for unit := 1; unit <= 8; unit++ {
			if len(lowered)%unit != 0 {
				continue
			}
			if strings.Repeat(lowered[:unit], len(lowered)/unit) == lowered {
				return true
			}
		}
	}
	for _, fragment := range placeholderFragments {
		// A placeholder word repeated to fill a token
		// (ghp_exampleexample…) is documentation even
		// though each occurrence is glued to the next.
		if strings.Count(lowered, fragment) >= 2 {
			return true
		}
		if fragment == "xxxx" || fragment == "00000000" || fragment == "12345678" || fragment == "abcdefgh" {
			if strings.HasPrefix(lowered, fragment) || strings.HasSuffix(lowered, fragment) ||
				strings.Count(lowered, fragment) >= 2 {
				return true
			}
			continue
		}
		// A fragment buried inside an otherwise random
		// value (alphanumerics on both sides) is part of
		// the credential, not documentation: only a
		// prefix, suffix or delimiter-bounded fragment
		// marks a placeholder.
		if strings.HasPrefix(lowered, fragment) ||
			strings.HasSuffix(lowered, fragment) {
			return true
		}
		for start := 0; ; {
			i := strings.Index(lowered[start:], fragment)
			if i < 0 {
				break
			}
			i += start
			before := i == 0 || !isAlnumByte(lowered[i-1])
			// A delimiter-terminated fragment (your-,
			// your_) is a whole word wherever it starts
			// at a delimiter: insert-your-key-here.
			after := !isAlnumByte(fragment[len(fragment)-1]) ||
				i+len(fragment) >= len(lowered) ||
				!isAlnumByte(lowered[i+len(fragment)])
			if before && after {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func isAlnumByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// isJWTShaped keeps labelled JWTs out: token shape is
// jwtalg's axis, and login/OAuth issuance is legitimate.
func isJWTShaped(value string) bool {
	return strings.HasPrefix(value, "eyJ") && strings.Count(value, ".") >= 2
}

func hasPublicSegment(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, seg := range canonicalSegments(parsed) {
		if strings.TrimSuffix(seg, ".") == "public" ||
			strings.TrimSuffix(percentDecodeASCII(seg), ".") == "public" {
			return true
		}
	}
	return false
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}. The query
// string, fragment and any userinfo are stripped, and a
// segment that itself carries a key-shaped value (a key
// riding in the path) is redacted, so no credential value
// can land in an entry.
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range canonicalSegments(parsed) {
		if len(segments) >= 24 {
			// Bound the template: a path with thousands
			// of segments must not print unbounded.
			segments = append(segments, "{id}")
			break
		}
		if segmentCarriesKey(seg) {
			segments = append(segments, "{redacted}")
		} else if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			shortIDSegment(seg) || len(seg) > 48 || longAlphaSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		if scheme == "" || len(scheme) > 16 || carriesKeyShape(scheme) {
			scheme = "https"
		}
		host := strings.ToLower(parsed.Host)
		if len(host) > 253 || carriesKeyShape(host) ||
			strings.HasPrefix(host, "akia") || strings.HasPrefix(host, "asia") {
			host = "{redacted}"
		} else {
			if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
				// Only the scheme's own default port
				// folds: https://host:80 is a different
				// origin from https://host and must not
				// pool with it (2026-12-26).
				if port := host[i+1:]; scheme == "https" && port == "443" ||
					scheme == "http" && port == "80" {
					host = host[:i]
				}
			}
			host = strings.TrimSuffix(host, ".")
		}
		endpoint = scheme + "://" + host + endpoint
	}
	return endpoint
}

// segmentCarriesKey reports whether one path segment
// contains a key-shaped value. Segments arrive
// lowercased by canonicalisation, so the check is
// case-insensitive shape matching, not the
// case-sensitive provider patterns: an exact AWS or
// Google key as a whole segment lowercases to a shape
// the provider regexes miss, and must still redact.
func segmentCarriesKey(seg string) bool {
	return carriesKeyShape(seg)
}

// loweredKeyShapeRe matches provider shapes in
// lowercased text with no word boundaries, so glued
// and exact-segment spellings both count. It is a
// redaction check only, never a detection pattern.
var loweredKeyShapeRe = regexp.MustCompile(
	`(?:akia|asia)[0-9a-z]{16}` +
		`|gh[pousr]_[a-z0-9]{36,}` +
		`|github_pat_[a-z0-9_]{22,}` +
		`|(?:glpat|glrt)-[a-z0-9_-]{20,}` +
		`|(?:xox[baprs]|xapp|xoxe)-[a-z0-9-]{10,}` +
		`|(?:[rs]k_live|whsec)_[a-z0-9]{16,}` +
		`|aiza[0-9a-z_-]{35}` +
		`|sk-(?:proj-)?[a-z0-9_-]{20,}` +
		`|gocspx-[a-z0-9_-]{20,}` +
		`|sg\.[a-z0-9_-]{22}\.[a-z0-9_-]{43}` +
		`|npm_[a-z0-9]{36}` +
		`|pypi-[a-z0-9_-]{32,}` +
		`|dop_v1_[a-f0-9]{64}` +
		`|shp(?:at|ca|pa|ss)_[a-f0-9]{32}` +
		`|hf_[a-z0-9]{34,}` +
		`|gsk_[a-z0-9]{40,}` +
		`|hooks\.slack\.com/services/t[a-z0-9]{8,}/b[a-z0-9]{8,}/[a-z0-9]{24}` +
		`|(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[a-z0-9_-]{30,}` +
		`|\d{8,10}:[a-z0-9_-]{35,}` +
		`|lin_api_[a-z0-9]{40}` +
		`|sq0atp-[a-z0-9_-]{22}` +
		`|private[-_ ]key`)

// carriesKeyShape reports whether text contains a
// key-shaped value in any case, glued or standalone,
// as recorded or after escape decoding. Used wherever
// a recorded string might be printed (endpoint
// segment, host, identity label).
func carriesKeyShape(text string) bool {
	if len(scan(text, LocationRequestBody)) > 0 {
		return true
	}
	lowered := strings.ToLower(decodeVariants(text))
	return loweredKeyShapeRe.MatchString(lowered)
}

func longAlphaSegment(seg string) bool {
	if len(seg) < 24 {
		return false
	}
	for _, r := range seg {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for status := range set {
		out = append(out, status)
	}
	sort.Ints(out)
	return out
}

// normaliseIdentity folds an identity label to its
// first token, lowercased, cut at the first character
// that cannot appear in a label (control, comma,
// brackets, bidi marks) and capped, so case/padding/
// junk variants aggregate as one identity and nothing
// injects into a detail line. Labels print lowercased.
// foldLookalikes folds fullwidth ASCII and Cyrillic/
// Greek homoglyph letters to the Latin letter they
// imitate, so a lookalike spelling of an identity or
// method aggregates with the plain form instead of
// fabricating a second identity (and a loud
// cross-identity verdict).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3000':
			return ' '
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

func normaliseIdentity(label string) string {
	fields := strings.Fields(foldLookalikes(label))
	if len(fields) == 0 {
		return ""
	}
	token := fields[0]
	cut := len(token)
	for i, r := range token {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '.' || r == '_' || r == '-' || r == '@' || r == '+') {
			cut = i
			break
		}
	}
	token = strings.ToLower(token[:cut])
	return capBytes(token, 64)
}

// capBytes truncates to at most n bytes without
// splitting a multi-byte rune: a byte cap landing
// mid-rune would print invalid UTF-8 in an entry.
func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// normaliseMethod folds a method to the leading
// letter/hyphen run of its first token, uppercased and
// capped: padded/case variants aggregate, and control
// junk after the verb neither splits the group nor
// injects into a detail line.
func normaliseMethod(method string) string {
	fields := strings.Fields(foldLookalikes(method))
	if len(fields) == 0 {
		return ""
	}
	token := fields[0]
	cut := len(token)
	for i, r := range token {
		if !(unicode.IsLetter(r) || r == '-') {
			cut = i
			break
		}
	}
	token = strings.ToUpper(token[:cut])
	return capBytes(token, 32)
}

var (
	// HTML numeric references: &#X41; and the
	// semicolon-less &#65 spelling both decode in a
	// browser, so both decode here.
	htmlNumericRe = regexp.MustCompile(`&#([xX][0-9a-fA-F]+|[0-9]+);?`)
	// A block comment between the quoted halves is
	// whitespace to a JS parser: "sk-"/*x*/+"…" joins.
	// PHP dot concat ("sk-" . "…") and adjacent string
	// literals ("sk-" "…", Python/C) join the same way
	// (2026-12-28).
	concatRe = regexp.MustCompile("[\"'`]\\s*(?:/\\*(?s:.*?)\\*/\\s*)?(?:\\+|\\.)?\\s*(?:/\\*(?s:.*?)\\*/\\s*)?[\"'`]")
)

// htmlNamedEntities are the named references an HTML
// parser decodes to the punctuation a key shape or a
// labelled field name is spelled with (api&UnderBar;key).
var htmlNamedEntities = []struct{ name, decoded string }{
	{"&quot;", `"`}, {"&apos;", "'"}, {"&amp;", "&"},
	{"&lt;", "<"}, {"&gt;", ">"}, {"&UnderBar;", "_"},
	{"&lowbar;", "_"}, {"&period;", "."}, {"&hyphen;", "-"},
	{"&sol;", "/"}, {"&colon;", ":"}, {"&equals;", "="},
	{"&semi;", ";"}, {"&comma;", ","}, {"&plus;", "+"},
	{"&num;", "#"}, {"&percnt;", "%"}, {"&ast;", "*"},
	{"&dollar;", "$"}, {"&commat;", "@"}, {"&excl;", "!"},
	{"&quest;", "?"}, {"&Hat;", "^"}, {"&tilde;", "~"},
	{"&verbar;", "|"}, {"&lpar;", "("}, {"&rpar;", ")"},
	{"&lsqb;", "["}, {"&rsqb;", "]"}, {"&lcub;", "{"},
	{"&rcub;", "}"}, {"&Tab;", "\t"}, {"&NewLine;", "\n"},
}

// decodeVariants decodes the escape spellings a JSON,
// URL or HTML parser decodes before use — percent,
// unicode and hex escapes, HTML entities, simple backslash
// escapes — for any character, not only underscore,
// plus split/concatenated string joins, zero-width
// insertions and fullwidth/homoglyph lookalikes of the
// ASCII a key shape is spelled with. Scan-time only;
// decoded text is never printed. Two rounds catch
// double encoding.
func decodeVariants(text string) string {
	out := foldLookalikes(text)
	for round := 0; round < 2; round++ {
		out = percentDecodeASCII(out)
		if !strings.Contains(out, "&") {
			out = backslashDecode(out)
			continue
		}
		out = htmlNumericRe.ReplaceAllStringFunc(out, func(m string) string {
			body := strings.TrimSuffix(m[2:], ";")
			n, err := strconv.ParseInt(strings.TrimLeft(body, "xX"), 16, 32)
			if body[0] != 'x' && body[0] != 'X' {
				n, err = strconv.ParseInt(body, 10, 32)
			}
			if err != nil || n < 0x20 || n > 0x7e {
				return m
			}
			return string(rune(n))
		})
		for _, pair := range htmlNamedEntities {
			out = strings.ReplaceAll(out, pair.name, pair.decoded)
		}
		out = backslashDecode(out)
	}
	// Zero-width insertions drop before the concat join,
	// so a zero-width between the quoted halves cannot
	// keep them apart.
	out = strings.Map(func(r rune) rune {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\ufeff', '\u00ad':
			return -1
		}
		return r
	}, out)
	out = joinArrayLiterals(out)
	out = concatRe.ReplaceAllString(out, "")
	return out
}

func percentDecodeASCII(text string) string {
	if !strings.Contains(text, "%") {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			if n, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil &&
				(n == '\t' || n == '\n' || n == '\r' || (n >= 0x20 && n <= 0x7e)) {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(text[i])
	}
	return b.String()
}

func backslashDecode(text string) string {
	if !strings.Contains(text, "\\") {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		if text[i] != 0x5c || i+1 >= len(text) {
			b.WriteByte(text[i])
			i++
			continue
		}
		rest := text[i+1:]
		switch {
		case rest[0] == '\n':
			// Line continuation joins the halves.
			i += 2
			continue
		case rest[0] == '\r':
			i += 2
			if i < len(text) && text[i] == '\n' {
				i++
			}
			continue
		case rest[0] == 'U' && len(rest) >= 9:
			// Python code-point escape \U0000005f.
			if n, err := strconv.ParseUint(rest[1:9], 16, 32); err == nil && n <= 0x7e {
				b.WriteByte(byte(n))
				i += 10
				continue
			}
			b.WriteByte(text[i])
			i++
		case rest[0] >= '0' && rest[0] <= '7':
			// Octal escape: \137 is underscore.
			end := 0
			for end < len(rest) && end < 3 &&
				rest[end] >= '0' && rest[end] <= '7' {
				end++
			}
			if n, err := strconv.ParseUint(rest[:end], 8, 32); err == nil && n >= 0x20 && n <= 0x7e {
				b.WriteByte(byte(n))
				i += 1 + end
				continue
			}
			b.WriteByte(text[i])
			i++
		case rest[0] == 'u' && len(rest) >= 4 && rest[1] == '{':
			// JS code-point escape \u{41}.
			if end := strings.IndexByte(rest, '}'); end > 2 {
				if n, err := strconv.ParseUint(rest[2:end], 16, 32); err == nil && n <= 0x7e {
					b.WriteByte(byte(n))
					i += end + 2
					continue
				}
			}
			b.WriteByte(text[i])
			i++
		case rest[0] == 'u' && len(rest) >= 5:
			if n, err := strconv.ParseUint(rest[1:5], 16, 32); err == nil && n <= 0x7e {
				b.WriteByte(byte(n))
				i += 6
				continue
			}
		case rest[0] == 'x' && len(rest) >= 3:
			if n, err := strconv.ParseUint(rest[1:3], 16, 8); err == nil && n <= 0x7e {
				b.WriteByte(byte(n))
				i += 4
				continue
			}
		case rest[0] == 'n':
			b.WriteByte('\n')
			i += 2
			continue
		case rest[0] == 'r':
			b.WriteByte('\r')
			i += 2
			continue
		case rest[0] == 't':
			b.WriteByte('\t')
			i += 2
			continue
		case rest[0] == '/' || rest[0] == '"' || rest[0] == 0x27 || rest[0] == 0x5c:
			b.WriteByte(rest[0])
			i += 2
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

func canonicalSegments(parsed *url.URL) []string {
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		for _, part := range strings.Split(seg, "/") {
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			if cut := strings.IndexFunc(part, func(r rune) bool {
				return unicode.IsControl(r) || unicode.IsSpace(r) ||
					unicode.Is(unicode.Cf, r)
			}); cut >= 0 {
				part = part[:cut]
			}
			part = strings.ToLower(strings.TrimSpace(part))
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
				continue
			}
			out = append(out, part)
		}
	}
	return out
}

func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	hex := len(seg) == 24
	for _, r := range seg {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			hex = false
		}
	}
	return hex || (hasLetter && len(seg) >= 5)
}
