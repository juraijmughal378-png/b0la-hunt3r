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
// PyPI, DigitalOcean and Shopify tokens, PEM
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
	{PatternGitLabToken, []string{"glpat-", "glrt-"}, regexp.MustCompile(`\b(?:glpat|glrt)-[A-Za-z0-9_-]{20,}\b`)},
	{PatternSlackToken, []string{"xox", "xapp-"}, regexp.MustCompile(`\b(?:xox[baprs]|xapp|xoxe)-[A-Za-z0-9-]{10,}\b`)},
	{PatternStripeLiveSecret, []string{"k_live_", "whsec_"}, regexp.MustCompile(`\b(?:[rs]k_live|whsec)_[A-Za-z0-9]{16,}\b`)},
	{PatternGoogleAPIKey, []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{PatternOpenAISecret, []string{"sk-"}, regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
	{PatternGoogleOAuthSecret, []string{"GOCSPX-"}, regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{20,}\b`)},
	{PatternSendGridKey, []string{"SG."}, regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
	{PatternNPMToken, []string{"npm_"}, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{PatternPyPIToken, []string{"pypi-"}, regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{32,}\b`)},
	{PatternDigitalOceanToken, []string{"dop_v1_"}, regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`)},
	{PatternShopifyToken, []string{"shp"}, regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}\b`)},
	{PatternPrivateKeyPEM, []string{"PRIVATE KEY"}, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:[A-Za-z0-9+/=\s]{16,})?`)},
}

// labelledRe matches a secret-named field carrying a long
// opaque value, in JSON, form or query spelling. The
// value is captured only to hash and placeholder-check
// it; it is never retained.
// A version suffix (api_key_v2) or array index
// (api_key[0]=) still names the secret; an identifier
// suffix (api_key_id, access_token_expiry) does not and
// stays quiet. Values may carry symbols — real secrets
// do — but not quotes, whitespace or form delimiters.
var labelledRe = regexp.MustCompile(
	`(?i)(?:api[_-]?keys?|apikey|api[_-]?secret|app[_-]?secret|client[_-]?secret|consumer[_-]?secret|session[_-]?secret|shared[_-]?secret|webhook[_-]?secret|secret[_-]?key|secret[_-]?token|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|private[_-]?token|encryption[_-]?key|signing[_-]?key|aws[_-]?secret[_-]?access[_-]?key)(?:[_-]?v\d+)?(?:\[\d*\])?(?:["']?\s*[:=]\s*(?:\[\s*)?["']?|>\s*)([A-Za-z0-9!#$%^*~][A-Za-z0-9._\-+/=!#$%^*~@]{15,})`)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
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
	if carriesKeyShape(endpoint) {
		endpoint = "{redacted}"
	}
	identities := []string{}
	for _, identity := range e.Identities {
		identity = cleanDetailField(identity)
		if identity == "" || strings.Contains(identity, "@") ||
			carriesKeyShape(identity) {
			continue
		}
		identities = append(identities, identity)
	}
	where := fmt.Sprintf("%s %s carried a %s-shaped value in the %s",
		normaliseMethod(e.Method), endpoint, cleanDetailField(e.Pattern),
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
		for _, occ := range scan(ex.URL, LocationRequestURL) {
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
			!strings.Contains(label, "@") && !carriesKeyShape(label) {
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
	if sentBy[recipient] && recipient != "" {
		return VerdictOwnKeyEcho
	}
	realSender := false
	anonSender := false
	for sender := range sentBy {
		if isAnonymousIdentity(sender) {
			anonSender = true
		} else if sender != recipient {
			realSender = true
		}
	}
	if realSender {
		return VerdictCrossIdentityServed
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
		key := pattern + "\x00" + string(hash[:])
		if seen[key] {
			return
		}
		seen[key] = true
		comparable := true
		if pattern == PatternPrivateKeyPEM {
			// Ownership compares key material, not the
			// header line every private key shares.
			material := value
			if i := strings.Index(material, "-----"); i >= 0 {
				if j := strings.Index(material[i+5:], "-----"); j >= 0 {
					material = material[i+5+j+5:]
				}
			}
			alnum := 0
			for _, r := range material {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					alnum++
				}
			}
			comparable = alnum >= 16
		}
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
	if !strings.Contains(lowered, "key") && !strings.Contains(lowered, "secret") &&
		!strings.Contains(lowered, "token") {
		return out
	}
	for _, m := range labelledRe.FindAllStringSubmatch(text, -1) {
		value := strings.TrimRight(m[1], ".,;!")
		if isPlaceholder(value) || isJWTShaped(value) {
			continue
		}
		if providerHashes[hashValue(value)] {
			continue
		}
		add(PatternLabelledSecret, value)
	}
	return out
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
	for _, fragment := range placeholderFragments {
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
				if port := host[i+1:]; port == "80" || port == "443" {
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
	if len(token) > 64 {
		token = token[:64]
	}
	return token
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
	if len(token) > 32 {
		token = token[:32]
	}
	return token
}

var (
	htmlNumericRe = regexp.MustCompile(`&#(x[0-9a-fA-F]+|[0-9]+);`)
	concatRe      = regexp.MustCompile("[\"'`]\\s*\\+\\s*[\"'`]")
)

// decodeVariants decodes the escape spellings a JSON,
// URL or HTML parser decodes before use — percent,
// unicode and hex escapes, HTML entities, simple backslash
// escapes — for any character, not only underscore,
// plus split/concatenated string joins and zero-width
// insertions. Scan-time only; decoded text is never
// printed. Two rounds catch double encoding.
func decodeVariants(text string) string {
	out := text
	for round := 0; round < 2; round++ {
		out = percentDecodeASCII(out)
		out = htmlNumericRe.ReplaceAllStringFunc(out, func(m string) string {
			body := m[2 : len(m)-1]
			n, err := strconv.ParseInt(strings.TrimPrefix(body, "x"), 16, 32)
			if !strings.HasPrefix(body, "x") {
				n, err = strconv.ParseInt(body, 10, 32)
			}
			if err != nil || n < 0x20 || n > 0x7e {
				return m
			}
			return string(rune(n))
		})
		for _, pair := range [][2]string{
			{"&quot;", `"`}, {"&apos;", "'"},
			{"&amp;", "&"}, {"&lt;", "<"}, {"&gt;", ">"},
		} {
			out = strings.ReplaceAll(out, pair[0], pair[1])
		}
		out = backslashDecode(out)
	}
	out = concatRe.ReplaceAllString(out, "")
	out = strings.Map(func(r rune) rune {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\ufeff', '\u00ad':
			return -1
		}
		return r
	}, out)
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
