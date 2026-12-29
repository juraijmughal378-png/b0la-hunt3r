// Package amplify is the request-amplification inventory
// over recorded traffic: how many operations one HTTP
// request was allowed to carry.
//
// Rate limiters, WAFs and lockout counters overwhelmingly
// count HTTP requests. GraphQL does not have to: one
// request can carry an array of operations (batching), or
// one operation can execute the same field many times
// under different aliases (a1: verifyOtp(...), a2:
// verifyOtp(...), ...). The canonical abuse is the OTP /
// login alias brute force — hundreds of code guesses in a
// single POST, each guess a separate resolver execution,
// while a per-request limiter sees one request and a
// per-IP counter increments once. The REST cousin is the
// JSON-array operation pack: one mutating call whose body
// is an array of sub-operations, again many writes behind
// one counted request. OWASP API4:2023 (Unrestricted
// Resource Consumption) names "operations per request" as
// a limit that must exist; this module inventories
// whether the recordings show one.
//
// This module measures, per served (2xx) exchange, the
// operations packed into that one HTTP request, and
// reports per (method, template, verdict):
//   - amplify_sensitive_alias: one sensitive field
//     (login / signin / otp / verify / token / password /
//     reset / auth / code / pin / mfa / 2fa, substring
//     match on the field name) was aliased 3+ times in a
//     single served request. Loud: that is the alias
//     brute-force shape, whatever the guesses were.
//   - amplify_large_batch: a GraphQL array batch of 10+
//     operations was served. Loud.
//   - amplify_many_aliases: 10+ aliases in one served
//     request (summed across a batch's operations).
//     Loud.
//   - amplify_rest_array_pack: a non-GraphQL JSON array
//     body with 10+ object elements was served on a
//     mutating method (POST/PUT/PATCH). Loud.
//   - amplify_batch_served: a GraphQL batch of 2–9 was
//     served — batching is enabled at all. Quiet.
//   - amplify_aliases_served: 1–9 aliases were served.
//     Quiet.
//
// Quiet verdicts are emitted only when no loud verdict
// exists for the same (method, template): once the loud
// shape is on record, the quiet one adds nothing.
//
// Only served successes (2xx) count: a refused batch or a
// rejected alias pack is evidence a cap works, and is
// not flagged. This module is purely about
// operations-per-request amplification; what the
// operations selected, and whether one identity received
// another's data, is the graphql package's inventory, not
// this one's — no verdict here duplicates theirs.
//
// A verdict is a signal, never a finding: batching and
// aliases are legitimate GraphQL features, a dashboard
// may honestly alias ten fields, and a bulk-import
// endpoint may honestly accept an array. Confirmation
// needs the operator to check the endpoint against the
// live limit policy (batch cap, alias cap, per-field
// execution counting in the limiter) and the Week 4
// oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated. Query text,
// variables and body values are never recorded — only
// counts, the sensitive field NAME, templates,
// identities and statuses.
package amplify

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// Verdicts emitted by Analyze, loud first.
const (
	VerdictSensitiveAlias = "amplify_sensitive_alias"
	VerdictLargeBatch     = "amplify_large_batch"
	VerdictManyAliases    = "amplify_many_aliases"
	VerdictRestArrayPack  = "amplify_rest_array_pack"
	VerdictBatchServed    = "amplify_batch_served"
	VerdictAliasesServed  = "amplify_aliases_served"
)

// Thresholds. Ten operations in one HTTP request is an
// order of magnitude past what a request-counting limiter
// priced in; three repeats of one sensitive field is
// past any honest UI shape (a form retries once, it does
// not alias the OTP check three ways in one call).
const (
	largeBatchSize    = 10
	manyAliases       = 10
	restPackSize      = 10
	sensitiveRepeats  = 3
	minBatchServed    = 2
	minAliasesServed  = 1
	amplificationUnit = "operations in one HTTP request"
)

// sensitiveFieldParts are the substrings that mark an
// aliased field name as sensitive. Substring matching is
// deliberate and overmatches (countryCode carries "code",
// shipping carries "pin") — this is an inventory signal,
// and a missed verifyOtp costs more than a listed
// countryCode.
var sensitiveFieldParts = []string{
	"login", "signin", "otp", "verify", "token",
	"password", "reset", "auth", "code", "pin",
	"mfa", "2fa",
	// 2026-12-19: credential-material and challenge
	// spellings the alias brute-force shape also uses.
	"passphrase", "passkey", "secret", "credential",
	"magiclink", "challenge",
	// 2026-12-20 wave9: api-key / session / captcha /
	// JWT spellings of the same credential check.
	"apikey", "session", "captcha", "jwt",
	// 2026-12-20 wave37: verification/recovery/unlock
	// and key-material spellings ("verification" does
	// not contain "verify"; identityVerification was
	// invisible to the sensitive-alias verdict).
	"verification", "recovery", "unlock", "privatekey",
	"accesskey", "signon", "logon", "securityquestion",
	"securityanswer",
}

// Entry is one amplification signal for one (method,
// template, verdict) triple. Maxima are the largest
// values seen in any single contributing exchange.
type Entry struct {
	Template            string
	Method              string
	Verdict             string
	Loud                bool
	MaxBatch            int    // largest GraphQL array batch served
	MaxAliases          int    // most aliases in one served request
	MaxSensitiveRepeats int    // most repeats of one sensitive field
	SensitiveField      string // that field's NAME only, never a value
	MaxRestPack         int    // largest REST array pack served
	Identities          []string
	Hits                int
	Statuses            []int
}

// Detail explains the entry in one sentence, value-free:
// counts and the sensitive field name only, never query
// text, variables or body values.
func (e Entry) Detail() string {
	// Scrub even hand-built entries: Analyze sanitises
	// what it records, but Detail must never print a
	// secret-shaped identity or field name verbatim.
	identities := make([]string, len(e.Identities))
	for i, identity := range e.Identities {
		identities[i] = displayIdentity(identity)
	}
	identities = dedupeStrings(identities)
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(dedupeInts(e.Statuses)))
	// A hand-built entry must not claim a loud shape its
	// own counts refute (review 2026-12-26).
	below := false
	switch e.Verdict {
	case VerdictSensitiveAlias:
		below = e.MaxSensitiveRepeats < sensitiveRepeats
	case VerdictLargeBatch:
		below = e.MaxBatch < largeBatchSize
	case VerdictManyAliases:
		below = e.MaxAliases < manyAliases
	case VerdictRestArrayPack:
		below = e.MaxRestPack < restPackSize
	case VerdictBatchServed:
		below = e.MaxBatch < minBatchServed
	case VerdictAliasesServed:
		below = e.MaxAliases < minAliasesServed
	}
	if below {
		return fmt.Sprintf("amplification signal below its verdict threshold on the recorded counts; %s", seen)
	}
	switch e.Verdict {
	case VerdictSensitiveAlias:
		field := sanitizeFieldName(e.SensitiveField)
		if field == "" {
			field = "a sensitive field"
		} else {
			field = fmt.Sprintf("sensitive field %s", field)
		}
		return fmt.Sprintf("%s was aliased up to %d times in one served request (up to %d %s) — a limiter counting HTTP requests counts that once; cap aliases per operation and count sensitive-field executions in the limiter; %s",
			field, e.MaxSensitiveRepeats, e.MaxSensitiveRepeats, amplificationUnit, seen)
	case VerdictLargeBatch:
		return fmt.Sprintf("a GraphQL batch of up to %d operations was served in one HTTP request (up to %d %s) — cap the batch size and count operations, not requests, in the limiter; %s",
			e.MaxBatch, e.MaxBatch, amplificationUnit, seen)
	case VerdictManyAliases:
		return fmt.Sprintf("up to %d aliases were served in one HTTP request (up to %d %s) — cap aliases per operation and count field executions in the limiter; %s",
			e.MaxAliases, e.MaxAliases, amplificationUnit, seen)
	case VerdictRestArrayPack:
		return fmt.Sprintf("a JSON array pack of up to %d object operations was served on a mutating request (up to %d %s) — cap the array length and count sub-operations in the limiter; %s",
			e.MaxRestPack, e.MaxRestPack, amplificationUnit, seen)
	case VerdictBatchServed:
		return fmt.Sprintf("GraphQL batching is served: batches of up to %d operations in one HTTP request; %s",
			e.MaxBatch, seen)
	case VerdictAliasesServed:
		return fmt.Sprintf("GraphQL aliases are served: up to %d aliases in one HTTP request; %s",
			e.MaxAliases, seen)
	}
	return seen
}

// secretPrefixes are credential shapes that must never
// be recorded, wherever they appear in a label, method,
// template segment or field name (the shadow/fieldvis
// rule).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	// 2026-12-26 wave-8: webhook/npm/HF/GitLab/PyPI shapes.
	"whsec_", "npm_", "hf_", "glpat-", "pypi-", "xoxe-",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string: a
// secret glued to a label or method still leaks.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune(`/:\\|,;=`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// redactedLabel renders a secret-carrying label without
// the secret; the hash keeps distinct labels distinct
// records instead of merging them into one.
func redactedLabel(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("{redacted}~%08x", h.Sum32())
}

// isFormatRune reports zero-width, bidi and other format
// characters: never recorded, so they cannot split an
// identity/method/template or spoof a report line.
func isFormatRune(r rune) bool {
	return r >= '\u200b' && r <= '\u200f' ||
		r >= '\u202a' && r <= '\u202e' ||
		r >= '\u2060' && r <= '\u2064' ||
		r >= '\u2066' && r <= '\u2069' ||
		r == '\ufeff' || r == '\u00ad' || r == '\u180e' ||
		r == '\u061c'
}

// homoglyphs folds lookalike letters (Cyrillic/Greek
// letters that render as Latin ones, common accented
// Latin) to the letter they imitate. Same table as the
// exposure/fieldvis modules.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A', 'Å': 'A',
	'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E',
	'Ì': 'I', 'Í': 'I', 'Î': 'I', 'Ï': 'I',
	'Ò': 'O', 'Ó': 'O', 'Ô': 'O', 'Õ': 'O', 'Ö': 'O', 'Ø': 'O',
	'Ù': 'U', 'Ú': 'U', 'Û': 'U', 'Ü': 'U',
	'Ý': 'Y', 'Ñ': 'N', 'Ç': 'C',
}

// foldLookalikes folds fullwidth ASCII and homoglyph
// letters to the ASCII they imitate and drops format
// characters, so alternate spellings of one method,
// identity or path segment aggregate instead of
// fabricating a split.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isFormatRune(r):
			return -1
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　':
			return ' '
		default:
			if folded, ok := homoglyphs[r]; ok {
				return folded
			}
			// Math/circled/small-cap/combining spellings
			// aggregate with the plain one (2026-12-26).
			return foldExtraLetter(r)
		}
	}, s)
}

func isEmailShaped(s string) bool {
	// Dotless domains (alice@localhost) are identifiers
	// too (2026-12-26).
	at := strings.LastIndex(s, "@")
	return at > 0 && at < len(s)-1
}

// displayIdentity renders an identity label safely:
// secret/email-shaped labels redact (hash keeps distinct
// labels distinct), long labels cap with a hash suffix,
// format characters never ride out. Already-displayed
// forms pass through unchanged.
func displayIdentity(label string) string {
	label = foldLookalikes(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	if isDisplayedLabel(label) {
		return label // already a redacted/capped display form
	}
	if containsSecretShape(label) || isEmailShaped(label) ||
		strings.ContainsAny(label, ",;") || reviewCredentialPair(label) {
		return redactedLabel(label)
	}
	if runes := []rune(label); len(runes) > 128 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(label))
		return fmt.Sprintf("%s~%08x", string(runes[:128]), h.Sum32())
	}
	return label
}

// isDisplayedLabel reports whether label is already a
// redacted/capped display form ("{redacted}~deadbeef" or
// a capped label with a hash suffix), so Detail does not
// re-hash what Analyze recorded.
func isDisplayedLabel(label string) bool {
	if len(label) < 10 || label[len(label)-9] != '~' {
		return false
	}
	for _, r := range label[len(label)-8:] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return strings.HasPrefix(label, "{redacted}~") || len([]rune(label)) > 128
}

// normalizeLabel is displayIdentity: padded, fullwidth,
// homoglyph and format-char spellings aggregate, and no
// label can leak a secret or inject Detail lines.
func normalizeLabel(label string) string {
	return displayIdentity(label)
}

// sanitizeFieldName keeps an ordinary sensitive field
// name and drops a secret-shaped or unbounded one: the
// repeat count is the signal, the name is a label.
func sanitizeFieldName(field string) string {
	// A GraphQL field name is an identifier. Anything
	// else (a hand-built entry carrying a newline, a
	// space or an email-shaped label) is dropped whole:
	// Detail must never print it verbatim and forge
	// report lines.
	if len(field) == 0 || len(field) > 64 || containsSecretShape(field) {
		return ""
	}
	for i := 0; i < len(field); i++ {
		if i == 0 && !isIdentStart(field[i]) ||
			i > 0 && !isIdentChar(field[i]) {
			return ""
		}
	}
	return field
}

// normalizeMethod folds lookalikes, upper-cases and
// drops whitespace/control/format characters inside a
// method. A secret-shaped, over-long or non-token method
// renders {redacted} instead of leaking.
func normalizeMethod(method string) string {
	folded := foldLookalikes(method)
	if containsSecretShape(folded) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, folded)
	method = strings.ToUpper(method)
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// measure is the amplification measured in one exchange:
// what that single HTTP request packed.
type measure struct {
	batch            int
	batchDangerous   bool // batch carries a mutation or sensitive field
	aliases          int
	sensitiveRepeats int
	sensitiveField   string
	restPack         int
}

// Analyze inventories request amplification in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict string
	}
	byKey := map[key]*Entry{}
	identitySeen := map[key]map[string]bool{}
	add := func(method, template, verdict string, loud bool, m measure, e models.Exchange) {
		k := key{method, template, verdict}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Loud: loud}
			byKey[k] = en
		}
		en.Hits++
		if m.batch > en.MaxBatch {
			en.MaxBatch = m.batch
		}
		if m.aliases > en.MaxAliases {
			en.MaxAliases = m.aliases
		}
		if m.restPack > en.MaxRestPack {
			en.MaxRestPack = m.restPack
		}
		// The sensitive maximum names its field. Ties go
		// to the lexicographically smaller field name so
		// the result does not depend on exchange order.
		candidateField := sanitizeFieldName(m.sensitiveField)
		switch {
		case m.sensitiveRepeats > en.MaxSensitiveRepeats:
			en.MaxSensitiveRepeats = m.sensitiveRepeats
			en.SensitiveField = candidateField
		case m.sensitiveRepeats == en.MaxSensitiveRepeats && m.sensitiveRepeats > 0 &&
			candidateField != "" &&
			(en.SensitiveField == "" || candidateField < en.SensitiveField):
			en.SensitiveField = candidateField
		}
		if identity := normalizeLabel(e.IdentityLabel); identity != "" {
			seen := identitySeen[k]
			if seen == nil {
				seen = map[string]bool{}
				identitySeen[k] = seen
			}
			if !seen[identity] {
				seen[identity] = true
				en.Identities = append(en.Identities, identity)
			}
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil {
			continue // pinned: an unparseable URL is skipped
		}
		template := templateOf(e.URL)
		m := measureExchange(e, u)
		if graphqlErrorsOnly(e.ResponseBody) {
			// GraphQL-over-HTTP answers validation
			// failures 200 with errors and no data:
			// nothing executed, so no alias/batch
			// shape was served (2026-12-28). A REST
			// array pack in the same exchange is a
			// different shape and still counts.
			m.batch, m.aliases, m.sensitiveRepeats = 0, 0, 0
			m.batchDangerous, m.sensitiveField = false, ""
		}
		method := normalizeMethod(e.Method)

		if m.sensitiveRepeats >= sensitiveRepeats {
			add(method, template, VerdictSensitiveAlias, true, m, e)
		}
		if m.batch >= largeBatchSize && m.batchDangerous {
			add(method, template, VerdictLargeBatch, true, m, e)
		} else if m.batch >= minBatchServed {
			// A large pure-query batch is quiet inventory
			// (panel review 2026-12-12): dashboard
			// data-loaders batch reads legitimately; the
			// count is recorded, loudness needs a
			// mutation or sensitive field in the pack.
			add(method, template, VerdictBatchServed, false, m, e)
		}
		if m.aliases >= manyAliases {
			add(method, template, VerdictManyAliases, true, m, e)
		} else if m.aliases >= minAliasesServed {
			add(method, template, VerdictAliasesServed, false, m, e)
		}
		if m.restPack >= restPackSize {
			add(method, template, VerdictRestArrayPack, true, m, e)
		}
	}

	// Quiet verdicts survive only where no loud verdict
	// exists for the same (method, template).
	loudAt := map[string]bool{}
	for _, en := range byKey {
		if en.Loud {
			loudAt[en.Method+"\x00"+en.Template] = true
		}
	}
	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		if !en.Loud && loudAt[en.Method+"\x00"+en.Template] {
			continue
		}
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		out = append(out, *en)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// graphqlErrorsOnly reports whether a response body is
// a GraphQL errors-only result (object, or batch array
// of objects, each carrying errors and no data): the
// operation was rejected before execution. Partial
// execution (data beside errors) and unrecorded or
// unparseable bodies are not errors-only. Duplicate
// keys are judged worst-first, as in the request
// envelope: a trailing "data":null beside real data
// executed, however a last-wins map reads it, so each
// "errors" occurrence must be a non-empty array and no
// "data" occurrence may carry a non-null value
// (2026-12-29c).
func graphqlErrorsOnly(body string) bool {
	items, ok := parseGraphQLResponse(body)
	if !ok || len(items) == 0 {
		return false
	}
	for _, errorsOnly := range items {
		if !errorsOnly {
			return false
		}
	}
	return true
}

// graphqlErrorsOnlyMask returns, for a batch response
// array, which slots are errors-only (rejected before
// execution), in batch order. Nil when the body is not
// a recorded batch response array.
func graphqlErrorsOnlyMask(body string) []bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if !strings.HasPrefix(trimmed, "[") {
		return nil
	}
	items, ok := parseGraphQLResponse(body)
	if !ok || len(items) == 0 {
		return nil
	}
	return items
}

// parseGraphQLResponse reads a response body keeping
// duplicate keys, returning the errors-only verdict
// per result object (one for a single result, one per
// slot for a batch array).
func parseGraphQLResponse(body string) ([]bool, bool) {
	body = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if body == "" || len(body) > maxBodyScan {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim || (delim != '{' && delim != '[') {
		return nil, false
	}
	// parseObject reads one result object (its opening
	// brace already consumed) under every duplicate-key
	// reading. ok is false only on malformed JSON.
	parseObject := func() (errorsOnly, ok bool) {
		errorsSeen, executed := false, false
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false, false
			}
			key, _ := keyTok.(string)
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return false, false
			}
			switch key {
			case "errors":
				var errs []any
				if json.Unmarshal(raw, &errs) != nil || len(errs) == 0 {
					executed = true
				} else {
					errorsSeen = true
				}
			case "data":
				if string(raw) != "null" {
					executed = true
				}
			}
		}
		if _, err := dec.Token(); err != nil { // closing brace
			return false, false
		}
		return errorsSeen && !executed, true
	}
	var items []bool
	if delim == '{' {
		errorsOnly, ok := parseObject()
		if !ok {
			return nil, false
		}
		items = []bool{errorsOnly}
	} else {
		for dec.More() {
			elTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			if d, isD := elTok.(json.Delim); isD && d == '{' {
				errorsOnly, ok := parseObject()
				if !ok {
					return nil, false
				}
				items = append(items, errorsOnly)
				continue
			}
			// Non-object slot: not errors-only. Skip
			// the rest of its value; a nested array's
			// opening bracket is already consumed.
			if d, isD := elTok.(json.Delim); isD && d == '[' {
				depth := 1
				for depth > 0 {
					tok, err := dec.Token()
					if err != nil {
						return nil, false
					}
					if dd, isDD := tok.(json.Delim); isDD {
						if dd == '[' || dd == '{' {
							depth++
						} else {
							depth--
						}
					}
				}
			}
			items = append(items, false)
		}
		if _, err := dec.Token(); err != nil { // closing bracket
			return nil, false
		}
	}
	if dec.More() {
		return nil, false
	}
	if _, err := dec.Token(); err == nil {
		return nil, false // trailing data
	}
	return items, true
}

// measureExchange packs one exchange into its measure:
// GraphQL batch size, alias total across every operation
// in the request, the most-repeated sensitive field, and
// the REST array-pack size. Malformed bodies and queries
// measure as zero, never as an error.
func measureExchange(e models.Exchange, u *url.URL) measure {
	var m measure
	// groups holds one operation per entry; each entry
	// lists the duplicate-key variants of that operation's
	// envelope. Parsers disagree on first vs last
	// duplicate "query", so variants are judged
	// worst-first, never summed.
	var groups [][]gqlOp

	// Recorded bodies are capped like bulk's batch scan:
	// an over-cap body is unmeasured, never parsed whole.
	rawBody := e.RequestBody
	for {
		trimmed := strings.TrimPrefix(strings.TrimSpace(rawBody), "\ufeff")
		if trimmed == rawBody {
			break
		}
		rawBody = trimmed
	}
	if body := strings.TrimSpace(rawBody); body != "" && len(body) <= maxBodyScan {
		if dupGroups, batch, ok := dupEnvelopeOps(body); ok {
			groups = dupGroups
			m.batch = batch
		} else if formGroups, formBatch, ok := formEnvelopeOps(body); ok {
			groups = formGroups
			m.batch = formBatch
		} else if raw, ok := rawGraphQLDocument(body); ok {
			groups = [][]gqlOp{{{query: raw}}}
		} else {
			var parsed any
			if err := json.Unmarshal([]byte(body), &parsed); err == nil {
				if arr, isArr := parsed.([]any); isArr && isMutating(e.Method) {
					m.restPack = countObjects(arr)
				}
			}
		}
	}
	// GET ?query= is the bodyless GraphQL envelope. It is
	// read only when no body envelope supplied queries,
	// and only on GET: a query parameter riding on a POST
	// is not the operation the server executed. Duplicate
	// query/operationName parameters are variants judged
	// worst-first, like duplicate JSON keys: parsers
	// disagree on first vs last.
	if !groupsHaveQuery(groups) && normalizeMethod(e.Method) == "GET" &&
		u != nil && len(u.RawQuery) <= maxBodyScan {
		// Some stacks also split pairs on ';', which
		// url.ParseQuery otherwise drops whole.
		values, _ := url.ParseQuery(strings.ReplaceAll(u.RawQuery, ";", "&"))
		if queries := formValues(values, "query"); anyNonEmpty(queries) {
			groups = [][]gqlOp{envelopeVariants(queries,
				formValues(values, "operationName"), formBoolVariables(values))}
		}
	}

	// A partial batch: operations whose response slot is
	// errors-only were rejected before execution and must
	// not pool into the served batch size, alias total or
	// sensitive repeats (2026-12-28). The mask applies
	// only when response slots line up one-to-one with
	// the measured operations; anything else is judged
	// as recorded.
	rejected := map[int]bool{}
	if m.batch > 0 && len(groups) == m.batch {
		if mask := graphqlErrorsOnlyMask(e.ResponseBody); len(mask) == m.batch {
			served := 0
			for i, errorsOnly := range mask {
				if errorsOnly {
					rejected[i] = true
				} else {
					served++
				}
			}
			m.batch = served
		}
	}

	fieldCounts := map[string]int{}
	for gi, group := range groups {
		if rejected[gi] {
			continue
		}
		// Judge duplicate variants worst-first: the
		// variant with the most sensitive repeats (then
		// most aliases) is the operation measured.
		bestAliases := -1
		bestSensitive := -1
		var bestCounts map[string]int
		for _, q := range group {
			expanded := expandDocument(
				resolveDirectiveVariables(q.query, q.vars), q.opName)
			if m.batch > 0 && (isMutationOperation(expanded) ||
				sensitiveFieldPresent(expanded)) {
				m.batchDangerous = true
			}
			total, counts := scanAliases(expanded)
			// A sensitive field executed once plainly
			// beside its aliases is one more execution:
			// { verifyOtp a: verifyOtp b: verifyOtp }
			// runs the check three times. Plain repeats
			// alone merge into one response key, so they
			// add at most one, and only beside aliases.
			executions := fieldExecutions(expanded)
			for field, n := range counts {
				if isSensitiveField(field) && executions[field] > n {
					counts[field] = n + 1
				}
			}
			// A plain sensitive execution with no alias
			// in this operation still executes once —
			// plain repeats merge within one operation,
			// but across a batch each operation is a
			// separate execution: three batch operations
			// each running verifyOtp plainly is the same
			// brute-force shape as three aliases
			// (2026-12-23).
			for field, n := range executions {
				if n > 0 && counts[field] == 0 &&
					isSensitiveField(field) {
					counts[field] = 1
				}
			}
			sensitive := 0
			for field, n := range counts {
				if isSensitiveField(field) && n > sensitive {
					sensitive = n
				}
			}
			if sensitive > bestSensitive ||
				(sensitive == bestSensitive && total > bestAliases) {
				bestSensitive, bestAliases, bestCounts = sensitive, total, counts
			}
		}
		if bestAliases > 0 {
			m.aliases += bestAliases
		}
		for field, n := range bestCounts {
			fieldCounts[field] += n
		}
	}
	for field, n := range fieldCounts {
		if !isSensitiveField(field) {
			continue
		}
		if m.batch > 0 {
			m.batchDangerous = true
		}
		if n > m.sensitiveRepeats ||
			(n == m.sensitiveRepeats && (m.sensitiveField == "" || field < m.sensitiveField)) {
			m.sensitiveRepeats = n
			m.sensitiveField = field
		}
	}
	return m
}

// maxBodyScan caps recorded-body and query-string
// parsing, matching bulk's 1 MiB body-scan convention.
const maxBodyScan = 1 << 20

// groupsHaveQuery reports whether any variant carries a
// non-empty query: an envelope with an empty "query"
// executed nothing from the body, so a GET ?query=
// beside it is still the operation to measure.
func groupsHaveQuery(groups [][]gqlOp) bool {
	for _, group := range groups {
		for _, op := range group {
			if strings.TrimSpace(op.query) != "" {
				return true
			}
		}
	}
	return false
}

// rawGraphQLDocument recognises an application/graphql
// body: the document itself, not an envelope. Only a
// body that opens a selection set or an operation /
// fragment definition counts, so REST JSON (already
// refused by the envelope parsers) and prose stay out.
func rawGraphQLDocument(body string) (string, bool) {
	rest := body
	for {
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "#") {
			if i := strings.IndexByte(rest, '\n'); i >= 0 {
				rest = rest[i+1:]
				continue
			}
			return "", false
		}
		break
	}
	if strings.HasPrefix(rest, "{") {
		// A JSON object opens {"key": ...}; a GraphQL
		// selection set opens { field ... }.
		inner := strings.TrimSpace(rest[1:])
		if inner == "" || inner[0] == '"' {
			return "", false
		}
		return body, true
	}
	for _, keyword := range []string{"query", "mutation", "subscription", "fragment"} {
		if rest == keyword {
			return "", false
		}
		if strings.HasPrefix(rest, keyword) {
			next := rest[len(keyword)]
			// Commas are insignificant in GraphQL and
			// a comment may follow the keyword:
			// "query,{...}" and "query# note" are
			// documents, not prose.
			if next == ' ' || next == '\t' || next == '\n' || next == '\r' ||
				next == '{' || next == '(' || next == '@' ||
				next == ',' || next == '#' {
				return body, true
			}
		}
	}
	return "", false
}

// dupEnvelopeOps extracts GraphQL operations from a JSON
// envelope body, preserving duplicate "query" and
// "operationName" keys as variants of one operation.
// batch is the array length for a batch envelope, else
// 0. ok is false when the body is not a GraphQL
// envelope (a mixed array falls through to the REST-pack
// measure).
type gqlOp struct {
	query, opName string
	// vars are the envelope's Boolean variables, for
	// resolving @skip/@include(if: $var) before judging
	// what executed (2026-12-28).
	vars map[string]bool
}

// envelopeVariants cross-products duplicate query and
// operationName values into variants of one operation,
// judged worst-first by the caller.
// maxEnvelopeVariants bounds duplicate-key variant
// judging: a body carrying thousands of duplicate
// "query" and "operationName" keys must not cross-
// multiply into millions of measured documents.
const maxEnvelopeVariants = 64

func envelopeVariants(queries, opNames []string, vars map[string]bool) []gqlOp {
	if len(queries) == 0 {
		return nil
	}
	if len(opNames) == 0 {
		opNames = []string{""}
	}
	// Duplicate keys usually repeat one value; dedupe
	// before the variant cap so repeats cannot crowd
	// the distinct worst variant out of the budget.
	dedupe := func(values []string) []string {
		seen := map[string]bool{}
		out := values[:0]
		for _, v := range values {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		return out
	}
	queries = dedupe(append([]string{}, queries...))
	opNames = dedupe(append([]string{}, opNames...))
	variants := []gqlOp{}
	for _, q := range queries {
		for _, op := range opNames {
			if len(variants) >= maxEnvelopeVariants {
				return variants
			}
			variants = append(variants, gqlOp{q, op, vars})
		}
	}
	return variants
}

// boolVariables extracts the Boolean entries of a
// variables object (already-decoded map or JSON text):
// only they can resolve a @skip/@include condition.
func boolVariables(raw any) map[string]bool {
	var obj map[string]any
	switch v := raw.(type) {
	case map[string]any:
		obj = v
	case string:
		if json.Unmarshal([]byte(v), &obj) != nil {
			return nil
		}
	default:
		return nil
	}
	vars := map[string]bool{}
	for name, value := range obj {
		if b, ok := value.(bool); ok {
			vars[name] = b
		}
	}
	return vars
}

// formBoolVariables reads the variables field of a
// form/query envelope (JSON text) for its Booleans.
func formBoolVariables(values url.Values) map[string]bool {
	for _, raw := range formValues(values, "variables") {
		if vars := boolVariables(raw); vars != nil {
			return vars
		}
	}
	return nil
}

var (
	varDefaultRe = regexp.MustCompile(
		`\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Boolean!?\s*=\s*(true|false)\b`)
	directiveVarRe = regexp.MustCompile(
		`@(skip|include)\s*\(\s*if\s*:\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*,?\s*\)`)
)

// resolveDirectiveVariables rewrites @skip/@include
// conditions driven by a variable whose Boolean value
// the envelope supplied, or the document declared as a
// default, to the literal form the skipped-field
// removal already judges. An unsupplied variable stays
// unknown and its fields still count (pinned wave-9
// rule); envelope values override defaults, and
// conflicting defaults resolve to unknown.
func resolveDirectiveVariables(query string, vars map[string]bool) string {
	clean := blankStringsAndComments(query)
	known := map[string]bool{}
	conflicted := map[string]bool{}
	for _, m := range varDefaultRe.FindAllStringSubmatch(clean, -1) {
		value := m[2] == "true"
		if prev, ok := known[m[1]]; ok && prev != value {
			conflicted[m[1]] = true
			delete(known, m[1])
		} else if !conflicted[m[1]] {
			known[m[1]] = value
		}
	}
	for name, value := range vars {
		known[name] = value
	}
	if len(known) == 0 {
		return query
	}
	return directiveVarRe.ReplaceAllStringFunc(clean, func(match string) string {
		m := directiveVarRe.FindStringSubmatch(match)
		value, ok := known[m[2]]
		if !ok {
			return match
		}
		return "@" + m[1] + "(if: " + strconv.FormatBool(value) + ")"
	})
}

// formValues collects a form/query parameter under any
// key casing, deterministically (exact key first, then
// the remaining spellings sorted): the JSON envelope
// already matches "Query" beside "query", and form/GET
// envelopes must not be the spelling that hides.
func formValues(values url.Values, name string) []string {
	out := append([]string{}, values[name]...)
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != name && strings.EqualFold(key, name) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, values[key]...)
	}
	return out
}

func anyNonEmpty(values []string) bool {
	for _, v := range values {
		if v != "" {
			return true
		}
	}
	return false
}

// formEnvelopeOps extracts a form-encoded GraphQL
// envelope (query=...&operationName=...), which many
// GraphQL servers accept beside JSON, and the Apollo
// upload shape: an "operations" field (urlencoded or
// multipart form-data) carrying the JSON envelope or
// batch itself (2026-12-23). Only a body that is not
// JSON-shaped and carries a query or operations field
// counts. batch is the operations array length, else 0.
func formEnvelopeOps(body string) ([][]gqlOp, int, bool) {
	if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		return nil, 0, false
	}
	if operations := multipartFields(body, "operations"); len(operations) > 0 {
		return worstOperations(operations)
	}
	values, _ := url.ParseQuery(strings.ReplaceAll(body, ";", "&"))
	if groups, batch, ok := worstOperations(
		formValues(values, "operations")); ok {
		return groups, batch, true
	}
	queries := formValues(values, "query")
	if !anyNonEmpty(queries) {
		return nil, 0, false
	}
	return [][]gqlOp{envelopeVariants(queries,
		formValues(values, "operationName"), formBoolVariables(values))}, 0, true
}

var multipartNameRe = regexp.MustCompile(
	`(?i)content-disposition:\s*form-data;[^\r\n]*?name=(?:"([^"]+)"|'([^']+)'|([^\s;]+))`)

// worstOperations judges duplicate "operations" field
// values worst-first, like duplicate JSON keys: parsers
// disagree on first vs last, so a benign first value
// must not hide a batch in a later one (2026-12-29).
// Distinct values are capped so a body full of repeats
// cannot multiply the measuring work.
func worstOperations(values []string) ([][]gqlOp, int, bool) {
	seen := map[string]bool{}
	var bestGroups [][]gqlOp
	bestBatch := 0
	var bestScore [4]int
	found := false
	for _, operations := range values {
		operations = strings.TrimSpace(operations)
		if seen[operations] || len(seen) >= maxEnvelopeVariants {
			continue
		}
		seen[operations] = true
		groups, batch, ok := dupEnvelopeOps(operations)
		if !ok {
			continue
		}
		score := operationsScore(groups, batch)
		if !found || scoreGreater(score, bestScore) {
			bestGroups, bestBatch, bestScore, found = groups, batch, score, true
		}
	}
	return bestGroups, bestBatch, found
}

func scoreGreater(a, b [4]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// operationsScore ranks one operations candidate by the
// shapes Analyze judges loudest first: sensitive-field
// repeats, a dangerous (mutation/sensitive) batch's
// size, batch size, then alias total. Each operation
// contributes its worst duplicate variant, mirroring
// measureExchange.
func operationsScore(groups [][]gqlOp, batch int) [4]int {
	sensitive, aliases := 0, 0
	dangerous := false
	fieldCounts := map[string]int{}
	for _, group := range groups {
		bestSensitive, bestAliases := -1, -1
		var bestCounts map[string]int
		for _, q := range group {
			expanded := expandDocument(
				resolveDirectiveVariables(q.query, q.vars), q.opName)
			if isMutationOperation(expanded) ||
				sensitiveFieldPresent(expanded) {
				dangerous = true
			}
			total, counts := scanAliases(expanded)
			executions := fieldExecutions(expanded)
			for field, n := range counts {
				if isSensitiveField(field) && executions[field] > n {
					counts[field] = n + 1
				}
			}
			for field, n := range executions {
				if n > 0 && counts[field] == 0 && isSensitiveField(field) {
					counts[field] = 1
				}
			}
			s := 0
			for field, n := range counts {
				if isSensitiveField(field) && n > s {
					s = n
				}
			}
			if s > bestSensitive || s == bestSensitive && total > bestAliases {
				bestSensitive, bestAliases, bestCounts = s, total, counts
			}
		}
		if bestAliases > 0 {
			aliases += bestAliases
		}
		for field, n := range bestCounts {
			fieldCounts[field] += n
		}
	}
	for field, n := range fieldCounts {
		if isSensitiveField(field) && n > sensitive {
			sensitive = n
		}
	}
	loudBatch := 0
	if dangerous {
		loudBatch = batch
	}
	return [4]int{sensitive, loudBatch, batch, aliases}
}

// multipartFields returns every form-data field value
// with the given name from a multipart body, each
// bounded by the next boundary: duplicates are variants
// judged worst-first by the caller, never first-wins.
func multipartFields(body, want string) []string {
	if !strings.HasPrefix(strings.TrimSpace(body), "--") {
		return nil
	}
	var values []string
	for _, loc := range multipartNameRe.FindAllStringSubmatchIndex(body, 1024) {
		name := ""
		for _, pair := range [][2]int{{loc[2], loc[3]}, {loc[4], loc[5]}, {loc[6], loc[7]}} {
			if pair[0] >= 0 {
				name = body[pair[0]:pair[1]]
				break
			}
		}
		if !strings.EqualFold(name, want) {
			continue
		}
		rest := body[loc[1]:]
		sep, sepLen := strings.Index(rest, "\r\n\r\n"), 4
		if sep < 0 {
			sep, sepLen = strings.Index(rest, "\n\n"), 2
		}
		if sep < 0 {
			continue
		}
		value := rest[sep+sepLen:]
		if end := strings.Index(value, "\r\n--"); end >= 0 {
			value = value[:end]
		} else if end := strings.Index(value, "\n--"); end >= 0 {
			value = value[:end]
		}
		values = append(values, value)
	}
	return values
}

func dupEnvelopeOps(body string) ([][]gqlOp, int, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, 0, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim || (delim != '{' && delim != '[') {
		return nil, 0, false
	}
	// parseObject reads one envelope object (its opening
	// brace already consumed). Envelope keys match
	// case-insensitively: struct-decoding servers accept
	// "Query" beside "query", so both spellings are
	// variants. persisted reports the persisted-query
	// shape (extensions/operationName without a query):
	// an operation was executed, its text just was not
	// recorded. ok is false only on malformed JSON.
	parseObject := func() (variants []gqlOp, persisted, ok bool) {
		var queries, opNames []string
		vars := map[string]bool{}
		conflicted := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, false, false
			}
			key, _ := keyTok.(string)
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, false, false
			}
			switch {
			case strings.EqualFold(key, "extensions"),
				strings.EqualFold(key, "operationName"):
				persisted = true
			}
			if strings.EqualFold(key, "variables") {
				// Boolean variables resolve variable-driven
				// @skip/@include. Duplicate variables keys
				// that disagree leave the variable unknown
				// (worst-first: its fields still count).
				var obj map[string]any
				var text string
				if json.Unmarshal(raw, &obj) == nil {
					for name, value := range boolVariables(obj) {
						if prev, seen := vars[name]; seen && prev != value {
							conflicted[name] = true
							delete(vars, name)
						} else if !conflicted[name] {
							vars[name] = value
						}
					}
				} else if json.Unmarshal(raw, &text) == nil {
					for name, value := range boolVariables(text) {
						if prev, seen := vars[name]; seen && prev != value {
							conflicted[name] = true
							delete(vars, name)
						} else if !conflicted[name] {
							vars[name] = value
						}
					}
				}
			}
			var str string
			if json.Unmarshal(raw, &str) != nil {
				continue
			}
			switch {
			case strings.EqualFold(key, "query"):
				queries = append(queries, str)
			case strings.EqualFold(key, "operationName"):
				opNames = append(opNames, str)
			}
		}
		if _, err := dec.Token(); err != nil { // closing brace
			return nil, false, false
		}
		return envelopeVariants(queries, opNames, vars), persisted, true
	}
	var groups [][]gqlOp
	batch := 0
	if delim == '{' {
		variants, _, ok := parseObject()
		if !ok || len(variants) == 0 {
			return nil, 0, false
		}
		groups = [][]gqlOp{variants}
	} else {
		queryGroups, persistedGroups, junkObjects := 0, 0, 0
		for dec.More() {
			elTok, err := dec.Token()
			if err != nil {
				return nil, 0, false
			}
			if d, isD := elTok.(json.Delim); !isD || d != '{' {
				// Junk element (scalar or nested array):
				// skip its value; it does not unmake the
				// batch around it. A nested array's
				// opening bracket is already consumed.
				if isD && d == '[' {
					depth := 1
					for depth > 0 {
						tok, err := dec.Token()
						if err != nil {
							return nil, 0, false
						}
						if dd, isDD := tok.(json.Delim); isDD {
							if dd == '[' || dd == '{' {
								depth++
							} else {
								depth--
							}
						}
					}
				}
				continue
			}
			variants, persisted, ok := parseObject()
			if !ok {
				return nil, 0, false
			}
			switch {
			case len(variants) > 0:
				groups = append(groups, variants)
				queryGroups++
			case persisted:
				groups = append(groups, []gqlOp{{}})
				persistedGroups++
			default:
				// An object that is neither a query nor a
				// persisted operation is a REST sub-operation:
				// the array is a REST pack, not a batch
				// (pinned mixed-array semantics).
				junkObjects++
			}
		}
		if _, err := dec.Token(); err != nil { // closing bracket
			return nil, 0, false
		}
		// A batch needs at least one operation —
		// query-bearing or persisted — and no
		// REST-shaped objects. A persisted-only batch
		// is still a batch (its text was not recorded,
		// so it measures quiet, never as a REST pack).
		// Scalar or nested-array junk does not unmake
		// the batch around it.
		if queryGroups+persistedGroups == 0 || junkObjects > 0 {
			return nil, 0, false
		}
		batch = queryGroups + persistedGroups
	}
	if dec.More() {
		return nil, 0, false
	}
	if _, err := dec.Token(); err == nil {
		return nil, 0, false // trailing data
	}
	return groups, batch, true
}

// isMutationOperation reports whether a GraphQL document
// is a mutation operation: the keyword must open the
// document (strings/comments blanked first) and be
// followed by a name, variable definitions, directives
// or the selection set.
func isMutationOperation(query string) bool {
	// Only the document's own operation keyword counts.
	// expandDocument prefixes the chosen operation kind,
	// so a field literally named "mutation" inside a
	// query ("{ mutation { id } }") is not a mutation
	// operation, however it is followed.
	clean := strings.TrimSpace(blankStringsAndComments(query))
	if !strings.HasPrefix(clean, "mutation") {
		return false
	}
	rest := clean[len("mutation"):]
	if rest == "" || isIdentChar(rest[0]) {
		return false // bare keyword, or mutationCount
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return false
	}
	c := rest[0]
	return c == '{' || c == '(' || c == '@' || isIdentStart(c)
}

// countObjects counts the object elements of a JSON
// array: the sub-operations a REST pack carries. Scalar
// elements are data, not operations.
func countObjects(arr []any) int {
	n := 0
	for _, el := range arr {
		if _, ok := el.(map[string]any); ok {
			n++
		}
	}
	return n
}

func isMutating(method string) bool {
	switch normalizeMethod(method) {
	case "POST", "PUT", "PATCH":
		return true
	}
	return false
}

func isSensitiveField(field string) bool {
	lower := strings.ToLower(field)
	for _, part := range sensitiveFieldParts {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

// scanAliases counts alias definitions in one GraphQL
// document and tallies the aliased field names.
//
// It is a careful scanner, not a parser. String literals
// (regular and block) and comments are blanked first, so
// a colon inside "a: b" or # note: x is never read as
// syntax. The remaining text is walked tracking brace
// and parenthesis depth: an alias is an identifier
// followed by ':' and a field identifier while paren
// depth is 0 and brace depth is at least 1. Argument
// lists (field(arg: value), input objects, variable
// definitions, directive arguments) all sit inside
// parentheses, so their name: value pairs are never
// counted; selection sets sit inside braces, so real
// aliases are. Unbalanced or malformed input degrades
// to whatever aliases were well-formed before it.
func scanAliases(query string) (int, map[string]int) {
	clean := blankStringsAndComments(query)
	counts := map[string]int{}
	total := 0
	braceDepth, parenDepth := 0, 0
	i := 0
	for i < len(clean) {
		c := clean[i]
		switch {
		case c == '{':
			braceDepth++
			i++
		case c == '}':
			if braceDepth > 0 {
				braceDepth--
			}
			i++
		case c == '(':
			parenDepth++
			i++
		case c == ')':
			if parenDepth > 0 {
				parenDepth--
			}
			i++
		case isIdentStart(c):
			j := i + 1
			for j < len(clean) && isIdentChar(clean[j]) {
				j++
			}
			if parenDepth == 0 && braceDepth >= 1 {
				k := skipSpace(clean, j)
				if k < len(clean) && clean[k] == ':' {
					m := skipSpace(clean, k+1)
					if m < len(clean) && isIdentStart(clean[m]) {
						n := m + 1
						for n < len(clean) && isIdentChar(clean[n]) {
							n++
						}
						total++
						counts[clean[m:n]]++
						i = n
						continue
					}
				}
			}
			i = j
		default:
			i++
		}
	}
	return total, counts
}

// blankStringsAndComments replaces every string literal
// (regular "..." with backslash escapes, and block
// """...""" with \""" escapes) and every # comment with
// spaces, preserving newlines and length, so positions
// and depth structure survive but literal text cannot be
// read as syntax. An unterminated string or block string
// blanks to its line end / the end of input.
func blankStringsAndComments(s string) string {
	out := []byte(s)
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	i := 0
	for i < len(s) {
		switch {
		case s[i] == '#':
			j := i
			for j < len(s) && s[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case strings.HasPrefix(s[i:], `"""`):
			j := i + 3
			for j < len(s) {
				if strings.HasPrefix(s[j:], `\"""`) {
					j += 4
					continue
				}
				if strings.HasPrefix(s[j:], `"""`) {
					j += 3
					break
				}
				j++
			}
			// j cannot overshoot here: the closing and
			// escaped delimiters are matched whole, so
			// j lands at most on len(s). blank bounds
			// its range regardless.
			blank(i, j)
			i = j
		case s[i] == '"':
			j := i + 1
			for j < len(s) {
				if s[j] == '\\' {
					j += 2
					continue
				}
				if s[j] == '"' {
					j++
					break
				}
				if s[j] == '\n' {
					break
				}
				j++
			}
			if j > len(s) {
				j = len(s)
			}
			blank(i, j)
			i = j
		default:
			i++
		}
	}
	return string(out)
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint. The query string
// (which may carry the whole GraphQL document) is never
// part of a template.
func templateOf(rawURL string) string {
	rawURL = wsStripReplacer.Replace(rawURL)
	// Backslash is a path separator to browsers and
	// many servers whatever the recorded spelling
	// (absolute or relative): /api\graphql and
	// /api/graphql are one endpoint, not two entries.
	rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix params are never recorded
		}
		seg = foldLookalikes(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg))
		switch seg {
		case "", ".":
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			switch {
			case len([]rune(seg)) > 128 || containsSecretShape(seg) ||
				isColonCredential(seg):
				segments = append(segments, "{redacted}")
			case isIDShaped(seg) || reviewIDSuffixSegment(seg):
				segments = append(segments, "{id}")
			default:
				segments = append(segments, models.FoldPathSegment(seg))
			}
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isColonCredential reports whether a segment is a
// credential name:value pair (user:..., password:...)
// whose value must never be recorded. Plain word pairs
// (en:us, admin:panel) stay structure.
func isColonCredential(seg string) bool {
	name, _, found := strings.Cut(seg, ":")
	if !found {
		return false
	}
	switch strings.ToLower(name) {
	case "user", "username", "password", "passwd", "root",
		"token", "secret", "auth", "apikey", "api-key":
		return true
	}
	return false
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// expandDocument returns the executed operation's text
// with fragment spreads expanded (each spread counts),
// unused fragments, SDL definitions and non-selected
// operations dropped, and @skip(if:true) /
// @include(if:false) fields and spreads removed. An
// operationName naming no operation executes nothing.
func expandDocument(query, opName string) string {
	clean := blankStringsAndComments(query)
	type def struct {
		kind, name, body string // body includes braces
		header           string // text between keyword and body
	}
	defs := []def{}
	i := 0
	for i < len(clean) {
		rest := clean[i:]
		trimmed := strings.TrimLeft(rest, " \t\r\n,")
		i += len(rest) - len(trimmed)
		if i >= len(clean) {
			break
		}
		if clean[i] == '{' {
			end := matchBrace(clean, i)
			defs = append(defs, def{kind: "query", body: clean[i:end]})
			i = end
			continue
		}
		j := i
		for j < len(clean) && isIdentChar(clean[j]) {
			j++
		}
		if j == i {
			i++ // stray character between definitions
			continue
		}
		keyword := clean[i:j]
		open, next := scanDefHeader(clean, j, keyword)
		if open < 0 {
			// Bodyless definition (scalar, directive,
			// union, extend without a body): recorded
			// only so the next definition starts clean.
			defs = append(defs, def{kind: keyword})
			i = next
			continue
		}
		end := matchBrace(clean, open)
		defs = append(defs, def{keyword, defName(clean[j:open]), clean[open:end], clean[j:open]})
		i = end
	}
	fragments := map[string]string{}
	var ops []def
	for _, d := range defs {
		switch d.kind {
		case "fragment":
			fragments[d.name] = d.body
		case "query", "mutation", "subscription":
			ops = append(ops, d)
		}
		// SDL definitions (type, schema, directive, ...)
		// are not executed operations and never counted.
	}
	if len(ops) == 0 {
		return ""
	}
	chosen := ops[0]
	if opName != "" {
		found := false
		for _, d := range ops {
			if d.name == opName {
				chosen, found = d, true
				break
			}
		}
		if !found {
			return ""
		}
	}
	// An operation carrying @skip(if:true) or
	// @include(if:false) on the operation itself
	// executes nothing.
	if operationSkipped(chosen.header) {
		return ""
	}
	// Remove skipped spreads/fields before expansion (a
	// skipped spread must not expand), expand, then
	// remove skipped fields that arrived via fragments.
	body := removeSkippedFields(chosen.body)
	budget := 4 << 20
	body = expandSpreads(body, fragments, 0, &budget)
	return chosen.kind + " " + removeSkippedFields(body)
}

// operationSkipped reports whether an operation header
// carries @skip(if:true) or @include(if:false).
// Directive arguments inside variable definitions sit
// in parentheses and do not count.
func operationSkipped(header string) bool {
	parenDepth := 0
	for i := 0; i < len(header); i++ {
		switch header[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '@':
			if parenDepth != 0 {
				continue
			}
			j := i + 1
			for j < len(header) && isIdentChar(header[j]) {
				j++
			}
			name := header[i+1 : j]
			k := skipSpace(header, j)
			args := ""
			if k < len(header) && header[k] == '(' {
				end := matchParen(header, k)
				args = header[k:end]
			}
			if directiveSkips(name, args) {
				return true
			}
			i = j - 1
		}
	}
	return false
}

// scanDefHeader finds a definition's selection-set brace:
// the first '{' at parenthesis depth 0, so object
// literals in variable defaults or directive arguments
// ({a: 1} inside parens) are not mistaken for the body.
// For bodyless definition kinds, a following definition
// keyword ends the header instead. Returns open=-1 and
// the offset where the next definition starts.
func scanDefHeader(s string, from int, keyword string) (open, next int) {
	bodyless := keyword == "scalar" || keyword == "directive" ||
		keyword == "union" || keyword == "extend"
	parenDepth := 0
	for k := from; k < len(s); k++ {
		switch {
		case s[k] == '(':
			parenDepth++
		case s[k] == ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case s[k] == '{' && parenDepth == 0:
			return k, k
		case parenDepth == 0 && isIdentStart(s[k]):
			e := k + 1
			for e < len(s) && isIdentChar(s[e]) {
				e++
			}
			if bodyless && isDefKeyword(s[k:e]) {
				return -1, k
			}
			k = e - 1
		}
	}
	return -1, len(s)
}

func isDefKeyword(word string) bool {
	switch word {
	case "query", "mutation", "subscription", "fragment",
		"type", "schema", "directive", "scalar", "enum",
		"input", "interface", "union", "extend":
		return true
	}
	return false
}

// defName extracts a definition's name from its header:
// directive names and parenthesised variable definitions
// are stripped first, so "mutation @auth" is anonymous
// and "query Q($x: Int)" is Q.
func defName(header string) string {
	var kept strings.Builder
	for i := 0; i < len(header); i++ {
		switch {
		case header[i] == '@':
			i++
			for i < len(header) && isIdentChar(header[i]) {
				i++
			}
			i--
		case header[i] == '(':
			i = matchParen(header, i) - 1
		default:
			kept.WriteByte(header[i])
		}
	}
	// The first token is the name — including an
	// operation literally named "on" ("query on {...}"
	// is valid; only fragment names may not be "on",
	// and a fragment's name still precedes its "on").
	for _, tok := range strings.FieldsFunc(kept.String(), func(r rune) bool {
		return !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		return tok
	}
	return ""
}

// expandSpreads replaces fragment spreads with the
// fragment body, each spread counting once. Depth and a
// total expansion budget bound cyclic or exponentially
// multiplying fragments: a recorded document cannot make
// measuring hang or blow up. The depth cap matches the
// selection-depth cap, not 10: a chain of fragment
// wrappers adds no selection depth, so eleven spreads
// hid a sensitive alias pack a server still executes
// (2026-12-29).
func expandSpreads(text string, fragments map[string]string, depth int, budget *int) string {
	if depth >= maxSelectionDepth || len(fragments) == 0 {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); {
		if text[i] == '.' && strings.HasPrefix(text[i:], "...") {
			j := skipSpace(text, i+3)
			k := j
			for k < len(text) && isIdentChar(text[k]) {
				k++
			}
			name := text[j:k]
			if body, ok := fragments[name]; ok && name != "on" && *budget > 0 {
				inner := body
				if len(inner) >= 2 && inner[0] == '{' && inner[len(inner)-1] == '}' {
					inner = inner[1 : len(inner)-1]
				} else {
					// Unterminated fragment body: drop
					// only the opening brace, never a
					// trailing field character.
					inner = strings.TrimPrefix(inner, "{")
				}
				inner = strings.TrimSpace(inner)
				*budget -= len(inner)
				out.WriteString(" ")
				out.WriteString(expandSpreads(inner, fragments, depth+1, budget))
				out.WriteString(" ")
				i = k
				continue
			}
		}
		out.WriteByte(text[i])
		i++
	}
	return out.String()
}

func matchBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		if s[i] == '{' {
			depth++
		} else if s[i] == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

func matchParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// directiveSkips reports whether a @skip/@include
// directive's own top-level `if:` argument removes the
// unit. An `if` nested in an input object
// (@skip(opts:{if:true})) or glued to another argument
// name (@skip(xif:true)) is not the directive's
// condition and removes nothing.
func directiveSkips(name, args string) bool {
	want := ""
	switch name {
	case "skip":
		want = "true"
	case "include":
		want = "false"
	default:
		return false
	}
	args = strings.TrimSpace(args)
	if len(args) < 2 || args[0] != '(' || args[len(args)-1] != ')' {
		return false
	}
	inner := args[1 : len(args)-1]
	depth := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth > 0 {
				depth--
			}
		default:
			if depth != 0 || !isIdentStart(inner[i]) {
				continue
			}
			j := i + 1
			for j < len(inner) && isIdentChar(inner[j]) {
				j++
			}
			if inner[i:j] != "if" {
				i = j - 1
				continue
			}
			k := skipSpace(inner, j)
			if k >= len(inner) || inner[k] != ':' {
				return false
			}
			k = skipSpace(inner, k+1)
			end := k
			for end < len(inner) && isIdentChar(inner[end]) {
				end++
			}
			return inner[k:end] == want
		}
	}
	return false
}

// removeSkippedFields removes @skip(if:true) and
// @include(if:false) units — fields, fragment spreads
// and inline fragments, at any selection depth — from
// the first selection set in text. Malformed tails are
// copied verbatim.
// maxSelectionDepth bounds skipped-field removal
// recursion: a document nested tens of thousands of
// selection sets deep otherwise costs quadratic copying
// (and unbounded stack). Past the cap the text is copied
// verbatim — aliases there still count, skipped fields
// there are simply not removed.
const maxSelectionDepth = 100

func removeSkippedFields(text string) string {
	return removeSkippedFieldsDepth(text, 0)
}

func removeSkippedFieldsDepth(text string, depth int) string {
	open := strings.Index(text, "{")
	if open < 0 {
		return text
	}
	end := matchBrace(text, open)
	if end <= open+1 {
		return text
	}
	inner, suffix := text[open+1:end], ""
	if text[end-1] == '}' {
		inner, suffix = text[open+1:end-1], text[end-1:]
	}
	return text[:open+1] + removeSkippedInSet(inner, depth) + suffix
}

func removeSkippedInSet(s string, depth int) string {
	if depth >= maxSelectionDepth {
		return s
	}
	var out strings.Builder
	i := 0
	for i < len(s) {
		i = skipSeparators(s, i)
		if i >= len(s) {
			break
		}
		unit, next, skipped, ok := parseSelectionUnit(s, i, depth)
		if !ok {
			out.WriteString(s[i:])
			break
		}
		if !skipped {
			out.WriteString(unit)
			out.WriteString(" ")
		}
		i = next
	}
	return out.String()
}

func skipSeparators(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
		s[i] == '\r' || s[i] == ',') {
		i++
	}
	return i
}

// parseSelectionUnit parses one field, fragment spread or
// inline fragment starting at i, returning its text (with
// skipped children already removed), the offset after it,
// and whether a skip/include directive removes it.
func parseSelectionUnit(s string, i, depth int) (unit string, next int, skipped, ok bool) {
	start := i
	if strings.HasPrefix(s[i:], "...") {
		i = skipSeparators(s, i+3)
		// Spread name, or "on" + type condition, or bare
		// inline fragment.
		if i < len(s) && isIdentStart(s[i]) {
			j := i
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			i = j
			if s[start+3:j] != "" && strings.TrimSpace(s[start+3:j]) == "on" {
				i = skipSeparators(s, i)
				j = i
				for j < len(s) && isIdentChar(s[j]) {
					j++
				}
				i = j
			}
		}
	} else {
		if i >= len(s) || !isIdentStart(s[i]) {
			return "", i, false, false
		}
		j := i
		for j < len(s) && isIdentChar(s[j]) {
			j++
		}
		i = skipSeparators(s, j)
		if i < len(s) && s[i] == ':' { // alias: field
			i = skipSeparators(s, i+1)
			j = i
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			if j == i {
				return "", start, false, false
			}
			i = j
		}
		// Argument list.
		i = skipSeparators(s, i)
		if i < len(s) && s[i] == '(' {
			i = matchParen(s, i)
		}
	}
	// Directives.
	for {
		i = skipSeparators(s, i)
		if i >= len(s) || s[i] != '@' {
			break
		}
		j := i + 1
		for j < len(s) && isIdentChar(s[j]) {
			j++
		}
		name := s[i+1 : j]
		i = skipSeparators(s, j)
		args := ""
		if i < len(s) && s[i] == '(' {
			end := matchParen(s, i)
			args = s[i:end]
			i = end
		}
		if directiveSkips(name, args) {
			skipped = true
		}
	}
	// Optional selection set, processed recursively.
	i = skipSeparators(s, i)
	if i < len(s) && s[i] == '{' {
		end := matchBrace(s, i)
		if end > i+1 && s[end-1] == '}' {
			unit = s[start:i+1] + removeSkippedInSet(s[i+1:end-1], depth+1) + "}"
		} else {
			unit = s[start:end]
		}
		return unit, end, skipped, true
	}
	return s[start:i], i, skipped, true
}

// fieldExecutions counts every field-position
// identifier in the expanded document, aliased targets
// and plain fields alike. Alias names, spread names,
// type conditions, directive and variable names, and
// anything inside argument parentheses are not field
// executions.
func fieldExecutions(expanded string) map[string]int {
	counts := map[string]int{}
	parenDepth := 0
	afterSpread := false
	expectType := false
	for i := 0; i < len(expanded); i++ {
		switch expanded[i] {
		case '(':
			parenDepth++
			continue
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			continue
		case '.':
			if strings.HasPrefix(expanded[i:], "...") {
				afterSpread = true
				i += 2
			}
			continue
		}
		if !isIdentStart(expanded[i]) {
			continue
		}
		j := i + 1
		for j < len(expanded) && isIdentChar(expanded[j]) {
			j++
		}
		word := expanded[i:j]
		p := i - 1
		for p >= 0 && (expanded[p] == ' ' || expanded[p] == '\t' ||
			expanded[p] == '\n' || expanded[p] == '\r' || expanded[p] == ',') {
			p--
		}
		prevChar := byte(0)
		if p >= 0 {
			prevChar = expanded[p]
		}
		k := skipSpace(expanded, j)
		isAliasName := parenDepth == 0 && k < len(expanded) && expanded[k] == ':'
		isSpreadName := afterSpread && word != "on"
		isTypeCondition := expectType
		expectType = afterSpread && word == "on"
		afterSpread = false
		if parenDepth == 0 && !isAliasName && !isSpreadName && !isTypeCondition &&
			prevChar != '@' && prevChar != '$' && prevChar != '.' &&
			prevChar != 0 {
			// prevChar 0 is the operation keyword the
			// expansion prefixes, not a field.
			counts[word]++
		}
		i = j - 1
	}
	return counts
}

// sensitiveFieldPresent reports whether any field name in
// the expanded document is sensitive, aliased or not.
// Only field-position identifiers count: an alias name,
// argument name, variable, directive name, type
// condition or enum value that happens to carry a
// sensitive substring (otp: user, user(code: ...),
// $otp, @auth, ... on Login) is not a sensitive field
// execution.
func sensitiveFieldPresent(expanded string) bool {
	parenDepth := 0
	afterSpread := false // just saw "..."
	expectType := false  // just saw "... on"
	for i := 0; i < len(expanded); i++ {
		switch expanded[i] {
		case '(':
			parenDepth++
			continue
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			continue
		case '.':
			if strings.HasPrefix(expanded[i:], "...") {
				afterSpread = true
				i += 2
			}
			continue
		}
		if !isIdentStart(expanded[i]) {
			continue
		}
		j := i + 1
		for j < len(expanded) && isIdentChar(expanded[j]) {
			j++
		}
		word := expanded[i:j]
		// Previous significant character.
		p := i - 1
		for p >= 0 && (expanded[p] == ' ' || expanded[p] == '\t' ||
			expanded[p] == '\n' || expanded[p] == '\r' || expanded[p] == ',') {
			p--
		}
		prevChar := byte(0)
		if p >= 0 {
			prevChar = expanded[p]
		}
		// Next significant character: a following ':' at
		// paren depth 0 makes this an alias name.
		k := skipSpace(expanded, j)
		isAliasName := parenDepth == 0 && k < len(expanded) && expanded[k] == ':'
		// A spread name ("...VerifyOtp") and a type
		// condition ("... on Login") are not field
		// executions; a field literally named "on" does
		// not hide the field after it.
		isSpreadName := afterSpread && word != "on"
		isTypeCondition := expectType
		expectType = afterSpread && word == "on"
		afterSpread = false
		if parenDepth == 0 && !isAliasName && !isSpreadName && !isTypeCondition &&
			prevChar != '@' && prevChar != '$' && prevChar != '.' &&
			isSensitiveField(word) {
			return true
		}
		i = j - 1
	}
	return false
}
