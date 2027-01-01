// Package differ is the response differ: dynamic-content
// normalisation plus a structural diff over two response bodies.
//
// It exists because every comparison this project makes — the
// Week 4 oracle comparing a cross-identity response against the
// owner's, the Week 5 false-positive work, the existence-oracle
// check from the 2026-12-06 extra research — dies the same death
// without it: two fetches of the SAME object differ in timestamps,
// rotated CSRF tokens, nonces and counters, and a naive byte diff
// reports a difference where nothing meaningful changed. That is
// Autorize's documented false-positive hole. The normaliser masks
// exactly the value classes that legitimately rotate between
// fetches, and nothing else; the diff then reports what is left.
//
// The discipline is the project's usual one, in both directions:
//
//   - Masking is by NAME for bookkeeping/session/secret fields
//     (the same volatile-key rule ownership's core projection
//     uses, plus sessionvalues' session-field names, known
//     session-cookie names — session, sid, PHPSESSID,
//     connect.sid — and a conservative secret-field list:
//     password, api_key, access_token, authorization, …) and
//     by SHAPE for string
//     values (ISO-8601 timestamps, JWTs, epoch strings, long hex
//     tokens) — but shape masking never applies under an
//     ID-shaped key: object identifiers are the signal this tool
//     exists to compare, and two different IDs must stay
//     different after normalisation. ID-shaped wins over
//     session/secret naming too (csrf_id is an identifier), with
//     one exception: session_id is a credential, not a mere
//     identifier, so it is masked as a secret. UUIDs are NOT
//     shape-masked in JSON at all: a UUID is the canonical
//     unguessable object ID (see idanalysis), so in structured
//     bodies it is treated as an identifier wherever it appears;
//     a per-request UUID an API embeds (request_id and friends)
//     shows up as one named difference, which is honest noise
//     next to the risk of masking a foreign object's ID into
//     equality. In free text, where UUIDs are overwhelmingly
//     trace IDs in log and error lines, they are masked.
//   - Field-name matching is spelling-tolerant (wave 63):
//     padding, kebab/dot/space separators, camelCase, fullwidth
//     and zero-width characters do not change a field's class,
//     so "owner-id", " owner_id " and "iD" are ID keys and
//     "view-count" is a counter. Lookalikes stay content:
//     "account", "discount" and "format" are not counters or
//     timestamps, "secret_question" and "token_type" are not
//     secrets. Metadata about a secret (csrf_token_type,
//     nonce_length, token_issuer, cookie_domain) is content,
//     and identifier/integrity fields (account_number,
//     file_hash, etag) keep their shape signal: an epoch-shaped
//     account number or a hex file hash is not a rotating
//     timestamp/token just because of its shape. Secrets
//     embedded in prose are masked in place, including
//     Authorization schemes beyond Bearer/Basic, Digest
//     response hashes, session cookie pairs in any position,
//     token-only URL userinfo, signed-URL parameters and HTML
//     meta/hidden-input CSRF values.
//   - Masking erases a rotating VALUE, never a state: null,
//     bool and empty-string values under a volatile/session/
//     secret key are preserved, so {"deleted_at":null} never
//     compares equal to a soft-deleted object and an absent
//     CSRF token never equals a present one. Containers under
//     a volatile key are recursed into (a "likes" array of
//     users is content, not a counter); containers under a
//     session/secret key keep masking their scalar leaves.
//     A canary marker under any masked key is preserved as
//     the marker alone — proof material is never masked away,
//     and nothing around it leaks.
//   - Equality is exact after masking. There is deliberately no
//     subset or similarity mode: a response that merely carries
//     LESS (a server stripping a private field for a non-owner)
//     must not compare equal to the full one — that confusion is
//     what reclassified a genuine leak as public during the
//     shared-marking work, and the differ does not repeat it.
//     Numbers compare by value (1, 1.0 and 1e2 are one number;
//     -0 is 0), object key order never matters, and difference
//     order is deterministic (sorted keys) regardless of the
//     order keys arrived in.
//
// Pure and offline: inputs are response-body strings, outputs are
// values; no network I/O, inputs never mutated. The replay engine
// (Week 3) and the oracle (Week 4) are the intended consumers;
// this package is groundwork, not a finding path — a difference
// is evidence to weigh, never a verdict.
package differ

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionvalues"
)

// Placeholders substituted for masked values. The class is kept
// in the placeholder so a diff can still show WHAT rotated.
const (
	MaskVolatile = "<volatile>"
	MaskSession  = "<session>"
	MaskSecret   = "<secret>"
	MaskTime     = "<timestamp>"
	MaskUUID     = "<uuid>"
	MaskJWT      = "<jwt>"
	MaskEpoch    = "<epoch>"
	MaskHex      = "<hex>"
)

// maskDeep replaces a subtree nested past maxNormalizeDepth
// (hand-built cyclic values; parsed bodies are already capped
// by jsonx). It bounds recursion instead of overflowing.
const maskDeep = "<deep>"

// Difference is one structural difference between two normalised
// bodies. Path is dot-joined object keys with [i] for array
// indices ("items[2].owner_id"); "$" names the root. Keys are
// escaped (a literal dotted key renders "a\.b", distinct from
// nested a.b) and a key that is itself secret-shaped (long hex,
// JWT) renders as "<masked-key>". Kind is "changed", "added"
// (present only in B) or "removed" (present only in A). A and B
// carry the NORMALISED renderings of the two sides (truncated),
// so a masked secret can never land in a diff.
type Difference struct {
	Path string
	Kind string
	A    string
	B    string
}

// Result is the outcome of Diff: Equal when the two bodies are
// identical after normalisation, Differences otherwise.
type Result struct {
	Equal       bool
	Differences []Difference
}

var (
	isoTimeRe = regexp.MustCompile(
		`^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?([Zz]|[+-]\d{2}(:?\d{2})?)?$`)
	longHexRe  = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	epochRe    = regexp.MustCompile(`^\d{10}$|^\d{13}$|^\d{16}$|^\d{19}$|^\d{10}\.\d{1,9}$`)
	camelAcro  = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`)
	camelSplit = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	canaryRe   = regexp.MustCompile(`b0la-canary-[0-9a-fA-F]{32,}`)
	bearerRe   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[^\s,;&}\]<"']+`)
	// Userinfo runs to the LAST @ before the path: a
	// password may itself contain @, and masking only to
	// the first @ leaked the tail. The relative form
	// covers protocol-relative //user:pass@host URLs.
	userinfoRe    = regexp.MustCompile(`://[^\s/]*@`)
	userinfoRelRe = regexp.MustCompile(`(^|[\s"'(=\[])//[^\s/]*@`)
	secretKeyRe   = regexp.MustCompile(`(?i)(["']?(?:password[_-]?hash|password[_-]?value|password[_-]?digest|password[_-]?salt|password[_-]?plain|password[_-]?bcrypt|client[_-]?secret[_-]?value|auth[_-]?token[_-]?value|access[_-]?token[_-]?value|refresh[_-]?token[_-]?value|session[_-]?token[_-]?value|credential[_-]?value|credentials[_-]?value|nonce[_-]?value|private[_-]?key[_-]?pem|mnemonic[_-]?seed|recovery[_-]?seed|aws[_-]?secret[_-]?access[_-]?key|passwords?|pass[_-]?word|passwd|passphrase|pwd|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|client[_-]?secret|private[_-]?key|secret[_-]?key|encryption[_-]?key|signing[_-]?key|master[_-]?key|access[_-]?key|session[_-]?key|auth[_-]?key|ssh[_-]?key|account[_-]?key|client[_-]?key|recovery[_-]?key|decryption[_-]?key|license[_-]?key|licence[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|activation[_-]?key|product[_-]?key|shared[_-]?key|webhook[_-]?key|mfa[_-]?code|verification[_-]?code|confirmation[_-]?code|gpg[_-]?key|wallet[_-]?seed|private[_-]?seed|security[_-]?answer|key[_-]?material|one[_-]?time[_-]?code|security[_-]?code|auth[_-]?code|login[_-]?code|card[_-]?number|remember[_-]?me|x[_-]amz[_-]date|x[_-]goog[_-]date|code[_-]?verifier|device[_-]?code|user[_-]?code|recovery[_-]?codes?|backup[_-]?codes?|seed[_-]?phrase|client[_-]?assertion|saml[_-]?response|magic[_-]?link|recovery[_-]?phrase|backup[_-]?phrase|master[_-]?seed|backup[_-]?seed|seed[_-]?words|hmac[_-]?key|aes[_-]?key|pgp[_-]?key|deploy[_-]?key|reset[_-]?code|two[_-]?factor[_-]?code|private[_-]?exponent|mnemonic[_-]?phrase|pin[_-]?code|set[_-]?cookie|access[_-]?code|activation[_-]?code|unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|authenticator[_-]?code|derived[_-]?key|root[_-]?key|backup[_-]?key|vault[_-]?key|connection[_-]?string|passcode|pass|mnemonic|assertion|pin|authorization|auth[_-]?header|auth[_-]?value|session[_-]?cookie|cf[_-]?clearance|session[_-]?id|csrf[_-]?token|xsrf[_-]?token|csrf|xsrf|nonce|connect\.sid|phpsessid|jsessionid|session|sid|otp[_-]?code|otp|totp|cvv|cvc|signature|sig|credentials?|auth|tokens?|secrets?|jwt|viewstate|eventvalidation)[0-9]*["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&}\]<]+)`)

	// Authorization schemes beyond Bearer/Basic (Token, ApiKey,
	// Digest, Hawk, AWS SigV4): mask scheme + first credential
	// token; Digest's response hash and SigV4's Signature= are
	// masked by digestResponseRe / secretKeyRe respectively.
	authHeaderRe = regexp.MustCompile(
		`(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token|apikey|api-key|digest|hawk|aws4-hmac-sha256))\s+[^\s,;&}\]<]+`)
	digestResponseRe = regexp.MustCompile(
		`(?i)(\bresponse\s*=\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&}\]<]+)`)
	hawkMacRe = regexp.MustCompile(
		`(?i)(\bmac\s*=\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&}\]<]+)`)
	// Signed-URL / token-claim epoch parameters.
	epochParamRe = regexp.MustCompile(
		`(?i)(\b(?:expires|expiry|exp|iat|nbf)\s*=\s*)\d{10}(?:\d{3})?\b`)
	isoParamRe = regexp.MustCompile(
		`(?i)(\b(?:expires|expiry)\s*=\s*)(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}(?::?\d{2})?)?)`)
	// A bare Cookie/Set-Cookie value (no name= pair) is session
	// material; named pairs are masked by name via secretKeyRe
	// so a theme pair next to a session pair stays content. A
	// quoted cookie value (JSON-in-string) is masked whole.
	cookieBareRe   = regexp.MustCompile(`(?i)(\b(?:set-)?cookie\s*:\s*)([^\s;=]+)($|[;\s])`)
	cookieQuotedRe = regexp.MustCompile(
		`(?i)(["']?(?:set[_-]?)?cookies?["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	// HTML meta/hidden-input secret values: the field name is in
	// a name= attribute and the rotating value in a sibling
	// value=/content= attribute, in either order. The open-ended
	// form covers a value split by a canary marker (the segment
	// before the marker has no closing quote) and truncated tags.
	htmlNameValueRe = regexp.MustCompile(
		`(?i)(\bname\s*=\s*["'][^"']*(?:csrf|xsrf|token|password|passwd|passphrase|passcode|pin|secret|session|nonce|viewstate|eventvalidation|authenticity|recaptcha|turnstile|otp|code[_-]?verifier|device[_-]?code|user[_-]?code|access[_-]?code|activation[_-]?code|unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|authenticator[_-]?code|derived[_-]?key|root[_-]?key|backup[_-]?key|vault[_-]?key|connection[_-]?string|recovery[_-]?code|backup[_-]?code|seed[_-]?phrase|mnemonic|assertion|magic[_-]?link|saml[_-]?response|recovery[_-]?key|decryption[_-]?key|license[_-]?key|licence[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|activation[_-]?key|product[_-]?key|shared[_-]?key|webhook[_-]?key|basic[_-]?auth|cf[_-]?clearance|db[_-]?pass|user[_-]?pass|login[_-]?pass)[^"']*["'][^>]*?\b(?:value|content)\s*=\s*)(["'])([^"']*)(["'])`)
	htmlValueNameRe = regexp.MustCompile(
		`(?i)(\b(?:value|content)\s*=\s*)(["'])([^"']*)(["'])((?:\s[^>]*)?\bname\s*=\s*["'][^"']*(?:csrf|xsrf|token|password|passwd|passphrase|passcode|pin|secret|session|nonce|viewstate|eventvalidation|authenticity|recaptcha|turnstile|otp|code[_-]?verifier|device[_-]?code|user[_-]?code|access[_-]?code|activation[_-]?code|unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|authenticator[_-]?code|derived[_-]?key|root[_-]?key|backup[_-]?key|vault[_-]?key|connection[_-]?string|recovery[_-]?code|backup[_-]?code|seed[_-]?phrase|mnemonic|assertion|magic[_-]?link|saml[_-]?response|recovery[_-]?key|decryption[_-]?key|license[_-]?key|licence[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|activation[_-]?key|product[_-]?key|shared[_-]?key|webhook[_-]?key|basic[_-]?auth|cf[_-]?clearance|db[_-]?pass|user[_-]?pass|login[_-]?pass)[^"']*["'])`)
	htmlNameValueUnquotedRe = regexp.MustCompile(
		`(?i)(\bname\s*=\s*[^\s>"']*(?:csrf|xsrf|token|password|passwd|passphrase|passcode|pin|secret|session|nonce|viewstate|eventvalidation|authenticity|recaptcha|turnstile|otp|code[_-]?verifier|device[_-]?code|user[_-]?code|access[_-]?code|activation[_-]?code|unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|authenticator[_-]?code|derived[_-]?key|root[_-]?key|backup[_-]?key|vault[_-]?key|connection[_-]?string|recovery[_-]?code|backup[_-]?code|seed[_-]?phrase|mnemonic|assertion|magic[_-]?link|saml[_-]?response|recovery[_-]?key|decryption[_-]?key|license[_-]?key|licence[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|activation[_-]?key|product[_-]?key|shared[_-]?key|webhook[_-]?key|basic[_-]?auth|cf[_-]?clearance|db[_-]?pass|user[_-]?pass|login[_-]?pass)[^\s>"']*[^>]*?\b(?:value|content)\s*=\s*)([^\s>"']+)`)
	htmlNameValueOpenRe = regexp.MustCompile(
		`(?i)(\bname\s*=\s*["'][^"']*(?:csrf|xsrf|token|password|passwd|passphrase|passcode|pin|secret|session|nonce|viewstate|eventvalidation|authenticity|recaptcha|turnstile|otp|code[_-]?verifier|device[_-]?code|user[_-]?code|access[_-]?code|activation[_-]?code|unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|authenticator[_-]?code|derived[_-]?key|root[_-]?key|backup[_-]?key|vault[_-]?key|connection[_-]?string|recovery[_-]?code|backup[_-]?code|seed[_-]?phrase|mnemonic|assertion|magic[_-]?link|saml[_-]?response|recovery[_-]?key|decryption[_-]?key|license[_-]?key|licence[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|activation[_-]?key|product[_-]?key|shared[_-]?key|webhook[_-]?key|basic[_-]?auth|cf[_-]?clearance|db[_-]?pass|user[_-]?pass|login[_-]?pass)[^"']*["'][^>]*?\b(?:value|content)\s*=\s*["'])[^"']*$`)
	// Wave 3B: an HTML password input is a credential field
	// whatever its name= says (field1, q, …). Quoted and
	// unquoted, type/value in either order, plus the
	// open-ended form for a value split by a canary marker.
	htmlPasswordTypeFirstRe = regexp.MustCompile(
		`(?i)(<input\b[^>]*?\btype\s*=\s*["']?password["']?[^>]*?\bvalue\s*=\s*)(["'])([^"']*)(["'])`)
	htmlPasswordValueFirstRe = regexp.MustCompile(
		`(?i)(<input\b[^>]*?\bvalue\s*=\s*)(["'])([^"']*)(["'])((?:\s[^>]*)?\btype\s*=\s*["']?password["']?)`)
	htmlPasswordTypeFirstUnquotedRe = regexp.MustCompile(
		`(?i)(<input\b[^>]*?\btype\s*=\s*["']?password["']?[^>]*?\bvalue\s*=\s*)([^\s>"']+)`)
	htmlPasswordValueFirstUnquotedRe = regexp.MustCompile(
		`(?i)(<input\b[^>]*?\bvalue\s*=\s*)([^\s>"']+)((?:\s[^>]*)?\btype\s*=\s*["']?password\b)`)
	htmlPasswordOpenRe = regexp.MustCompile(
		`(?i)(<input\b[^>]*?\btype\s*=\s*["']?password["']?[^>]*?\bvalue\s*=\s*["'])[^"']*$`)
	// Wave 3B: XML secret elements — <password>…</password>
	// carries the credential as element text, where no
	// name=value assignment exists for secretKeyRe to mask.
	// Leaf text or CDATA only; the closing name is checked
	// against the opening name in maskXMLSecretElements.
	xmlSecretElementRe = regexp.MustCompile(
		`(?is)<((?:[a-z0-9_.-]+:)?(?:password|passwd|passcode|pin|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|private[_-]?key|secret[_-]?key|secret|token|session|csrf|nonce|otp|totp|code[_-]?verifier|device[_-]?code|user[_-]?code|recovery[_-]?codes?|backup[_-]?codes?|seed[_-]?phrase|mnemonic|assertion|saml[_-]?response|magic[_-]?link|authorization|credentials?|recovery[_-]?key|decryption[_-]?key|license[_-]?key|licence[_-]?key|consumer[_-]?key|app[_-]?key|application[_-]?key|activation[_-]?key|product[_-]?key|shared[_-]?key|webhook[_-]?key|basic[_-]?auth|auth|pass|cf[_-]?clearance|session[_-]?cookie|otp[_-]?code|confirmation[_-]?code|gpg[_-]?key|wallet[_-]?seed|private[_-]?seed|security[_-]?answer|key[_-]?material|recovery[_-]?phrase|backup[_-]?phrase|master[_-]?seed|backup[_-]?seed|seed[_-]?words|hmac[_-]?key|aes[_-]?key|pgp[_-]?key|deploy[_-]?key|reset[_-]?code|two[_-]?factor[_-]?code|private[_-]?exponent|mnemonic[_-]?phrase|pin[_-]?code|set[_-]?cookie|access[_-]?code|activation[_-]?code|unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|authenticator[_-]?code|derived[_-]?key|root[_-]?key|backup[_-]?key|vault[_-]?key|connection[_-]?string)[0-9]*)(\s[^>]*)?>(<!\[CDATA\[.*?\]\]>|[^<]*)</\s*([a-z0-9_.-]+(?::[a-z0-9_.-]+)?)\s*>`)
	// Wave 3B: PEM private-key blocks, whole or truncated
	// (no END line — a cut-off key is still key material).
	// Wave 13A: the PGP spelling carries a BLOCK suffix.
	pemPrivateKeyRe = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemPrivateKeyOpenRe = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[A-Za-z0-9+/=\s]*$`)
	// Wave 3B: any Authorization scheme, not only the known
	// list — "Authorization: CustomScheme <credential>".
	// Parameter schemes (Digest/Hawk/AWS4) are left to their
	// own passes in maskGenericAuthorization.
	// Scheme capped at 20 chars and (in the pass) the
	// credential must be credential-length, so a scheme-less
	// "Authorization: <secret> tail" is not misread as
	// scheme=<secret> credential=tail.
	authGenericRe = regexp.MustCompile(
		`(?i)\b(authorization\s*[:=]\s*)([a-z][a-z0-9_-]{0,19})\s+([^\s,;&}\]<"']+)`)
	authGenericAnchoredRe = regexp.MustCompile("^" + authGenericRe.String())
	// Wave 3B: long code/key/state query values are OAuth
	// codes, API keys and CSRF state; short ones (code=200,
	// key=US, state=open) are content. The length bound is
	// the discriminator.
	longCodeQueryRe = regexp.MustCompile(
		`(?i)([?&](?:code|key|state)=)[a-z0-9._~+/=-]{16,}`)
	// HTTP-date (RFC 1123), the Date-header timestamp spelling.
	rfc1123Re     = regexp.MustCompile(`^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} [A-Z]{2,5}$`)
	textRFC1123Re = regexp.MustCompile(`[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} [A-Z]{2,5}`)

	// Text-level shapes, for non-JSON bodies: the same classes,
	// found inside prose/HTML instead of as whole scalars. Epoch
	// strings are not masked in text — a bare 10-digit run in
	// prose is too ambiguous to call a timestamp. The hex shape
	// has no word boundaries on purpose (wave 63): a token glued
	// to a prefix by "_" ("tok_<32 hex>") is still a token.
	textUUIDRe = regexp.MustCompile(
		`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	textISOTimeRe = regexp.MustCompile(
		`\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?([Zz]|[+-]\d{2}(:?\d{2})?)?`)
	textJWTRe = regexp.MustCompile(
		`eyJ[A-Za-z0-9_+/=-]+(?:\.[A-Za-z0-9_+/=-]*){2,}`)
	textHexRe = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
	// Provider-issued credential shapes (review3
	// 2026-12-22): a GitHub/AWS/Slack/OpenAI-style token
	// under an innocuous key ("note") or used as an object
	// key is still a credential. Before this, only
	// secret-NAMED fields and JWT/hex shapes were masked,
	// so profile-diff excerpts republished these verbatim.
	providerTokenRe = regexp.MustCompile(
		`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|` +
			`glpat-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|` +
			`xox[baprse]-[A-Za-z0-9-]{10,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|` +
			`AIza[A-Za-z0-9_-]{35}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|` +
			// Wave 3B: more provider shapes that were echoed
			// verbatim under innocuous keys / in text.
			`whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|` +
			`npm_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9_-]{10,}|` +
			`hf_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|` +
			`dop_v1_[A-Za-z0-9]{32,}|xapp-[A-Za-z0-9-]{10,}|` +
			`sq0(?:atp|csp)-[A-Za-z0-9_-]{10,}|pplx-[A-Za-z0-9]{20,}|` +
			// Wave 13A: PyPI/Shopify/Replicate/Xendit
			// tokens and the prefixed-hex API keys
			// (Twilio SK, Databricks dapi, Mailgun key-)
			// whose hex tail alone is not the whole
			// credential in a JSON string.
			`pypi-[A-Za-z0-9_-]{20,}|shp(?:at|ca|pa|ss)_[A-Za-z0-9]{16,}|` +
			`r8_[A-Za-z0-9]{20,}|xnd_(?:development|public)_[A-Za-z0-9]{16,}|` +
			`SK[0-9a-fA-F]{32}|dapi[0-9a-fA-F]{32}|key-[0-9a-fA-F]{32}|` +
			`[0-9]{8,10}:AA[A-Za-z0-9_-]{30,})\b`)
)

// providerTokenNeedles are substrings every providerTokenRe
// match must contain, so the regex only runs on candidate
// text (same prefilter discipline as the text path).
var providerTokenNeedles = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"glpat-", "AKIA", "ASIA", "xox", "sk-", "AIza",
	"sk_live_", "rk_live_", "sk_test_", "rk_test_",
	"whsec_", "SG.", "npm_", "ya29.",
	"hf_", "gsk_", "dop_v1_", "xapp-", "sq0", "pplx-", ":AA",
	"pypi-", "shp", "r8_", "xnd_", "SK", "dapi", "key-",
}

func mayContainProviderToken(s string) bool {
	// Shortest providerTokenRe match is 15 bytes
	// (xox[baprs]- plus 10, ya29. plus 10); below that
	// the needle scans cannot pay off. This runs per
	// object key and per string leaf, most of them short.
	if len(s) < 15 {
		return false
	}
	// Lane S perf (2026-12-25): one pass dispatching on
	// each needle's first byte instead of 34 whole-string
	// strings.Contains scans (on a 500KB text body that
	// was 34 passes over the body before any regex ran).
	// The predicate is exactly "some providerTokenNeedles
	// entry is a substring"; equivalence is pinned by
	// TestMayContainProviderTokenEquivalence.
	for i := 0; i < len(s); i++ {
		rest := s[i:]
		switch s[i] {
		case 'g':
			if strings.HasPrefix(rest, "ghp_") ||
				strings.HasPrefix(rest, "gho_") ||
				strings.HasPrefix(rest, "ghu_") ||
				strings.HasPrefix(rest, "ghs_") ||
				strings.HasPrefix(rest, "ghr_") ||
				strings.HasPrefix(rest, "github_pat_") ||
				strings.HasPrefix(rest, "glpat-") ||
				strings.HasPrefix(rest, "gsk_") {
				return true
			}
		case 'A':
			if strings.HasPrefix(rest, "AKIA") ||
				strings.HasPrefix(rest, "ASIA") ||
				strings.HasPrefix(rest, "AIza") {
				return true
			}
		case 'x':
			if strings.HasPrefix(rest, "xox") ||
				strings.HasPrefix(rest, "xapp-") ||
				strings.HasPrefix(rest, "xnd_") {
				return true
			}
		case 's':
			if strings.HasPrefix(rest, "sk-") ||
				strings.HasPrefix(rest, "sk_live_") ||
				strings.HasPrefix(rest, "sk_test_") ||
				strings.HasPrefix(rest, "sq0") ||
				strings.HasPrefix(rest, "shp") {
				return true
			}
		case 'r':
			if strings.HasPrefix(rest, "rk_live_") ||
				strings.HasPrefix(rest, "rk_test_") ||
				strings.HasPrefix(rest, "r8_") {
				return true
			}
		case 'w':
			if strings.HasPrefix(rest, "whsec_") {
				return true
			}
		case 'S':
			if strings.HasPrefix(rest, "SG.") ||
				strings.HasPrefix(rest, "SK") {
				return true
			}
		case 'n':
			if strings.HasPrefix(rest, "npm_") {
				return true
			}
		case 'y':
			if strings.HasPrefix(rest, "ya29.") {
				return true
			}
		case 'h':
			if strings.HasPrefix(rest, "hf_") {
				return true
			}
		case 'd':
			if strings.HasPrefix(rest, "dop_v1_") ||
				strings.HasPrefix(rest, "dapi") {
				return true
			}
		case 'p':
			if strings.HasPrefix(rest, "pplx-") ||
				strings.HasPrefix(rest, "pypi-") {
				return true
			}
		case ':':
			if strings.HasPrefix(rest, ":AA") {
				return true
			}
		case 'k':
			if strings.HasPrefix(rest, "key-") {
				return true
			}
		}
	}
	return false
}

func maskProviderTokens(s string) string {
	if !mayContainProviderToken(s) {
		return s
	}
	return providerTokenRe.ReplaceAllString(s, MaskSecret)
}

// Anchored (^) forms for the candidate-window text path
// (2026-12-22). The (?i) alternations above have no literal
// prefix, so a whole-body scan tries hundreds of NFA states at
// every byte: on a 500KB text body secretKeyRe alone took
// ~0.93s of a ~1.39s NormalizeBody. The anchored forms are
// attempted only at candidate starts a match must begin at
// (see replaceSecretKey / replaceAtFoldCandidates), which is
// outcome-identical to the whole-body scan. Derived from the
// originals via String() so the patterns cannot drift.
var (
	bearerAnchoredRe        = regexp.MustCompile("^" + bearerRe.String())
	secretKeyAnchoredRe     = regexp.MustCompile("^" + secretKeyRe.String())
	authHeaderAnchoredRe    = regexp.MustCompile("^" + authHeaderRe.String())
	epochParamAnchoredRe    = regexp.MustCompile("^" + epochParamRe.String())
	isoParamAnchoredRe      = regexp.MustCompile("^" + isoParamRe.String())
	textISOTimeAnchoredRe   = regexp.MustCompile("^" + textISOTimeRe.String())
	textRFC1123AnchoredRe   = regexp.MustCompile("^" + textRFC1123Re.String())
	longCodeQueryAnchoredRe = regexp.MustCompile("^" + longCodeQueryRe.String())
)

// snakeKey normalises a field name for classification only:
// fullwidth folded to ASCII, zero-width characters dropped,
// camelCase split (including acronym boundaries), lowercased,
// and every run of non-alphanumerics folded to one underscore
// with padding trimmed. "owner-id", " owner_id ", "ownerId"
// and "ｏｗｎｅｒ＿ｉｄ" all classify as owner_id.
//
// Hot path (wave 4C benchmarks): this runs per object field,
// and the original form paid two regex ReplaceAll passes, a
// ToLower and two builders per key — ~25% of NormalizeBody
// CPU. Pure-ASCII keys (the overwhelming majority) take a
// single-pass equivalent below; an already-snake key returns
// itself with zero allocations. Any non-ASCII byte falls
// back to snakeKeySlow, the original algorithm verbatim, so
// fullwidth/zero-width/unicode-letter semantics cannot drift.
// Equivalence is pinned by TestSnakeKeyASCIIEquivalence,
// which compares against the regex algorithm on generated
// keys.
func snakeKey(key string) string {
	already := len(key) > 0
	prevUnderscore := true // leading '_' is padding, not snake
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 0x80 {
			return snakeKeySlow(key)
		}
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			prevUnderscore = false
		case c == '_' && !prevUnderscore:
			prevUnderscore = true
		default:
			already = false
			prevUnderscore = false
		}
	}
	if already && !prevUnderscore {
		return key
	}
	var out strings.Builder
	out.Grow(len(key) + 4)
	pendingSep := false
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			// camelSplit boundary: lower/digit -> upper.
			// camelAcro boundary: before the last upper
			// of a run that a lowercase follows
			// (ownerIDValue -> owner_ID_Value).
			prev := byte(0)
			if i > 0 {
				prev = key[i-1]
			}
			nextLower := i+1 < len(key) &&
				key[i+1] >= 'a' && key[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' ||
				prev >= '0' && prev <= '9' ||
				prev >= 'A' && prev <= 'Z' && nextLower {
				pendingSep = true
			}
			c += 'a' - 'A'
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			if pendingSep && out.Len() > 0 {
				out.WriteByte('_')
			}
			pendingSep = false
			out.WriteByte(c)
		} else {
			pendingSep = true
		}
	}
	return out.String()
}

// snakeKeySlow is the original regex algorithm, kept for
// non-ASCII keys only (see snakeKey).
func snakeKeySlow(key string) string {
	var folded strings.Builder
	for _, r := range key {
		switch {
		case r >= '０' && r <= '９':
			r = '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			r = 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			r = 'A' + (r - 'Ａ')
		case r == '＿':
			r = '_'
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff':
			continue
		}
		folded.WriteRune(r)
	}
	s := camelAcro.ReplaceAllString(folded.String(), "${1}_${2}")
	s = camelSplit.ReplaceAllString(s, "${1}_${2}")
	s = strings.ToLower(s)
	var out strings.Builder
	pendingSep := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			(r > 127 && (unicode.IsLetter(r) || unicode.IsNumber(r))) {
			if pendingSep && out.Len() > 0 {
				out.WriteByte('_')
			}
			pendingSep = false
			out.WriteRune(r)
		} else {
			pendingSep = true
		}
	}
	return out.String()
}

func compactKey(snake string) string {
	return strings.ReplaceAll(snake, "_", "")
}

// compactHasSuffix reports whether compactKey(snake) ends
// with suffix, without allocating the compacted string
// (Lane AI perf: the key classifiers run per object field
// and ReplaceAll allocated for every underscored key).
// suffix must contain no underscore.
func compactHasSuffix(snake, suffix string) bool {
	i, j := len(snake)-1, len(suffix)-1
	for j >= 0 {
		for i >= 0 && snake[i] == '_' {
			i--
		}
		if i < 0 || snake[i] != suffix[j] {
			return false
		}
		i--
		j--
	}
	return true
}

// compactEquals reports whether compactKey(snake) == want,
// without allocating. want must contain no underscore.
func compactEquals(snake, want string) bool {
	i, j := 0, 0
	for i < len(snake) && j < len(want) {
		if snake[i] == '_' {
			i++
			continue
		}
		if snake[i] != want[j] {
			return false
		}
		i++
		j++
	}
	for i < len(snake) && snake[i] == '_' {
		i++
	}
	return i == len(snake) && j == len(want)
}

func compactEqualsAny(snake string, wants ...string) bool {
	// Lane S perf: length gate first — compactEquals can
	// only hold when len(want) equals the compact length,
	// which prunes most of a long want list (isSecretSnake
	// passes ~70) for an ordinary short field name.
	compactLen := len(snake)
	for i := 0; i < len(snake); i++ {
		if snake[i] == '_' {
			compactLen--
		}
	}
	for _, want := range wants {
		if len(want) == compactLen && compactEquals(snake, want) {
			return true
		}
	}
	return false
}

// isVolatileSnake mirrors ownership's rule: timestamps and
// counters whose values legitimately change between fetches of
// one object. Segment boundaries are required — "account",
// "discount" and "format" are content — except for a short list
// of separator-less compounds APIs actually emit.
func isVolatileSnake(snake string) bool {
	// Schedule *_at and security *_count names are state,
	// not fetch bookkeeping (held-out probing 2026-12-25):
	// starts_at/due_at and failed_login_count stay content.
	if volatileNameRefused(snake) {
		return false
	}
	if strings.HasSuffix(snake, "_at") ||
		strings.HasSuffix(snake, "_count") {
		return true
	}
	switch snake {
	case "timestamp", "count", "views", "likes", "downloads",
		// Live-audience counters (2026-12-26) rotate
		// between fetches like view_count.
		"viewers_now", "watching_now", "active_viewers",
		"online_now":
		return true
	}
	for _, compound := range []string{
		"createdat", "updatedat", "deletedat", "expiresat",
		"verifiedat", "viewcount", "likecount", "commentcount",
		"sharecount", "downloadcount",
	} {
		if strings.HasSuffix(snake, compound) {
			return true
		}
	}
	return false
}

func isVolatileKey(key string) bool { return isVolatileSnake(snakeKey(key)) }

// isIDSnake reports whether a field name marks an object
// identifier: id, *_id, uuid, *_uuid, or a separator-less
// compound ending in id/uuid (ownerid, iD). The compound rule
// over-matches words like "valid" on purpose: preserving a
// value that might be an identifier is the safe direction.
// Shape masking never applies under these keys.
func isIDSnake(snake string) bool {
	if snake == "id" || strings.HasSuffix(snake, "_id") ||
		snake == "uuid" || strings.HasSuffix(snake, "_uuid") {
		return true
	}
	return compactHasSuffix(snake, "id") ||
		compactHasSuffix(snake, "uuid")
}

func isIDKey(key string) bool { return isIDSnake(snakeKey(key)) }

// isSessionCredentialSnake: session_id and the known
// session-cookie names (session, sid, PHPSESSID, connect.sid,
// laravel_session, session_value, …) name a credential, not a
// mere identifier, so they are masked as a secret despite any
// _id suffix. token_id / api_key_id stay identifiers.
func isSessionCredentialSnake(snake string) bool {
	// A digit suffix names the same credential
	// (session_id2, 2026-12-29).
	if trimmed := stripDigitSuffix(snake); trimmed != snake &&
		isSessionCredentialSnake(trimmed) {
		return true
	}
	if compactHasSuffix(snake, "sessionid") ||
		compactEquals(snake, "phpsessid") ||
		compactEquals(snake, "connectsid") {
		return true
	}
	switch snake {
	case "session", "sid", "session_value", "session_id_value":
		return true
	}
	return strings.HasSuffix(snake, "_session") ||
		strings.HasSuffix(snake, "_sid") ||
		strings.HasSuffix(snake, "_session_value") ||
		strings.HasSuffix(snake, "_session_id_value")
}

// isMetadataSnake reports whether the last segment describes a
// secret/session field rather than carrying its value:
// token_type, csrf_mode, nonce_length, cookie_domain and
// friends are content.
func isMetadataSnake(snake string) bool {
	// Last segment without Split's slice allocation
	// (Lane F perf; runs per object field).
	last := snake
	if i := strings.LastIndexByte(snake, '_'); i >= 0 {
		last = snake[i+1:]
	}
	switch last {
	case "type", "count", "hint", "policy", "length", "required",
		"question", "enabled", "format", "pattern", "expires",
		"expiry", "id", "uuid", "status", "state", "owner",
		"issuer", "domain", "path", "scheme", "mode", "method", "name",
		"algorithm", "alg", "version", "samesite", "secure",
		"httponly", "provider", "source",
		// Content tails (2026-12-25): notes/description
		// prose and value words turn a secret/session
		// compound into content — password_notes,
		// csrf_notes, token_balance, secret_recipe,
		// pin_location, otp_attempts_remaining.
		"note", "notes", "description", "comment", "comments",
		"balance", "price", "amount", "recipe", "flavor",
		"flavour", "dish", "location", "remaining", "attempts",
		// A *_at tail names when, not the secret itself
		// (2026-12-26): password_changed_at is a security
		// event time; the volatile *_at rules then decide
		// it (refused for password/login, masked for
		// token_expires_at).
		"at":
		return true
	}
	return false
}

// isContentShapeSnake reports whether a field name marks an
// identifier/integrity value whose shape is signal, not
// rotation: an epoch-shaped account_number and a hex file_hash
// must stay different. Embedded secrets inside such a value are
// still masked; only whole-value shape masking is suppressed.
func isContentShapeSnake(snake string) bool {
	// Schedule *_at names (2026-12-25): refusing the
	// volatile mask is not enough while whole-value ISO
	// shape masking still merges starts_at/due_at times.
	if strings.HasSuffix(snake, "_at") && volatileNameRefused(snake) {
		return true
	}
	// checksum_value / reference_code carry the same
	// identifier/integrity value as checksum / reference.
	for _, trim := range []string{"_value", "_code", "_val"} {
		if strings.HasSuffix(snake, trim) {
			return isContentShapeSnake(strings.TrimSuffix(snake, trim))
		}
	}
	switch snake {
	case "phone", "etag", "checksum", "hash", "digest",
		"fingerprint", "reference", "serial", "account",
		"username", "email",
		// Identity, money and schedule names (2026-12-25):
		// a hex owner, an epoch-shaped balance/amount and
		// an appointment/deadline ISO time are the private
		// value itself, not rotation.
		"owner", "balance", "amount", "price", "total",
		"salary", "rent", "appointment", "deadline",
		// Entitlement windows (2026-12-26): valid_until
		// and the billing period bounds are what the
		// account is entitled to, not fetch time.
		"valid_until", "valid_from", "current_period_end",
		"current_period_start", "period_end", "period_start":
		return true
	}
	for _, suffix := range []string{
		"_number", "_hash", "_checksum", "_digest",
		"_fingerprint", "_reference", "_serial", "_etag",
		"_username", "_email", "_phone", "_account",
		"_owner", "_balance", "_amount", "_price",
		"_appointment", "_deadline", "_valid_until",
		"_valid_from",
	} {
		if strings.HasSuffix(snake, suffix) {
			return true
		}
	}
	return false
}

// stripDigitSuffix removes a trailing digit run (and a
// separator left dangling by it): password1 and
// api_key_2 name the same secret as password / api_key
// (2026-12-29, matching exposure/fieldvis).
func stripDigitSuffix(snake string) string {
	trimmed := strings.TrimRight(snake, "0123456789")
	trimmed = strings.TrimRight(trimmed, "_")
	if trimmed == "" {
		return snake
	}
	return trimmed
}

// isSecretSnake reports whether a field name marks a secret
// value. Conservative segment matching: secret_question,
// token_type, password_hint and secretary are not secrets.
func isSecretSnake(snake string) bool {
	// Lane S perf: segments are iterated as substrings of
	// snake instead of strings.Split (an allocation per
	// field) plus a concat per adjacent pair. A pair
	// segments[i]+"_"+segments[i+1] is exactly the snake
	// substring from segment i's start to segment i+1's
	// end, so the switch below is unchanged.
	// Metadata suffixes describe a secret, they are not one —
	// checked first so api_key_name / token_issuer stay content
	// (secret_key itself ends in "key", never a metadata word).
	if isMetadataSnake(snake) {
		return false
	}
	if trimmed := stripDigitSuffix(snake); trimmed != snake &&
		isSecretSnake(trimmed) {
		return true
	}
	// Captcha widget response tokens rotate per solve and
	// are credential-shaped (2026-12-25).
	if captchaResponseSnake(snake) {
		return true
	}
	for start := 0; start < len(snake); {
		sep := strings.IndexByte(snake[start:], '_')
		if sep < 0 {
			break
		}
		next := start + sep + 1
		end := len(snake)
		if sep2 := strings.IndexByte(snake[next:], '_'); sep2 >= 0 {
			end = next + sep2
		}
		switch snake[start:end] {
		case "api_key", "private_key", "secret_key", "access_key",
			"signing_key", "encryption_key", "master_key",
			"session_key", "auth_key", "ssh_key", "account_key",
			"client_key", "api_keys", "private_keys", "secret_keys",
			"access_keys", "signing_keys", "encryption_keys",
			"session_keys", "auth_keys", "ssh_keys", "account_keys",
			"client_keys", "mfa_code", "verification_code",
			"pass_word", "auth_code",
			"login_code", "security_code", "verify_code",
			"card_number",
			// Wave 3B credential names.
			"code_verifier", "device_code", "user_code",
			"recovery_code", "recovery_codes", "backup_code",
			"backup_codes", "seed_phrase", "client_assertion",
			"saml_response", "magic_link", "reset_link",
			// Wave 13A credential *_key compounds and
			// auth/cookie names. Generic *_key is not
			// masked: public_key is content.
			"recovery_key", "recovery_keys", "decryption_key",
			"license_key", "licence_key", "consumer_key",
			"app_key", "application_key", "activation_key",
			"product_key", "shared_key", "webhook_key",
			"basic_auth", "proxy_auth", "digest_auth",
			"bearer_auth", "auth_header", "auth_value",
			"session_cookie", "otp_code", "cf_clearance",
			"confirmation_code", "gpg_key", "wallet_seed",
			"private_seed", "security_answer", "key_material",
			// Secret compounds with no trigger word
			// (2026-12-29b).
			"recovery_phrase", "backup_phrase", "master_seed",
			"recovery_seed", "mnemonic_seed",
			"backup_seed", "seed_words", "hmac_key", "aes_key",
			"pgp_key", "deploy_key",
			// 2026-12-29c kin.
			"reset_code", "factor_code", "private_exponent",
			"mnemonic_phrase", "pin_code", "set_cookie",
			// 2026-12-29d code/key compounds.
			"access_code", "activation_code", "unlock_code",
			"invite_code", "pairing_code", "totp_code",
			"authenticator_code", "derived_key", "root_key",
			"backup_key", "vault_key", "connection_string":
			return true
		}
		start = next
	}
	if compactHasSuffix(snake, "onetimecode") {
		return true
	}
	switch {
	case compactEqualsAny(snake,
		"apikey", "apikeys", "accesstoken", "refreshtoken", "authtoken",
		"idtoken", "privatekey", "secretkey", "clientsecret",
		"sessiontoken", "password", "passphrase", "onetimecode",
		"authcode", "securitycode", "cardnumber",
		"passcode", "codeverifier", "devicecode", "usercode",
		"recoverycode", "recoverycodes", "backupcode",
		"backupcodes", "seedphrase", "clientassertion",
		"samlresponse", "magiclink", "resetlink", "mnemonic",
		// Wave 13A: separator-less spellings of the
		// pair names above (accesskey, bearertoken, …),
		// which the segment checks cannot see.
		"accesskey", "signingkey", "encryptionkey",
		"masterkey", "sessionkey", "authkey", "sshkey",
		"accountkey", "clientkey", "bearertoken",
		"verificationcode", "sessioncookie", "otpcode",
		"recoverykey", "decryptionkey", "licensekey",
		"licencekey", "consumerkey", "appkey",
		"applicationkey", "activationkey", "productkey",
		"sharedkey", "webhookkey", "basicauth",
		"proxyauth", "authheader", "authvalue",
		"cfclearance", "awssecretaccesskey",
		"confirmationcode", "gpgkey", "walletseed",
		"recoveryphrase", "backupphrase", "masterseed",
		"recoveryseed", "mnemonicseed",
		"backupseed", "seedwords", "hmackey", "aeskey",
		"pgpkey", "deploykey",
		"privateseed", "securityanswer", "keymaterial",
		"resetcode", "twofactorcode", "privateexponent",
		"mnemonicphrase", "pincode", "setcookie",
		"accesscode", "activationcode", "unlockcode",
		"invitecode", "pairingcode", "totpcode",
		"authenticatorcode", "derivedkey", "rootkey",
		"backupkey", "vaultkey", "connectionstring",
		"secretaccesskey", "onetimepassword",
		"dbpass", "userpass", "loginpass", "ftppass",
		"smtppass", "adminpass", "rootpass", "mailpass"):
		return true
	}
	// Wave 13A: "pass" is a password abbreviation bare and
	// after a credential-ish prefix (db_pass, user_pass);
	// boarding_pass / passenger_name are content.
	if snake == "pass" {
		return true
	}
	if strings.HasSuffix(snake, "_pass") {
		prev := snake[:len(snake)-len("_pass")]
		if i := strings.LastIndexByte(prev, '_'); i >= 0 {
			prev = prev[i+1:]
		}
		switch prev {
		case "db", "database", "user", "login", "ftp",
			"smtp", "admin", "root", "mysql", "postgres",
			"redis", "mail", "account", "system":
			return true
		}
	}
	for start := 0; ; {
		end := len(snake)
		if sep := strings.IndexByte(snake[start:], '_'); sep >= 0 {
			end = start + sep
		}
		switch snake[start:end] {
		case "password", "passwords", "passwd", "passphrase",
			"pwd", "secret", "secrets", "authorization",
			"cookie", "cookies", "credential", "credentials",
			"token", "tokens", "bearer", "jwt", "otp", "totp",
			"cvv", "cvc", "signature", "pin", "passcode",
			"mnemonic", "assertion":
			return true
		}
		if end == len(snake) {
			break
		}
		start = end + 1
	}
	if snake == "remember_me" ||
		strings.HasSuffix(snake, "_remember_me") ||
		compactEquals(snake, "rememberme") {
		return true
	}
	return snake == "auth"
}

// isLongCodeValue reports a code/key/state field carrying a
// credential-length token value (wave 3B): an OAuth
// authorization code, an API key under the bare name "key",
// or CSRF state. Short values (code=200, key=US, state=open)
// and prose (spaces) are content; the length bound plus a
// token alphabet is the discriminator.
func isLongCodeValue(snake string, child any) bool {
	switch snake {
	case "code", "key", "state":
	default:
		return false
	}
	s, ok := child.(string)
	if !ok {
		return false
	}
	s = strings.TrimSpace(s)
	if len(s) < 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.IndexByte("._~+/=-", c) >= 0) {
			return false
		}
	}
	return true
}

// looksLikeJWT reports whether s is a JWT/JWE: three or more
// base64 segments whose header segment decodes to a JSON object
// with a non-empty string "alg". The header check keeps dotted
// non-tokens ("archive.tar.gz") out of the mask. Padded and
// standard-alphabet spellings are accepted (wave 63).
func looksLikeJWT(s string) bool {
	// Gate before Split (Lane F perf): this runs on every
	// string scalar, and Split allocates a slice even for
	// the overwhelmingly common no-dot value.
	if strings.Count(s, ".") < 2 {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 3 {
		return false
	}
	for i, part := range parts {
		if part == "" && i == len(parts)-1 {
			continue // unsigned token: empty signature
		}
		if !validJWTSegment(part) {
			return false
		}
	}
	header, ok := decodeJWTSegment(parts[0])
	if !ok {
		return false
	}
	var claims map[string]any
	if err := json.Unmarshal(header, &claims); err != nil {
		return false
	}
	alg, ok := claims["alg"].(string)
	return ok && alg != ""
}

func validJWTSegment(part string) bool {
	if part == "" {
		return false
	}
	for i := 0; i < len(part); i++ {
		c := part[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9', c == '-', c == '_',
			c == '+', c == '/', c == '=':
		default:
			return false
		}
	}
	return true
}

func decodeJWTSegment(part string) ([]byte, bool) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if decoded, err := enc.DecodeString(part); err == nil {
			return decoded, true
		}
	}
	// Missing padding: restore it and retry the padded forms.
	if rem := len(part) % 4; rem != 0 {
		padded := part + strings.Repeat("=", 4-rem)
		for _, enc := range []*base64.Encoding{
			base64.URLEncoding, base64.StdEncoding,
		} {
			if decoded, err := enc.DecodeString(padded); err == nil {
				return decoded, true
			}
		}
	}
	return nil, false
}

// validISOTime range-checks an ISO-shaped string so a lookalike
// ("9999-99-99T99:99:99Z") stays content.
func validISOTime(s string) bool {
	if len(s) < 16 {
		return false
	}
	num := func(i, n int) int {
		v, err := strconv.Atoi(s[i : i+n])
		if err != nil {
			return -1
		}
		return v
	}
	year, month, day := num(0, 4), num(5, 2), num(8, 2)
	hour, minute := num(11, 2), num(14, 2)
	if month < 1 || month > 12 || hour > 23 || minute > 59 {
		return false
	}
	daysInMonth := [...]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	maxDay := daysInMonth[month-1]
	if month == 2 && year%4 == 0 && (year%100 != 0 || year%400 == 0) {
		maxDay = 29
	}
	if day < 1 || day > maxDay {
		return false
	}
	if len(s) > 16 && s[16] == ':' {
		if second := num(17, 2); second > 60 {
			return false
		}
	}
	// A UTC offset must be a real offset too: "+99:99"
	// is a lookalike, not a timestamp (wave 14). The
	// bound is generous (real zones stay within ±14h);
	// it only rejects impossible spellings.
	for i := 16; i < len(s); i++ {
		if s[i] != '+' && s[i] != '-' {
			continue
		}
		off := strings.Replace(s[i+1:], ":", "", 1)
		if len(off) != 2 && len(off) != 4 {
			return false
		}
		hours, err := strconv.Atoi(off[:2])
		if err != nil || hours > 23 {
			return false
		}
		if len(off) == 4 {
			minutes, err := strconv.Atoi(off[2:])
			if err != nil || minutes > 59 {
				return false
			}
		}
		break
	}
	return true
}

// maskString applies value-shape masking to one string scalar.
// idKey suppresses every shape mask (identifiers are signal).
// Surrounding whitespace does not defeat a shape, and secrets
// embedded in a longer string (Bearer …, password=…, a JWT in
// prose) are masked in place; embedded UUID/hex/ISO shapes are
// not — in structured bodies those are signal.
func maskString(s string, idKey bool) string {
	return maskStringCtx(s, normCtx{id: idKey})
}

func maskStringCtx(s string, ctx normCtx) string {
	if ctx.id {
		// The identifier itself is signal and stays
		// verbatim — including a JWT-shaped ID — but a
		// secret explicitly embedded in it
		// ("password=…", a Bearer credential, URL
		// userinfo) is still masked so it cannot leak
		// into a diff excerpt (wave 14).
		if looksLikeJWT(strings.TrimSpace(s)) {
			return s
		}
		return maskEmbeddedSecretsKeepJWT(s)
	}
	if !ctx.noShape {
		trimmed := strings.TrimSpace(s)
		// Lane S perf: each shape regex is gated on a
		// necessary condition of its pattern (length and
		// fixed-position bytes), so an ordinary short
		// string ("post 1") pays no regex scans. The
		// regex still decides every candidate.
		switch {
		case looksLikeJWT(trimmed):
			return MaskJWT
		case len(trimmed) >= 16 && trimmed[4] == '-' &&
			isoTimeRe.MatchString(trimmed) && validISOTime(trimmed):
			return MaskTime
		case len(trimmed) >= 28 && len(trimmed) <= 31 &&
			trimmed[3] == ',' &&
			rfc1123Re.MatchString(trimmed) && validRFC1123(trimmed):
			return MaskTime
		case epochShaped(trimmed) &&
			epochRe.MatchString(trimmed) && plausibleEpoch(trimmed):
			return MaskEpoch
		case len(trimmed) >= 32 && longHexRe.MatchString(trimmed):
			return MaskHex
		case relativeLabelShape(trimmed):
			// Whole-value relative label ("5m ago",
			// 2026-12-26) at the text profile's
			// magnitude cap.
			return MaskElapsed
		}
	}
	return maskEmbeddedSecrets(s)
}

// validRFC1123 range-checks an HTTP-date-shaped string so a
// lookalike ("Sat, 99 Dec 2026 25:00:00 GMT") stays content.
func validRFC1123(s string) bool {
	_, err := time.Parse(time.RFC1123, s)
	return err == nil
}

// epochShaped is epochRe's necessary length/dot condition:
// 10/13/16/19 digits, or 10 digits, a dot, 1-9 digits.
func epochShaped(s string) bool {
	switch len(s) {
	case 10, 13, 16, 19:
		return s[0] >= '0' && s[0] <= '9'
	default:
		return len(s) >= 12 && len(s) <= 20 && s[10] == '.'
	}
}

// plausibleEpoch keeps the epoch mask honest: the digits must
// name a time between 2001 and 2100 (seconds, milliseconds,
// microseconds, nanoseconds, or fractional seconds).
func plausibleEpoch(s string) bool {
	intPart := s
	if i := strings.IndexByte(s, '.'); i >= 0 {
		intPart = s[:i]
	}
	n, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return false
	}
	switch len(intPart) {
	case 13:
		n /= 1000
	case 16:
		n /= 1000000
	case 19:
		n /= 1000000000
	}
	return n >= 978307200 && n <= 4102444800
}

// mapCanarySegments applies fn to the parts of s outside canary
// markers, preserving markers verbatim. Single pass: the old
// placeholder-and-Replace loop was quadratic in marker count
// and a literal placeholder in the body could collide.
func mapCanarySegments(s string, fn func(string) string) string {
	// Lane S perf: literal-prefix gate before the regex
	// scan of a whole body (every marker carries it).
	if !strings.Contains(s, "b0la-canary-") {
		return fn(s)
	}
	locs := canaryRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return fn(s)
	}
	var out strings.Builder
	out.Grow(len(s))
	last := 0
	for _, loc := range locs {
		out.WriteString(fn(s[last:loc[0]]))
		out.WriteString(s[loc[0]:loc[1]])
		last = loc[1]
	}
	out.WriteString(fn(s[last:]))
	return out.String()
}

// maskEmbeddedSegment masks secret material embedded in prose:
// HTML meta/hidden-input values, Authorization schemes, JWTs,
// Bearer/Basic credentials, URL userinfo, signed-URL epoch
// parameters, HTTP-dates and secret-named assignments
// (password=…, "api_key": "…"). keepJWT leaves a bare JWT
// shape alone (an identifier under an ID key); explicit
// credentials around one are still masked.
func maskEmbeddedSegment(s string) string {
	return maskEmbeddedSegmentKeep(s, false)
}

func maskEmbeddedSegmentKeep(s string, keepJWT bool) string {
	out := maskProviderTokens(s)
	// Wave 3B: PEM private-key blocks and XML secret
	// elements carry credentials with no assignment shape.
	if strings.Contains(out, "PRIVATE KEY") {
		out = pemPrivateKeyRe.ReplaceAllString(out, MaskSecret)
		out = pemPrivateKeyOpenRe.ReplaceAllString(out, MaskSecret)
	}
	if strings.Contains(out, "<") {
		out = maskXMLSecretElements(out)
		if containsFold(out, "captcha", true) ||
			containsFold(out, "turnstile", true) {
			out = captchaTextareaRe.ReplaceAllString(out, "${1}"+MaskSecret+"${2}")
		}
	}
	// HTML secret fields need a name= and a value=/content=
	// attribute; a password input needs type=+value= instead
	// (wave 3B). Skip the scans when neither shape is present.
	if len(out) <= prefilterMin ||
		(containsFold(out, "value", true) &&
			(containsFold(out, "name", true) ||
				containsFold(out, "content", true) ||
				containsFold(out, "password", true))) {
		out = htmlNameValueRe.ReplaceAllStringFunc(out, func(match string) string {
			groups := htmlNameValueRe.FindStringSubmatch(match)
			if groups == nil || groups[2] != groups[4] ||
				htmlSecretFieldRefused(match) {
				return match
			}
			return groups[1] + groups[2] + MaskSecret + groups[4]
		})
		out = htmlValueNameRe.ReplaceAllStringFunc(out, func(match string) string {
			groups := htmlValueNameRe.FindStringSubmatch(match)
			if groups == nil || groups[2] != groups[4] ||
				htmlSecretFieldRefused(match) {
				return match
			}
			return groups[1] + groups[2] + MaskSecret + groups[4] + groups[5]
		})
		out = htmlNameValueUnquotedRe.ReplaceAllStringFunc(out, func(match string) string {
			if htmlSecretFieldRefused(match) {
				return match
			}
			return htmlNameValueUnquotedRe.ReplaceAllString(match, "${1}"+MaskSecret)
		})
		out = htmlNameValueOpenRe.ReplaceAllStringFunc(out, func(match string) string {
			if htmlSecretFieldRefused(match) {
				return match
			}
			return htmlNameValueOpenRe.ReplaceAllString(match, "${1}"+MaskSecret)
		})
		// Password inputs, whatever the field name (wave 3B).
		out = htmlPasswordTypeFirstRe.ReplaceAllStringFunc(out, func(match string) string {
			groups := htmlPasswordTypeFirstRe.FindStringSubmatch(match)
			if groups == nil || groups[2] != groups[4] {
				return match
			}
			return groups[1] + groups[2] + MaskSecret + groups[4]
		})
		out = htmlPasswordValueFirstRe.ReplaceAllStringFunc(out, func(match string) string {
			groups := htmlPasswordValueFirstRe.FindStringSubmatch(match)
			if groups == nil || groups[2] != groups[4] {
				return match
			}
			return groups[1] + groups[2] + MaskSecret + groups[4] + groups[5]
		})
		out = htmlPasswordTypeFirstUnquotedRe.ReplaceAllString(out, "${1}"+MaskSecret)
		out = htmlPasswordValueFirstUnquotedRe.ReplaceAllString(out, "${1}"+MaskSecret+"${3}")
		out = htmlPasswordOpenRe.ReplaceAllString(out, "${1}"+MaskSecret)
	}
	out = replaceAtFoldCandidates(out, authHeaderAnchoredRe,
		[]string{"authorization"},
		func(match string, groups []int) string {
			return match[groups[2]:groups[3]] + " " + MaskSecret
		})
	// Wave 3B: a custom Authorization scheme's credential.
	// Parameter schemes keep their own passes below; a
	// credential containing "=" is a parameter, not a bare
	// credential token.
	out = replaceAtFoldCandidates(out, authGenericAnchoredRe,
		[]string{"authorization"},
		func(match string, groups []int) string {
			scheme := match[groups[4]:groups[5]]
			credential := match[groups[6]:groups[7]]
			switch strings.ToLower(scheme) {
			case "digest", "hawk", "aws4-hmac-sha256":
				return match
			}
			if credential == MaskSecret || len(credential) < 8 ||
				strings.Contains(credential, "=") {
				return match
			}
			return match[groups[2]:groups[3]] + scheme + " " + MaskSecret
		})
	// containsFold(..., false) replicates the historical
	// Contains(ToLower(out), ...) gate without allocating a
	// lowercased copy of a large body.
	if containsFold(out, "digest", false) {
		out = digestResponseRe.ReplaceAllString(out, "${1}"+MaskSecret)
	}
	if containsFold(out, "hawk", false) {
		out = hawkMacRe.ReplaceAllString(out, "${1}"+MaskSecret)
	}
	if !keepJWT && strings.Contains(out, "eyJ") {
		out = textJWTRe.ReplaceAllString(out, MaskJWT)
	}
	out = replaceAtFoldCandidates(out, bearerAnchoredRe,
		[]string{"bearer", "basic"},
		func(match string, groups []int) string {
			return match[groups[2]:groups[3]] + " " + MaskSecret
		})
	// Userinfo needs an @ and a // before it.
	if len(out) <= prefilterMin ||
		(strings.IndexByte(out, '@') >= 0 &&
			strings.Contains(out, "//")) {
		out = userinfoRe.ReplaceAllString(out, "://"+MaskSecret+"@")
		out = userinfoRelRe.ReplaceAllString(out, "${1}//"+MaskSecret+"@")
	}
	// expires/expiry both start with the exp candidate.
	out = replaceAtFoldCandidates(out, epochParamAnchoredRe,
		[]string{"exp", "iat", "nbf"},
		func(match string, groups []int) string {
			return match[groups[2]:groups[3]] + MaskEpoch
		})
	out = replaceAtFoldCandidates(out, isoParamAnchoredRe,
		[]string{"expires", "expiry"},
		func(match string, groups []int) string {
			if !validISOTime(match[groups[4]:groups[5]]) {
				return match
			}
			return match[groups[2]:groups[3]] + MaskTime
		})
	out = maskTextRFC1123(out)
	if mayContainFold(out, "cookie") {
		out = cookieQuotedRe.ReplaceAllString(out, "${1}"+MaskSecret)
		out = cookieBareRe.ReplaceAllString(out, "${1}"+MaskSecret+"${3}")
	}
	if strings.Contains(out, "=") {
		out = replaceLongCodeQuery(out)
	}
	out = replaceSecretKey(out)
	return out
}

// maskXMLSecretElements masks the text of secret-named XML
// elements (wave 3B). The closing tag must repeat the
// opening name; an empty element is a state and stays, and
// a canary marker inside is preserved as the marker alone.
// xmlSecretNames is every spelling an xmlSecretElementRe
// element-name alternative can take, derived from the
// pattern at init like secretNames. Nil if the pattern
// gains a construct the expansion does not understand, in
// which case maskXMLSecretElements keeps the whole-body
// regex scan.
var xmlSecretNames = buildXMLSecretNameSet()

func buildXMLSecretNameSet() map[string]bool {
	pat := xmlSecretElementRe.String()
	const marker = `(?:[a-z0-9_.-]+:)?(?:`
	i := strings.Index(pat, marker)
	if i < 0 {
		return nil
	}
	rest := pat[i+len(marker):]
	j := strings.Index(rest, `)[0-9]*)(\s`)
	if j < 0 {
		j = strings.Index(rest, `))(\s`)
	}
	if j < 0 {
		return nil
	}
	return expandNameAlternatives(
		strings.Split(rest[:j], "|"))
}

var xmlSecretElementAnchoredRe = regexp.MustCompile(
	"^" + xmlSecretElementRe.String())

func maskXMLSecretElements(s string) string {
	if xmlSecretNames == nil {
		return xmlSecretElementRe.ReplaceAllStringFunc(s,
			func(match string) string {
				return xmlSecretReplacement(match,
					xmlSecretElementRe.FindStringSubmatch(match))
			})
	}
	// Lane S perf (2026-12-25): candidate-window form.
	// Every match starts with '<' plus an element name
	// whose local part (after an optional ns: prefix)
	// folds to an xmlSecretNames spelling, so the anchored
	// regex is attempted only at those '<' positions
	// instead of scanning the whole body (that scan was
	// ~32% of DiffText500K CPU once the secret-key pass
	// was optimised). A name carrying non-ASCII bytes is
	// always attempted (ſ/K fold variants). Candidates
	// ascend and starts inside a consumed match are
	// skipped, exactly ReplaceAllStringFunc's sequence;
	// the builder starts only on an actual change.
	var out strings.Builder
	pos := 0
	written := 0
	changed := false
	var buf [64]byte
	for from := 0; ; {
		i := strings.IndexByte(s[from:], '<')
		if i < 0 {
			break
		}
		p := from + i
		from = p + 1
		if p < pos {
			continue
		}
		// Element-name run after '<'.
		j := p + 1
		nonASCII := false
		for j < len(s) {
			c := s[j]
			if c >= 0x80 {
				nonASCII = true
				j++
				continue
			}
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '_' ||
				c == '-' || c == '.' || c == ':') {
				break
			}
			j++
		}
		if j == p+1 {
			continue
		}
		compound := false
		if !nonASCII {
			name := s[p+1 : j]
			if k := strings.IndexByte(name, ':'); k >= 0 {
				if k == 0 {
					continue
				}
				name = name[k+1:]
				if strings.IndexByte(name, ':') >= 0 {
					continue
				}
			}
			if len(name) > len(buf) {
				continue
			}
			lower, ok := foldLowerName(name, buf[:0])
			// A digit-suffixed element name
			// (<password1>) is the same secret element
			// (2026-12-29).
			trimmed := lower
			for len(trimmed) > 0 && trimmed[len(trimmed)-1] >= '0' &&
				trimmed[len(trimmed)-1] <= '9' {
				trimmed = trimmed[:len(trimmed)-1]
			}
			if !ok {
				continue
			}
			if !xmlSecretNames[string(trimmed)] {
				// Compound secret names
				// (<masterPassword>, <otpSecret>,
				// <passwordResetToken>) are masked
				// as JSON fields by segment, so the
				// same name as an XML element must
				// not republish the credential
				// (2026-12-30). Metadata compounds
				// (<secretQuestion>, <tokenType>)
				// stay content via isSecretSnake.
				if !xmlCompoundSecretName(name, string(lower)) {
					continue
				}
				compound = true
			}
		}
		var match string
		var groups []string
		if compound {
			end, g, ok := parseCompoundXMLElement(s, p, j)
			if !ok {
				continue
			}
			match, groups = s[p:end], g
		} else {
			loc := xmlSecretElementAnchoredRe.FindStringSubmatchIndex(s[p:])
			if loc == nil {
				continue
			}
			match = s[p : p+loc[1]]
			groups = make([]string, 5)
			for g := 0; g < 5; g++ {
				if loc[2*g] >= 0 {
					groups[g] = match[loc[2*g]:loc[2*g+1]]
				}
			}
		}
		if replacement := xmlSecretReplacement(match, groups); replacement != match {
			if !changed {
				out.Grow(len(s))
				changed = true
			}
			out.WriteString(s[written:p])
			out.WriteString(replacement)
			written = p + len(match)
		}
		pos = p + len(match)
	}
	if !changed {
		return s
	}
	out.WriteString(s[written:])
	return out.String()
}

// xmlCompoundSecretName reports whether an element name
// outside the exact xmlSecretNames list is still a secret
// compound by the JSON field rule (2026-12-30). The
// substring prefilter keeps snakeKey off ordinary tags.
func xmlCompoundSecretName(name, lower string) bool {
	for _, trigger := range []string{
		"password", "passwd", "passphrase", "passcode",
		"secret", "token", "credential", "private",
		"mnemonic", "seed", "otp", "totp", "pin", "cvv",
		"cvc", "signature", "bearer", "jwt", "cookie",
		"authorization", "assertion", "key", "code",
		"pwd", "auth", "link", "salt", "hash",
	} {
		if strings.Contains(lower, trigger) {
			return isSecretSnake(snakeKey(name))
		}
	}
	return false
}

// parseCompoundXMLElement parses <name attrs>inner</name>
// at s[p] (name ends at nameEnd) for a compound secret
// element the exact-name regex cannot spell. Leaf text
// or CDATA only, closing name must repeat the opening
// name — the same shape xmlSecretElementRe accepts.
func parseCompoundXMLElement(s string, p, nameEnd int) (int, []string, bool) {
	gt := strings.IndexByte(s[nameEnd:], '>')
	if gt < 0 {
		return 0, nil, false
	}
	gt += nameEnd
	attrs := s[nameEnd:gt]
	if strings.HasSuffix(strings.TrimSpace(attrs), "/") {
		return 0, nil, false // self-closing: no text
	}
	innerStart := gt + 1
	close := strings.Index(s[innerStart:], "</")
	if close < 0 {
		return 0, nil, false
	}
	close += innerStart
	inner := s[innerStart:close]
	if strings.Contains(inner, "<") &&
		!(strings.HasPrefix(inner, "<![CDATA[") &&
			strings.HasSuffix(inner, "]]>")) {
		return 0, nil, false
	}
	rest := s[close+2:]
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		return 0, nil, false
	}
	closing := strings.TrimSpace(rest[:end])
	fullName := s[p+1 : nameEnd]
	if !strings.EqualFold(closing, fullName) {
		return 0, nil, false
	}
	matchEnd := close + 2 + end + 1
	return matchEnd, []string{
		s[p:matchEnd], fullName, attrs, inner, closing,
	}, true
}

// xmlSecretReplacement is the original xmlSecretElementRe
// callback: mask the element text unless the closing name
// differs, the text is empty/already masked, or it carries
// a canary marker (preserved as the marker alone).
func xmlSecretReplacement(match string, groups []string) string {
	if groups == nil || !strings.EqualFold(groups[1], groups[4]) {
		return match
	}
	inner := groups[3]
	if strings.TrimSpace(inner) == "" || inner == MaskSecret {
		return match
	}
	replacement := MaskSecret
	if markers := canaryRe.FindAllString(inner, -1); len(markers) > 0 {
		replacement = strings.Join(markers, " ")
	}
	return "<" + groups[1] + groups[2] + ">" + replacement +
		"</" + groups[1] + ">"
}

// mayContainSecretMarkup gates the embedded pass for strings
// carrying markup/PEM shapes with no assignment separator
// ("<password>…</password>", a PEM block).
func mayContainSecretMarkup(s string) bool {
	if strings.Contains(s, "PRIVATE KEY") {
		return true
	}
	if !strings.Contains(s, "<") {
		return false
	}
	for _, needle := range []string{
		"password", "passwd", "passcode", "token", "secret",
		"session", "csrf", "nonce", "otp", "pin", "assertion",
		"mnemonic", "credential", "authorization", "api",
		"input", "magic", "seed",
		// Wave 13A element names with no assignment
		// separator to trigger the embedded pass.
		"key", "auth", "pass", "license", "licence",
		"recovery", "clearance", "webhook", "consumer",
		"decryption",
	} {
		if containsFold(s, needle, true) {
			return true
		}
	}
	return false
}

// mayContainBearer gates bearerRe on a necessary
// substring (Lane F perf): the regex is case-insensitive
// over Bearer|Basic, so without either word under ASCII
// folding (containsFold's specials cover the fold
// variants RE2 (?i) admits, e.g. ſ for s) it cannot
// match, and the scan of every plain string scalar is
// skipped.
func mayContainBearer(s string) bool {
	return (containsFold(s, "bearer", true) ||
		containsFold(s, "basic", true)) && bearerRe.MatchString(s)
}

func maskEmbeddedSecrets(s string) string {
	// Cheap trigger check: embedded secrets need a JWT, an
	// assignment separator, userinfo, a scheme word, or
	// secret markup (wave 3B).
	if !strings.ContainsAny(s, "=:") && !strings.Contains(s, "eyJ") &&
		!mayContainProviderToken(s) && !mayContainSecretMarkup(s) &&
		!mayContainBearer(s) {
		return s
	}
	return mapCanarySegments(s, maskEmbeddedSegment)
}

// maskEmbeddedSecretsKeepJWT is maskEmbeddedSecrets for ID
// values: explicit embedded secrets mask, a JWT shape does
// not (it is the identifier).
func maskEmbeddedSecretsKeepJWT(s string) string {
	if !strings.ContainsAny(s, "=:") && !mayContainProviderToken(s) &&
		!mayContainSecretMarkup(s) && !mayContainBearer(s) {
		return s
	}
	return mapCanarySegments(s, func(segment string) string {
		return maskEmbeddedSegmentKeep(segment, true)
	})
}

// normalizeText masks the recognisable shapes inside a non-JSON
// body. JWT/secrets first, then UUIDs, timestamps, long hex.
// Canary markers are preserved verbatim (they are signal, and
// differ output is internal comparison, not a report).
func normalizeText(body string) string {
	return mapCanarySegments(body, func(segment string) string {
		out := maskEmbeddedSegment(segment)
		out = maskTextUUIDs(out)
		out = maskTextISOTimes(out)
		out = maskLongHexRuns(out)
		return out
	})
}

// maskedKeyName replaces a secret-shaped object key (long hex,
// JWT, secret assignment) with a deterministic hash placeholder:
// the key value never lands in normalised output or a diff path,
// while distinct keys stay distinct. Literal keys that merely
// look like a placeholder are escaped so the renaming cannot
// merge two different keys.
// secretShapedKey reports whether an object key itself carries
// secret material: a long hex/JWT value, an embedded JWT, a
// secret assignment, an Authorization/Bearer credential, URL
// userinfo or an HTML secret field. A bare field name
// ("password", "token_type") is not secret-shaped.
func secretShapedKey(key string) bool {
	// Wave 4C: every regex below is gated on a substring
	// any match must contain. This runs per object key;
	// ungated, nine regex scans per ordinary field name
	// ("id", "title") were ~20% of NormalizeBody CPU.
	// Each gate is a necessary condition of its pattern,
	// so the outcome is unchanged.
	//
	// Lane S perf (2026-12-25): the gate bytes are
	// collected in one pass instead of ~10 separate
	// Contains/containsFold scans of the key. A fold
	// needle can only match where its first letter occurs
	// in ASCII lower/upper (foldIndex's candidate rule),
	// so hasB/hasA/hasN are necessary conditions for the
	// bearer/basic, authorization and name fold scans.
	var hasDot, hasEq, hasColon, hasAt, hasLt, hasQ,
		hasAmp, hasB, hasA, hasN, hasE, hasP bool
	for i := 0; i < len(key); i++ {
		switch key[i] {
		case '.':
			hasDot = true
		case '=':
			hasEq = true
		case ':':
			hasColon = true
		case '@':
			hasAt = true
		case '<':
			hasLt = true
		case '?':
			hasQ = true
		case '&':
			hasAmp = true
		case 'b', 'B':
			hasB = true
		case 'a', 'A':
			hasA = true
		case 'n', 'N':
			hasN = true
		case 'e':
			hasE = true
		case 'P':
			hasP = true
		}
	}
	trimmed := strings.TrimSpace(key)
	return (len(trimmed) >= 32 && longHexRe.MatchString(trimmed)) ||
		(mayContainProviderToken(key) && providerTokenRe.MatchString(key)) ||
		(hasDot && looksLikeJWT(trimmed)) ||
		(hasE && strings.Contains(key, "eyJ") && textJWTRe.MatchString(key)) ||
		((hasEq || hasColon) && secretKeyRe.MatchString(key)) ||
		(hasB && (containsFold(key, "bearer", true) ||
			containsFold(key, "basic", true)) &&
			bearerRe.MatchString(key)) ||
		(hasA && containsFold(key, "authorization", true) &&
			(authHeaderRe.MatchString(key) ||
				authGenericRe.MatchString(key))) ||
		(hasP && strings.Contains(key, "PRIVATE KEY") &&
			(pemPrivateKeyRe.MatchString(key) ||
				pemPrivateKeyOpenRe.MatchString(key))) ||
		(hasLt && xmlSecretElementRe.MatchString(key)) ||
		((hasQ || hasAmp) && hasEq &&
			longCodeQueryRe.MatchString(key)) ||
		(hasAt &&
			(userinfoRe.MatchString(key) ||
				userinfoRelRe.MatchString(key))) ||
		(hasEq && hasN &&
			containsFold(key, "name", true) &&
			(htmlNameValueRe.MatchString(key) ||
				htmlValueNameRe.MatchString(key)))
}

func maskedKeyName(key string) string {
	if secretShapedKey(key) {
		return hashKeyName(key)
	}
	if strings.HasPrefix(key, "<masked-key:") {
		return "<masked-key:literal:" + key + ">"
	}
	return key
}

func hashKeyName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "<masked-key:" + hex.EncodeToString(sum[:8]) + ">"
}

// maskedKeyNameCtx additionally masks a key inside a
// session/secret container when the key itself carries
// identity/secret material (a credentials map keyed by
// email, a token-shaped key): short labels (prod, dev,
// role) stay, so structure is preserved, and a canary
// marker key stays verbatim as proof material.
func maskedKeyNameCtx(key string, ctx normCtx) string {
	if ctx.mask != "" && !canaryRe.MatchString(key) &&
		(strings.Contains(key, "@") || tokenShapedKey(key)) {
		return hashKeyName(key)
	}
	return maskedKeyName(key)
}

func tokenShapedKey(key string) bool {
	if len(key) < 32 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' ||
			c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

// normCtx is the masking context inherited through containers:
// id preserves scalar leaves verbatim, noShape suppresses only
// whole-value shape masking (embedded secrets still mask), and
// mask replaces scalar leaves with the given placeholder.
type normCtx struct {
	id      bool
	noShape bool
	mask    string
	// arrayItemsMask: the array sits directly under a plural
	// credential-collection field (tokens, api_keys, …), so
	// its scalar elements are credentials by position and
	// mask whole (wave 63), unlike an unlabelled element of
	// a singular session/secret container (Lane Q guard).
	arrayItemsMask bool
	// inArray: this value is an element of an array, so an
	// object here is a record in a list, not the fetched
	// object itself (2026-12-26 transaction timestamps).
	inArray bool
	// keySnake is the enclosing field name, for guards
	// that depend on what the field names (2026-12-26:
	// a version string is not a number).
	keySnake string
}

// maxNormalizeDepth aligns with jsonx's parse cap, so a
// normalised tree always stays renderable by jsonx.Canonical.
const maxNormalizeDepth = 1000

// NormalizeValue masks one parsed JSON value (as produced by
// jsonx.Parse; plain map[string]any trees are accepted too)
// and returns the masked tree. Inputs are never mutated.
func NormalizeValue(value any) any {
	return normalize(value, normCtx{}, 0)
}

func normalize(value any, ctx normCtx, depth int) any {
	if depth > maxNormalizeDepth {
		return maskDeep
	}
	switch v := value.(type) {
	case *jsonx.Object:
		if v == nil {
			return nil
		}
		out := &jsonx.Object{
			Keys:   make([]string, 0, len(v.Keys)),
			Values: make(map[string]any, len(v.Keys)),
		}
		// Duplicate tracking without a map allocation for
		// the common small object (Lane F perf: this ran
		// per object in a large body); a linear scan of
		// the keys emitted so far is cheaper below the
		// threshold and identical in outcome.
		var seen map[string]bool
		if len(v.Keys) > 8 {
			seen = make(map[string]bool, len(v.Keys))
		}
		recordTime := ctx.inArray && ctx.mask == "" &&
			hasMoneySibling(v.Keys)
		for _, key := range v.Keys {
			outKey := maskedKeyNameCtx(key, ctx)
			if seen != nil {
				if seen[outKey] {
					continue // duplicate Keys: emitted once
				}
				seen[outKey] = true
			} else if containsString(out.Keys, outKey) {
				continue
			}
			out.Keys = append(out.Keys, outKey)
			if recordTime && isRecordTimeKey(key) {
				out.Values[outKey] = normalize(v.Values[key],
					normCtx{noShape: true}, depth+1)
				continue
			}
			out.Values[outKey] = normalizeContainerField(key, v.Values[key], ctx, depth)
		}
		return out
	case map[string]any:
		if v == nil {
			return nil
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := &jsonx.Object{
			Keys:   make([]string, 0, len(v)),
			Values: make(map[string]any, len(v)),
		}
		recordTime := ctx.inArray && ctx.mask == "" &&
			hasMoneySibling(keys)
		for _, key := range keys {
			outKey := maskedKeyNameCtx(key, ctx)
			if _, dup := out.Values[outKey]; dup {
				// Two distinct keys masked to one name
				// (Lane F): emit it once, as the
				// *jsonx.Object branch does, instead of
				// a Keys slice naming it twice over one
				// Values entry. Sorted order makes the
				// survivor deterministic.
				continue
			}
			out.Keys = append(out.Keys, outKey)
			if recordTime && isRecordTimeKey(key) {
				out.Values[outKey] = normalize(v[key],
					normCtx{noShape: true}, depth+1)
				continue
			}
			out.Values[outKey] = normalizeContainerField(key, v[key], ctx, depth)
		}
		return out
	case []any:
		out := make([]any, len(v))
		itemCtx := ctx
		itemCtx.inArray = true
		for i, item := range v {
			if ctx.mask != "" && ctx.arrayItemsMask {
				out[i] = normalize(item, itemCtx, depth+1)
				continue
			}
			if ctx.mask != "" {
				// An unlabelled element of a session/secret
				// array is not trusted as a credential by
				// position alone (Lane Q): containers
				// recurse under the guard, scalars render
				// hashed-distinct (canary excepted).
				out[i] = normalizeGuardedValue(item, ctx, depth+1)
				continue
			}
			out[i] = normalize(item, itemCtx, depth+1)
		}
		return out
	case string:
		if strings.TrimSpace(v) == "" {
			return v // empty/blank is a state, not a rotating value
		}
		if ctx.mask != "" {
			return maskedScalar(v, ctx.mask)
		}
		// Spelling canonicalisation (2026-12-26):
		// stringly-typed scalars, UUID/email-domain case,
		// XML entities and NFD spelling merge with the
		// same value spelled the other way. A canonical
		// string still goes through masking, so an
		// entity-encoded secret assignment masks.
		if canonical, ok := canonicalScalarValue(v, ctx.id, ctx.keySnake); ok {
			if s, isString := canonical.(string); isString {
				return maskStringCtx(s, ctx)
			}
			return canonical
		}
		return maskStringCtx(v, ctx)
	case json.Number:
		if ctx.mask != "" {
			return ctx.mask
		}
		return normalizeNumber(v)
	case float64, float32, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64:
		if ctx.mask != "" {
			return ctx.mask
		}
		return value
	default:
		// bool and nil are states: preserved under every key.
		return value
	}
}

// maskedScalar replaces a string under a session/secret key,
// preserving any canary markers it carries (and nothing else).
func maskedScalar(s, placeholder string) string {
	// Substring gate before the regex (Lane F perf):
	// every canary marker carries the literal prefix.
	if strings.Contains(s, "b0la-canary-") {
		if markers := canaryRe.FindAllString(s, -1); len(markers) > 0 {
			return strings.Join(markers, " ")
		}
	}
	return placeholder
}

// normalizeContainerField is normalizeField plus the
// session/secret container guard (2026-12-24, Lane Q): a
// container under a session/secret label used to mask every
// scalar leaf inside it, so {"session":{"user":"alice"}}
// compared equal to the bob body and a private note
// smuggled inside credentials vanished. Inside such a
// container only known credential fields (value, id, nonce,
// expiry, …) and fields that classify as session/secret/
// volatile on their own name mask to the placeholder. Any
// other scalar — identity, scope, note, balance, anything
// unrecognised — renders hashed-distinct: distinct values
// stay different, but the value itself never echoes, since
// an unrecognised field inside credentials may itself be
// secret material. Containers recurse under the same guard,
// canary markers stay verbatim as proof material, and
// null/bool/empty states are preserved. This only ever
// turns equalities into differences; a scalar directly
// under a session/secret key still masks whole, as before.
func normalizeContainerField(key string, child any, ctx normCtx, depth int) any {
	if ctx.mask == "" {
		return normalizeField(key, child, ctx, depth)
	}
	switch child.(type) {
	case *jsonx.Object, map[string]any, []any:
		return normalizeField(key, child, ctx, depth)
	}
	if isKnownCredentialField(key) || fieldClassMasks(key, child) ||
		strings.Contains(key, "@") || tokenShapedKey(key) ||
		secretShapedKey(key) {
		// A value keyed by an identity/secret-shaped key
		// (a credentials map keyed by email, wave 44) is
		// the credential for that key and masks whole;
		// the key itself is already hash-rendered, so a
		// different account still differs.
		return normalizeField(key, child, ctx, depth)
	}
	return normalizeGuardedValue(child, ctx, depth+1)
}

// normalizeGuardedValue renders one untrusted scalar inside
// a session/secret container: state preserved, canary
// verbatim, anything else hashed-distinct.
func normalizeGuardedValue(value any, ctx normCtx, depth int) any {
	switch v := value.(type) {
	case *jsonx.Object, map[string]any, []any:
		return normalize(value, ctx, depth)
	case string:
		if strings.TrimSpace(v) == "" {
			return v
		}
		if strings.Contains(v, "b0la-canary-") &&
			canaryRe.MatchString(v) {
			return maskedScalar(v, ctx.mask)
		}
		if shaped := maskStringCtx(v, normCtx{}); shaped != v &&
			strings.HasPrefix(shaped, "<") &&
			strings.HasSuffix(shaped, ">") &&
			!strings.Contains(shaped, " ") {
			// A whole-value shape mask (JWT, long hex,
			// timestamp, epoch) is a rotating credential/
			// bookkeeping value wherever it sits, even
			// under an unrecognised field inside auth
			// ({"auth":{"hint":<jwt>}} rotation, wave 44
			// hardening). Prose with an embedded secret
			// does not take this branch and hash-renders.
			return shaped
		}
		return hashMaskedValue("s:" + v)
	case json.Number:
		return hashMaskedValue("n:" + normalizeNumber(v).String())
	case nil, bool:
		return value
	default:
		raw, err := json.Marshal(value)
		if err != nil {
			return ctx.mask
		}
		return hashMaskedValue("n:" + string(raw))
	}
}

// hashMaskedValue renders a distinct-per-value placeholder
// that echoes nothing, mirroring hashKeyName.
func hashMaskedValue(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return "<masked-value:" + hex.EncodeToString(sum[:8]) + ">"
}

// isKnownCredentialField reports whether a field name inside
// a session/secret container names the credential value or
// its rotation bookkeeping. Identity/entitlement fields
// (user, username, email, owner, role, scope, …) and
// metadata (token_type, issuer, …) are deliberately absent:
// they hash-distinct under the guard, so the same value
// still compares equal and a different one differs.
func isKnownCredentialField(key string) bool {
	switch snakeKey(key) {
	case "value", "val", "id", "uuid", "guid", "sid",
		"nonce", "jti", "exp", "iat", "nbf",
		"expires_in", "ttl":
		return true
	}
	return false
}

// fieldClassMasks reports whether a field masks on its own
// name under normalizeField's precedence, whatever container
// it sits in. ID-shaped and content-shape names do not:
// inside credentials they are identity/integrity signal.
func fieldClassMasks(key string, child any) bool {
	snake := snakeKey(key)
	return isSessionCredentialSnake(snake) ||
		isVolatileSnake(snake) && volatileValueMasks(child) ||
		isSessionFieldGated(key, snake) && !isMetadataSnake(snake) ||
		isSecretSnake(snake) ||
		isLongCodeValue(snake, child)
}

// isSessionFieldGated is sessionvalues.IsSessionField with
// a necessary-condition gate (Lane S perf, 2026-12-25):
// that call regex-normalises the name per field and was
// ~12% of the JSON Diff profile. IsSessionField can only
// hold when the normalised name (lowercase, non-alphanumerics
// stripped, lookalike/fullwidth folded) contains csrf,
// xsrf, nonce, token, viewstate, eventvalidation or
// formkey — every marker and exact name it knows contains
// one of those. For an ASCII key the compact snake name is
// exactly that normalised form, so the gate checks the
// substrings there without allocating; a key with any
// non-ASCII byte (lookalike/fullwidth/zero-width spellings
// snakeKey and normaliseName fold differently) always
// falls through to the real call.
func isSessionFieldGated(key, snake string) bool {
	for i := 0; i < len(key); i++ {
		if key[i] >= 0x80 {
			return sessionvalues.IsSessionField(key)
		}
	}
	for _, needle := range []string{
		"csrf", "xsrf", "nonce", "token", "viewstate",
		"eventvalidation", "formkey",
	} {
		if compactContains(snake, needle) {
			return sessionvalues.IsSessionField(key)
		}
	}
	return false
}

// compactContains reports whether compactKey(snake)
// contains needle, without allocating. needle must contain
// no underscore.
func compactContains(snake, needle string) bool {
	for start := 0; start < len(snake); start++ {
		if snake[start] == '_' {
			continue
		}
		i, j := start, 0
		for i < len(snake) && j < len(needle) {
			if snake[i] == '_' {
				i++
				continue
			}
			if snake[i] != needle[j] {
				break
			}
			i++
			j++
		}
		if j == len(needle) {
			return true
		}
	}
	return false
}

// normalizeField classifies one object field and normalises its
// value. Precedence: session credential > ID-shaped (signal) >
// volatile > session > secret > content-shape > inherited
// context. Session/secret metadata (csrf_token_type,
// nonce_length) is content, not a rotating value.
func normalizeField(key string, child any, ctx normCtx, depth int) any {
	snake := snakeKey(key)
	ctx.keySnake = snake
	switch {
	case isSessionCredentialSnake(snake):
		return normalize(child, normCtx{mask: MaskSecret, keySnake: snake}, depth+1)
	case isIDSnake(snake):
		if ctx.mask != "" {
			// A container under an id-shaped field inside
			// credentials recurses under the session/secret
			// guard; a scalar id there never reaches this
			// branch — normalizeContainerField hash-renders
			// it as identity signal (Lane Q), except the
			// bare id/uuid/guid credential fields.
			return normalize(child, ctx, depth+1)
		}
		return normalize(child, normCtx{id: true, keySnake: snake}, depth+1)
	case isVolatileSnake(snake):
		if isMaskableScalar(child) && volatileValueMasks(child) {
			placeholder := MaskVolatile
			if ctx.mask != "" {
				placeholder = ctx.mask
			}
			if s, ok := child.(string); ok {
				return maskedScalar(s, placeholder)
			}
			return placeholder
		}
		// Container/null/bool/empty: structure and state are
		// content; recurse with the inherited context.
		return normalize(child, ctx, depth+1)
	case isSessionFieldGated(key, snake) && !isMetadataSnake(snake):
		return normalize(child, normCtx{
			mask:           MaskSession,
			arrayItemsMask: pluralCredentialArray(snake, child),
			keySnake:       snake,
		}, depth+1)
	case isSecretSnake(snake), isLongCodeValue(snake, child):
		return normalize(child, normCtx{
			mask:           MaskSecret,
			arrayItemsMask: pluralCredentialArray(snake, child),
			keySnake:       snake,
		}, depth+1)
	case isContentShapeSnake(snake):
		if ctx.mask != "" {
			return normalize(child, ctx, depth+1)
		}
		return normalize(child, normCtx{noShape: true, keySnake: snake}, depth+1)
	default:
		return normalize(child, ctx, depth+1)
	}
}

// pluralCredentialArray reports whether child is an array
// directly under a plural credential-collection field
// (tokens, api_keys, credentials, cookies, …): its scalar
// elements are credentials by position. A singular label
// (session, auth, csrf_token) gives its array elements no
// such trust under the Lane Q guard.
func pluralCredentialArray(snake string, child any) bool {
	if _, ok := child.([]any); !ok {
		return false
	}
	return strings.HasSuffix(snake, "s")
}

// isMaskableScalar reports whether a value is a rotating scalar
// (non-empty string or number) rather than a state or structure.
func isMaskableScalar(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case json.Number, float64, float32, int, int8, int16,
		int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	default:
		return false
	}
}

// normalizeNumber renders a JSON number by value, exactly:
// 1.0, 1 and 1e2 are the same number, -0 is 0, and no float
// rounding ever merges distinct integers. Plain notation is
// used for ordinary magnitudes, scientific beyond them, so a
// hostile exponent (1e1000000) stays a short string.
func normalizeNumber(n json.Number) json.Number {
	// Lane S perf: a canonical plain integer ("42", "-7",
	// "0") is its own normal form — the general path below
	// rebuilds it through a strings.Builder per number.
	if isCanonicalInt(n.String()) {
		return n
	}
	s := strings.TrimSpace(n.String())
	negative := false
	if strings.HasPrefix(s, "-") {
		negative, s = true, s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	exponent := 0
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		expText := s[i+1:]
		s = s[:i]
		if len(expText) > 9 {
			return n // absurd exponent: keep the literal
		}
		parsed, err := strconv.Atoi(expText)
		if err != nil {
			return n
		}
		exponent = parsed
	}
	intPart, fracPart := s, ""
	if i := strings.IndexByte(s, '.'); i >= 0 {
		intPart, fracPart = s[:i], s[i+1:]
	}
	digits := intPart + fracPart
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return n // not a plain decimal literal: keep it
		}
	}
	if digits == "" {
		return n
	}
	// value = digits * 10^power
	power := exponent - len(fracPart)
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return json.Number("0")
	}
	trimmed := strings.TrimRight(digits, "0")
	power += len(digits) - len(trimmed)
	digits = trimmed
	// Scientific exponent: value = d.ddd * 10^e.
	e := power + len(digits) - 1
	var out strings.Builder
	if negative {
		out.WriteByte('-')
	}
	switch {
	case e >= -6 && e <= 20:
		switch {
		case e >= len(digits)-1:
			out.WriteString(digits)
			out.WriteString(strings.Repeat("0", e-(len(digits)-1)))
		case e >= 0:
			out.WriteString(digits[:e+1])
			out.WriteByte('.')
			out.WriteString(digits[e+1:])
		default:
			out.WriteString("0.")
			out.WriteString(strings.Repeat("0", -e-1))
			out.WriteString(digits)
		}
	default:
		out.WriteByte(digits[0])
		if len(digits) > 1 {
			out.WriteByte('.')
			out.WriteString(digits[1:])
		}
		out.WriteByte('e')
		out.WriteString(strconv.Itoa(e))
	}
	return json.Number(out.String())
}

// isCanonicalInt reports whether s is already the plain
// notation normalizeNumber would emit for its value: an
// optional '-', digits, no leading zero unless the value
// is exactly "0" (so "-0" and "007" take the general path),
// and at most 21 digits (beyond that the general path
// switches to scientific notation).
func isCanonicalInt(s string) bool {
	if s == "" || len(s) > 22 {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	if len(s)-i > 21 {
		return false
	}
	if s[i] == '0' {
		return len(s) == i+1 && i == 0
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// decodeUTF16View returns the text a UTF-16 reader
// sees when body is a UTF-16LE/BE rendering (lane H
// 2027-01-01), or body unchanged. Detection is strict:
// a BOM, or at least 90% of the sampled byte pairs in
// one consistent parity carrying a zero high byte
// beside a printable low byte — scattered NULs in a
// binary body never rewrite it. Without this, the same
// error/object in UTF-16 compared unequal to its UTF-8
// twin (false body_split / false "Not bypassed").
func decodeUTF16View(body string) string {
	raw := []byte(body)
	bigEndian := false
	// A BOM alone is not proof: binary garbage can
	// start ff fe (fuzz wave8C prefix). The bytes after
	// it must still show the parity pattern below.
	bom := 0
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		bom = 2
	} else if len(raw) >= 2 && raw[0] == 0xfe && raw[1] == 0xff {
		bom = 2
		bigEndian = true
	}
	{
		rest := raw[bom:]
		if len(rest) < 8 || !strings.Contains(string(rest), "\x00") {
			return body
		}
		sample := rest
		if len(sample) > 512 {
			sample = sample[:512]
		}
		pairs := len(sample) / 2
		le, be := 0, 0
		for i := 0; i < pairs; i++ {
			lo, hi := sample[2*i], sample[2*i+1]
			if hi == 0 && lo >= 0x09 && lo != 0x7f {
				le++
			}
			if lo == 0 && hi >= 0x09 && hi != 0x7f {
				be++
			}
		}
		switch {
		case le*10 >= pairs*9 && le > be:
			bigEndian = false
		case be*10 >= pairs*9 && be > le:
			bigEndian = true
		default:
			return body
		}
		raw = rest
	}
	if len(raw)%2 == 1 {
		raw = raw[:len(raw)-1]
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		if bigEndian {
			units[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
		} else {
			units[i] = uint16(raw[2*i+1])<<8 | uint16(raw[2*i])
		}
	}
	return string(utf16.Decode(units))
}

// NormalizeBody normalises one response body and renders it
// deterministically: canonical JSON (sorted keys, compact) for
// JSON bodies, text-masked output for anything else. Two bodies
// that differ only in masked content render identically. A
// leading BOM is an encoding marker, not content.
func NormalizeBody(body string) string {
	body = decodeUTF16View(strings.TrimPrefix(body, "\ufeff"))
	if parsed, err := jsonx.Parse([]byte(body)); err == nil {
		if canonical, err := jsonx.Canonical(NormalizeValue(parsed)); err == nil {
			return string(canonical)
		}
	}
	return normalizeText(body)
}

// Diff compares two response bodies after normalisation. Each
// body is parsed and normalised once.
func Diff(a, b string) Result {
	a = decodeUTF16View(strings.TrimPrefix(a, "\ufeff"))
	b = decodeUTF16View(strings.TrimPrefix(b, "\ufeff"))
	pa, errA := jsonx.Parse([]byte(a))
	pb, errB := jsonx.Parse([]byte(b))
	var normA, normB any
	var na, nb string
	if errA == nil {
		normA = NormalizeValue(pa)
		if canonical, err := jsonx.Canonical(normA); err == nil {
			na = string(canonical)
		} else {
			na = normalizeText(a)
		}
	} else {
		na = normalizeText(a)
	}
	if errB == nil {
		normB = NormalizeValue(pb)
		if canonical, err := jsonx.Canonical(normB); err == nil {
			nb = string(canonical)
		} else {
			nb = normalizeText(b)
		}
	} else {
		nb = normalizeText(b)
	}
	if na == nb {
		// Lane C: duplicate keys with differing values are
		// parser-ambiguous — first-wins and last-wins
		// readers disagree about the body, so it cannot
		// compare equal to a body without the same
		// duplicate signature. Same-value duplicates and
		// identical ambiguous records still compare equal.
		if errA == nil && errB == nil &&
			(mayHaveDuplicateKeys(a, pa) || mayHaveDuplicateKeys(b, pb)) &&
			duplicateSignature(a) != duplicateSignature(b) {
			return Result{Differences: []Difference{{
				Path: "$", Kind: "changed",
				A: truncate(na), B: truncate(nb),
			}}}
		}
		return Result{Equal: true}
	}
	if errA != nil || errB != nil {
		// At least one side is not JSON: the normalised texts
		// differ, and there is no structure to point into.
		return Result{Differences: []Difference{{
			Path: "$", Kind: "changed",
			A: truncate(na), B: truncate(nb),
		}}}
	}
	var diffs []Difference
	diffValue("$", normA, normB, &diffs)
	if len(diffs) == 0 {
		// Normalised trees are structurally equal but rendered
		// differently — should not happen (canonical rendering is
		// deterministic); report a root change rather than lie.
		diffs = append(diffs, Difference{
			Path: "$", Kind: "changed",
			A: truncate(na), B: truncate(nb),
		})
	}
	return Result{Differences: diffs}
}

// mayHaveDuplicateKeys is the cheap gate for the
// duplicate-signature scan (jsonx dedupes Keys at parse,
// so the tree cannot answer): some parsed key's quoted
// spelling occurs at least twice in the raw body, or the
// body carries a \u escape that could respell a key.
// A key repeated across sibling objects trips the gate
// harmlessly; the signature scan decides.
func mayHaveDuplicateKeys(body string, v any) bool {
	if strings.Contains(body, `\u`) {
		return true
	}
	keys := map[string]bool{}
	var walk func(x any)
	walk = func(x any) {
		switch t := x.(type) {
		case *jsonx.Object:
			if t == nil {
				return
			}
			for _, k := range t.Keys {
				keys[k] = true
				walk(t.Values[k])
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	for k := range keys {
		if strings.Count(body, strconv.Quote(k)) >= 2 {
			return true
		}
	}
	return false
}

// duplicateSignature canonically lists every duplicate
// key whose values differ, with path and values in order.
// Same-value duplicates contribute nothing: every parser
// reads them the same way. Two passes: the first only
// locates duplicate keys (a body whose keys repeat across
// sibling objects pays one token walk, no canonical
// building); the second canonicalises only the duplicate
// subtrees.
func duplicateSignature(body string) string {
	// Pass 1: duplicate (path, key) locations.
	dups := map[string]bool{}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var scan func(path string)
	scan = func(path string) {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return
				}
				key, _ := kt.(string)
				if seen[key] {
					dups[path+"/"+strconv.Quote(key)] = true
				}
				seen[key] = true
				scan(path + "/" + strconv.Quote(key))
			}
			_, _ = dec.Token()
		case '[':
			for i := 0; dec.More(); i++ {
				scan(path + "/" + strconv.Itoa(i))
			}
			_, _ = dec.Token()
		}
	}
	scan("$")
	if len(dups) == 0 {
		return ""
	}
	// Pass 2: canonical values at duplicate locations.
	dec = json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	values := map[string][]string{}
	var walk func(path string, want bool) string
	walk = func(path string, want bool) string {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			if !want {
				return ""
			}
			switch t := tok.(type) {
			case json.Number:
				return "n:" + string(normalizeNumber(t))
			case string:
				raw, _ := json.Marshal(t)
				return "s:" + string(raw)
			case bool:
				if t {
					return "b:true"
				}
				return "b:false"
			default:
				return "null"
			}
		}
		switch delim {
		case '{':
			byKey := map[string]string{}
			var order []string
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return ""
				}
				key, _ := kt.(string)
				child := path + "/" + strconv.Quote(key)
				val := walk(child, want || dups[child])
				if dups[child] {
					values[child] = append(values[child], val)
				}
				if want {
					if _, ok := byKey[key]; !ok {
						order = append(order, key)
					}
					byKey[key] = val
				}
			}
			_, _ = dec.Token()
			if !want {
				return ""
			}
			sort.Strings(order)
			var parts []string
			for _, key := range order {
				parts = append(parts, key+"="+byKey[key])
			}
			return "{" + strings.Join(parts, ";") + "}"
		case '[':
			var parts []string
			for i := 0; dec.More(); i++ {
				val := walk(path+"/"+strconv.Itoa(i), want)
				if want {
					parts = append(parts, val)
				}
			}
			_, _ = dec.Token()
			if !want {
				return ""
			}
			return "[" + strings.Join(parts, ";") + "]"
		}
		return ""
	}
	_ = walk("$", false)
	var sig []string
	for loc, vals := range values {
		for _, v := range vals[1:] {
			if v != vals[0] {
				sig = append(sig, loc+"="+strings.Join(vals, ","))
				break
			}
		}
	}
	sort.Strings(sig)
	return strings.Join(sig, "\n")
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func sortedObjectKeys(obj *jsonx.Object) []string {
	keys := make([]string, 0, len(obj.Keys))
	seen := make(map[string]bool, len(obj.Keys))
	for _, key := range obj.Keys {
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// diffValue walks both trees in sorted-key order so the
// difference list is deterministic however the source bodies
// ordered their keys (array order stays significant).
func diffValue(path string, a, b any, out *[]Difference) {
	switch av := a.(type) {
	case *jsonx.Object:
		bv, ok := b.(*jsonx.Object)
		if !ok {
			addChanged(path, a, b, out)
			return
		}
		// Union of keys in sorted order: the report order is
		// the same for Diff(a, b) and Diff(b, a).
		// Sorted key union; small objects (the common
		// case in a large body) dedupe linearly instead
		// of allocating a map per object (Lane F perf).
		var keys []string
		if len(av.Keys)+len(bv.Keys) <= 16 {
			for _, key := range av.Keys {
				if !containsString(keys, key) {
					keys = append(keys, key)
				}
			}
			for _, key := range bv.Keys {
				if !containsString(keys, key) {
					keys = append(keys, key)
				}
			}
		} else {
			union := make(map[string]bool, len(av.Keys)+len(bv.Keys))
			for _, key := range av.Keys {
				union[key] = true
			}
			for _, key := range bv.Keys {
				union[key] = true
			}
			keys = make([]string, 0, len(union))
			for key := range union {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			childPath := joinPath(path, key)
			aValue, inA := av.Values[key]
			bValue, inB := bv.Values[key]
			switch {
			case inA && inB:
				diffValue(childPath, aValue, bValue, out)
			case inA:
				*out = append(*out, Difference{
					Path: childPath, Kind: "removed",
					A: renderExcerpt(aValue),
				})
			default:
				*out = append(*out, Difference{
					Path: childPath, Kind: "added",
					B: renderExcerpt(bValue),
				})
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok {
			addChanged(path, a, b, out)
			return
		}
		for i := 0; i < len(av) && i < len(bv); i++ {
			diffValue(indexPath(path, i), av[i], bv[i], out)
		}
		for i := len(bv); i < len(av); i++ {
			*out = append(*out, Difference{
				Path: indexPath(path, i), Kind: "removed",
				A: renderExcerpt(av[i]),
			})
		}
		for i := len(av); i < len(bv); i++ {
			*out = append(*out, Difference{
				Path: indexPath(path, i), Kind: "added",
				B: renderExcerpt(bv[i]),
			})
		}
	default:
		if !scalarEqual(a, b) {
			addChanged(path, a, b, out)
		}
	}
}

// scalarEqual compares two non-container values without
// rendering huge strings.
func scalarEqual(a, b any) bool {
	if a == b {
		return true
	}
	if _, ok := a.(string); ok {
		return false // strings compared above; b differs or is not one
	}
	if _, ok := b.(string); ok {
		return false
	}
	return render(a) == render(b)
}

func addChanged(path string, a, b any, out *[]Difference) {
	*out = append(*out, Difference{
		Path: path, Kind: "changed",
		A: renderExcerpt(a), B: renderExcerpt(b),
	})
}

// escapeKey renders one key as a path segment: structural
// characters are backslash-escaped so a dotted key cannot be
// confused with nesting, a secret-shaped key is masked, and
// the segment is length-bounded.
func escapeKey(key string) string {
	if key == "" {
		return `""`
	}
	if secretShapedKey(key) {
		return "<masked-key>"
	}
	var out strings.Builder
	for _, r := range key {
		switch r {
		case '\\', '.', '[', ']', '$':
			out.WriteByte('\\')
			out.WriteRune(r)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			// Control AND format/bidi characters are
			// escaped (review3 2026-12-22): a U+202E in
			// a key would otherwise spoof the printed
			// path in terminal/log output.
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) ||
				r == '\u2028' || r == '\u2029' {
				hex := strconv.FormatInt(int64(r), 16)
				out.WriteString(`\u` + strings.Repeat("0", 4-len(hex)) + hex)
			} else {
				out.WriteRune(r)
			}
		}
		if out.Len() > maxExcerpt {
			break
		}
	}
	return truncate(out.String())
}

func joinPath(path, key string) string {
	if path == "$" {
		return escapeKey(key)
	}
	return path + "." + escapeKey(key)
}

func indexPath(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}

// render renders one normalised value compactly (canonical JSON).
func render(value any) string {
	canonical, err := jsonx.Canonical(value)
	if err != nil {
		return ""
	}
	return string(canonical)
}

const maxExcerpt = 80

// renderExcerpt renders a normalised value bounded to the
// excerpt length: a huge removed subtree is never rendered in
// full just to be truncated.
func renderExcerpt(value any) string {
	var out strings.Builder
	writeBounded(&out, value, 0)
	return truncate(out.String())
}

func writeBounded(out *strings.Builder, value any, depth int) {
	if out.Len() > maxExcerpt || depth > maxNormalizeDepth {
		return
	}
	switch v := value.(type) {
	case nil:
		writeRawBounded(out, "null")
	case bool:
		if v {
			writeRawBounded(out, "true")
		} else {
			writeRawBounded(out, "false")
		}
	case string:
		writeJSONStringBounded(out, v)
	case json.Number:
		writeRawBounded(out, v.String())
	case *jsonx.Object:
		if v == nil {
			writeRawBounded(out, "null")
			return
		}
		writeRawBounded(out, "{")
		for i, key := range sortedObjectKeys(v) {
			if out.Len() > maxExcerpt {
				return
			}
			if i > 0 {
				writeRawBounded(out, ",")
			}
			writeJSONStringBounded(out, key)
			writeRawBounded(out, ":")
			writeBounded(out, v.Values[key], depth+1)
		}
		writeRawBounded(out, "}")
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		writeRawBounded(out, "{")
		for i, key := range keys {
			if out.Len() > maxExcerpt {
				return
			}
			if i > 0 {
				writeRawBounded(out, ",")
			}
			writeJSONStringBounded(out, key)
			writeRawBounded(out, ":")
			writeBounded(out, v[key], depth+1)
		}
		writeRawBounded(out, "}")
	case []any:
		writeRawBounded(out, "[")
		for i, item := range v {
			if out.Len() > maxExcerpt {
				return
			}
			if i > 0 {
				writeRawBounded(out, ",")
			}
			writeBounded(out, item, depth+1)
		}
		writeRawBounded(out, "]")
	default:
		raw, err := json.Marshal(value)
		if err != nil {
			return
		}
		writeRawBounded(out, string(raw))
	}
}

// writeRawBounded writes at most enough of s to prove the
// excerpt overflows, on a rune boundary.
func writeRawBounded(out *strings.Builder, s string) {
	room := maxExcerpt + 1 - out.Len()
	if room <= 0 {
		return
	}
	if len(s) > room {
		cut := room
		for cut > 0 && cut < len(s) && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	out.WriteString(s)
}

func writeJSONStringBounded(out *strings.Builder, s string) {
	writeRawBounded(out, `"`)
	for _, r := range s {
		if out.Len() > maxExcerpt {
			return
		}
		switch r {
		case '"':
			writeRawBounded(out, `\"`)
		case '\\':
			writeRawBounded(out, `\\`)
		case '\n':
			writeRawBounded(out, `\n`)
		case '\r':
			writeRawBounded(out, `\r`)
		case '\t':
			writeRawBounded(out, `\t`)
		default:
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) ||
				r == '\u2028' || r == '\u2029' {
				hex := strconv.FormatInt(int64(r), 16)
				writeRawBounded(out, `\u`+strings.Repeat("0", 4-len(hex))+hex)
			} else {
				writeRawBounded(out, string(r))
			}
		}
	}
	writeRawBounded(out, `"`)
}

// truncate bounds an excerpt to maxExcerpt bytes on a rune
// boundary, marking the cut with an ellipsis.
func truncate(s string) string {
	if len(s) <= maxExcerpt {
		return s
	}
	cut := maxExcerpt
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
