// Package actionlevel is the action-level BOLA inventory over
// recorded traffic: the build of 2026-12-08, from that day's
// research note (hidden_files/research/research-2026-12-08.md
// §1–2).
//
// Kaur (2026) classified 107 HackerOne IDOR / improper-access-
// control disclosures and found Action-Level Object BOLA —
// unauthorised state-changing actions on another user's
// object — is 41.7% of confirmed cases: the severe half of
// the problem is writes, not reads. The vibe-eval CRUD study
// adds the verb weighting: PUT is the most frequent BOLA verb
// (it replaces the whole row and ownership is rarely
// re-checked), then PATCH, with DELETE moderate and POST low.
// A route can be safe on GET and broken on PUT, so verb
// coverage has to be inventoried per object family, not
// assumed from the read path.
//
// For each object family in the recordings (the path template
// up to the last ID-shaped segment, e.g. /api/documents/{id}),
// the module records which state-changing verbs were ever
// exercised on its objects (PUT/PATCH/DELETE, plus POST
// sub-actions such as /documents/{id}/share; a POST to a
// read-like custom action — /export, /download, /search,
// /preview, /validate and kin — is a read, not a write,
// and never raises a cross-identity-write verdict), by which
// identities, and with what outcomes. A write is
// cross-identity when another identity also touched the same
// object in the recordings without being cleanly refused —
// the offline-measurable shadow of "someone else's object".
// A refused touch (401/403/404) is evidence the object is
// not that identity's, so it never makes the owner's own
// successful write read as cross-identity. The module also records whether a
// successful cross-identity write was ever re-read afterwards
// by a different identity (Excession Labs' rule: verify
// changes from the owner's account; a status code alone does
// not prove a check passed).
//
// Object IDs are anchored in the URL path only — the firm
// attribution, as in secondpath. Body/query IDs are not
// followed here: a write names its object in the path, and
// guessing ownership from a bare body "id" would invent
// cross-identity writes that never happened. The same object
// reached through a different route prefix is a different
// family here; that axis belongs to secondpath. Collection
// creates (POST /api/documents with no object ID) are not
// action-level writes and are not counted.
//
// Verdicts per family:
//   - write_cross_identity_succeeded: at least one
//     cross-identity write returned 2xx — the loudest signal
//     this module can raise from recordings alone.
//   - write_cross_identity_refused: cross-identity writes
//     were attempted and every one was refused (401/403/404)
//     — evidence a check exists on the write path.
//   - write_cross_identity_inconclusive: cross-identity
//     writes were attempted, none succeeded, but not every
//     one was refused either (a 400/409/5xx says nothing
//     about the authorisation check).
//   - write_own_identity_only: writes were observed, but
//     never on an object another identity also touched — the
//     write path is untested cross-identity.
//   - write_unexercised: reads were observed and no
//     state-changing verb ever was — the severe half of the
//     family is completely uninventoried.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk rule. The
// module cannot prove the object belonged to the other
// identity: it may be shared, public, or transferred, and a
// 2xx write may have changed nothing. Confirmation needs
// canary objects, cross-identity replay (Week 3 traffic,
// stopped by the user) and the Week 4 oracle verifying the
// change from the owner's account.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, verbs, identities and counts.
package actionlevel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossWriteSucceeded    = "write_cross_identity_succeeded"
	VerdictCrossWriteInconclusive = "write_cross_identity_inconclusive"
	VerdictCrossWriteRefused      = "write_cross_identity_refused"
	VerdictOwnOnly                = "write_own_identity_only"
	VerdictUnexercised            = "write_unexercised"
)

// verbPriority orders the state-changing verbs by observed
// BOLA frequency (research-2026-12-08 §2): PUT first, then
// PATCH, DELETE, and POST sub-actions last.
var verbPriority = []string{"PUT", "PATCH", "DELETE", "POST", "PURGE"}

func isWriteVerb(method string) bool {
	switch method {
	case "PUT", "PATCH", "DELETE", "POST", "PURGE":
		return true
	}
	return false
}

func isReadVerb(method string) bool {
	return method == "GET" || method == "HEAD"
}

// readLikeActions are POST custom actions that read or
// compute rather than mutate: counting POST
// /documents/{id}/export as a cross-identity write
// fabricated the loudest verdict from a download
// (2026-12-23 review). Exact segment (or :custom-method
// suffix) match only; share/cancel/approve stay writes,
// and PUT/PATCH/DELETE are writes whatever the action.
var readLikeActions = map[string]bool{
	"export": true, "download": true, "search": true,
	"preview": true, "validate": true, "check": true,
	"quote": true, "estimate": true, "render": true,
	"fetch": true, "query": true, "view": true,
	"read": true, "get": true, "list": true,
}

// writeActionWords are action tokens that mutate even
// when glued behind a read-like word: exportAndDelete,
// validate-and-save and /export/delete are writes, while
// export-all, download-report and /search/results stay
// reads (2026-12-25 lane AI: exact-segment matching both
// fabricated a cross write from export-all and hid the
// delete behind /export/delete).
var writeActionWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true,
	"update": true, "edit": true, "modify": true,
	"save": true, "create": true, "add": true,
	"approve": true, "reject": true, "cancel": true,
	"share": true, "revoke": true, "publish": true,
	"submit": true, "send": true, "pay": true,
	"transfer": true, "archive": true, "restore": true,
	"activate": true, "deactivate": true, "suspend": true,
	"assign": true, "invite": true, "accept": true,
	"decline": true, "confirm": true, "reset": true,
	// Destructive synonyms a read-like head must not
	// launder into a read: /export/purge, /search/wipe,
	// validateAndErase (review 2026-12-28).
	"purge": true, "wipe": true, "erase": true,
	"drop": true, "terminate": true, "disable": true,
	"enable": true, "lock": true, "unlock": true,
	"unshare": true, "detach": true, "unlink": true,
	"void": true, "refund": true, "charge": true,
	"grant": true, "block": true, "unblock": true,
	"ban": true,
	// The rest of the gqlpaths write vocabulary: a
	// read-like head laundered export/kill,
	// search/toggle and preview/checkout into reads
	// (review 2026-12-29).
	"kill": true, "finalize": true, "redeem": true,
	"checkout": true, "toggle": true, "mark": true,
	"claim": true, "withdraw": true, "vote": true,
	"follow": true, "unfollow": true, "close": true,
	"process": true, "rotate": true, "book": true,
	"like": true, "unlike": true, "subscribe": true,
	"unsubscribe": true, "upload": true, "deny": true,
	"enroll": true, "unenroll": true, "deregister": true,
	"reopen": true, "resend": true, "retry": true,
	"promote": true, "demote": true, "reinstate": true,
	"chargeback": true, "escalate": true, "optout": true,
	"checkin": true, "merge": true, "rename": true,
	"clear": true, "execute": true, "trigger": true,
	"import": true, "move": true, "verify": true,
	"renew": true, "upgrade": true, "downgrade": true,
	"deploy": true, "restart": true, "pause": true,
	"resume": true, "generate": true, "issue": true,
	"sign": true, "expire": true, "extend": true,
	"install": true, "uninstall": true, "launch": true,
	"apply": true, "consume": true, "deposit": true,
	"star": true, "pin": true, "open": true,
	"start": true, "stop": true, "upsert": true,
	"insert": true, "upvote": true, "downvote": true,
	"mute": true, "unmute": true, "purchase": true,
	// Soft-delete vocabulary (lane M): a read-like head
	// laundered export-and-trash / search/undelete /
	// validate/softdelete into reads.
	"trash": true, "undelete": true, "softdelete": true,
	"discard": true, "deletion": true, "recover": true,
	"quarantine": true, "hide": true, "suppress": true,
	"tombstone": true, "retire": true, "bin": true,
	"unpublish": true, "unarchive": true, "recycle": true,
	"shred": true, "expunge": true,
}

// actionTokens splits a sub-action spelling on
// non-alphanumerics and camelCase boundaries, lowercased.
func actionTokens(s string) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 {
			out = append(out, strings.ToLower(s[start:end]))
			start = -1
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := s[i-1]
		if c >= 'A' && c <= 'Z' &&
			(prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9') {
			flush(i)
			start = i
		}
	}
	flush(len(s))
	return out
}

// isReadLikeSubaction judges the whole action tail after
// the object ID (segments joined with "/"), not just its
// first segment.
func isReadLikeSubaction(subaction string) bool {
	tokens := actionTokens(subaction)
	if len(tokens) == 0 || !readLikeActions[tokens[0]] {
		return false
	}
	for _, tok := range tokens[1:] {
		if writeActionWords[tok] {
			return false
		}
	}
	return true
}

// sensitiveCollections name credential material, not
// objects: /sessions/<uuid> and /password-reset/<uuid>
// are the credential itself, and counting them
// fabricated a cross-identity write on a session
// (2026-12-25 lane AI; secondpath/xloc already exclude
// these collections).
var sensitiveCollections = map[string]bool{
	"session": true, "sessions": true, "token": true,
	"tokens": true, "csrf": true, "auth": true,
	"password": true, "passwd": true, "secret": true,
	"secrets": true, "credential": true, "credentials": true,
	"otp": true, "totp": true, "passcode": true,
	"cookie": true, "cookies": true, "nonce": true,
	"bearer": true, "jwt": true, "sid": true,
	"apikey": true, "authorization": true,
	"authentication": true,
	// /oauth/<uuid> names credential material exactly
	// like /sessions/<uuid> (review 2026-12-28).
	"oauth": true, "oauth2": true,
}

func isSensitiveCollection(segment string) bool {
	tokens := actionTokens(segment)
	for i, tok := range tokens {
		if sensitiveCollections[tok] {
			return true
		}
		// Plural and signing/encryption spellings are
		// the same credential collection: /api-keys/<uuid>
		// fabricated a cross-identity write on a key
		// (review 2026-12-29).
		if (tok == "key" || tok == "keys") && i > 0 {
			switch tokens[i-1] {
			case "api", "access", "private", "secret",
				"signing", "encryption":
				return true
			}
		}
	}
	glued := strings.Join(tokens, "")
	switch glued {
	case "phpsessid", "sessid", "connectsid", "jsessionid",
		"sessionid", "authtoken", "csrftoken", "accesstoken",
		"refreshtoken", "apikey", "accesskey", "privatekey",
		"secretkey", "passwordreset", "resetpassword":
		return true
	}
	return false
}

// isIDName reports whether a name=value name declares an
// object identifier (id, uuid, guid, order_id, userId).
func isIDName(name string) bool {
	switch strings.ToLower(name) {
	case "id", "uuid", "guid":
		return true
	}
	return strings.HasSuffix(name, "_id") ||
		strings.HasSuffix(name, "-id") ||
		strings.HasSuffix(name, "Id") ||
		strings.HasSuffix(name, "_uuid") ||
		strings.HasSuffix(name, "-uuid")
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// isWriteSuccess: 2xx, or a 303 Post/Redirect/Get whose
// Location is not a login bounce — the classic form-write
// success the 2xx-only gate called inconclusive (lane M).
func isWriteSuccess(t touch) bool {
	if isSuccess(t.status) {
		return true
	}
	if (t.status != 302 && t.status != 303) ||
		strings.TrimSpace(t.location) == "" {
		return false
	}
	return !isLoginBounce(t.location)
}

// isLoginBounce judges redirect Locations by path
// segment (lane M wave2): /api/authors and
// /login-history are resources, not login bounces.
func isLoginBounce(loc string) bool {
	for _, seg := range strings.FieldsFunc(strings.ToLower(loc), func(r rune) bool {
		return r == '/' || r == '?' || r == '#' || r == '&' || r == '='
	}) {
		switch seg {
		case "login", "signin", "sign-in", "auth", "oauth", "sso":
			return true
		}
	}
	return false
}

// dispatchWriteMethod spots action=/op= dispatch
// carriers (query, matrix, form/JSON body) naming a
// write action (lane M wave2): GET …?action=delete and
// POST …/export {"action":"delete"} exercised the
// write while the inventory read a read.
func dispatchWriteMethod(ex models.Exchange) string {
	judge := func(name, value string) string {
		switch strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(
			unescapeRepeated(name))) {
		case "action", "op", "operation", "do", "cmd", "command":
		default:
			return ""
		}
		for _, tok := range actionTokens(unescapeRepeated(value)) {
			if writeActionWords[tok] {
				switch tok {
				case "delete", "trash", "destroy", "remove", "purge", "deletion", "discard":
					return "DELETE"
				default:
					return "POST"
				}
			}
		}
		return ""
	}
	if parsed, err := url.Parse(normalizeRawURL(ex.URL)); err == nil {
		for name, values := range parsed.Query() {
			for _, v := range values {
				if m := judge(name, v); m != "" {
					return m
				}
			}
		}
		for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
			for _, part := range strings.Split(seg, ";")[1:] {
				if name, value, ok := strings.Cut(part, "="); ok {
					if m := judge(name, value); m != "" {
						return m
					}
				}
			}
		}
	}
	body := strings.TrimSpace(strings.TrimPrefix(ex.RequestBody, "\ufeff"))
	if len(body) > 1<<20 {
		body = body[:1<<20]
	}
	if strings.HasPrefix(body, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(body), &obj) == nil {
			for name, value := range obj {
				if str, ok := value.(string); ok {
					if m := judge(name, str); m != "" {
						return m
					}
				}
			}
		}
	} else if body != "" {
		for _, pair := range strings.FieldsFunc(body, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			if name, value, ok := strings.Cut(pair, "="); ok {
				if m := judge(name, value); m != "" {
					return m
				}
			}
		}
	}
	return ""
}

// foldLookalikeRune folds fullwidth ASCII and Cyrillic/
// Greek homoglyph letters to the Latin letter they imitate
// and drops format/bidi characters, so spelling variants
// of one identity, method, host or route word aggregate
// instead of fabricating a cross-identity write or
// splitting a family (2026-12-19 hardening; sibling
// shadow/tenantid direction).
func foldLookalikeRune(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	case r == 0x00ad || r == 0x061c || r == 0x180e || r == 0x034f ||
		r >= 0x180b && r <= 0x180d ||
		r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x206f ||
		r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f ||
		// Tag characters and variation-selector
		// supplement are format characters (Cf) too:
		// an invisible tag glued to a label split one
		// identity in two and fabricated a cross write
		// (2026-12-25 lane AI; secondpath stripFormat
		// already drops all of Cf).
		r == 0xe0001 || r >= 0xe0020 && r <= 0xe007f ||
		r >= 0xe0100 && r <= 0xe01ef:
		return -1
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9: // circled smalls
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5: // parenthesised smalls
		return 'a' + r - 0x249c
	}
	if folded, ok := homoglyphs[r]; ok {
		return folded
	}
	return foldExtraLetter(r)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'ν': 'v', 'κ': 'k', 'ι': 'i', 'ω': 'w',
	'α': 'a', 'ε': 'e', 'χ': 'x',
}

func foldLookalikes(s string) string {
	return strings.Map(foldLookalikeRune, s)
}

// containsSecretShape reports whether s carries a
// credential-shaped value anywhere (provider prefix glued
// to other text, or a token/email-shaped field).
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
		"xoxe-", "whsec_", "npm_", "pypi-", "dop_v1_", "hf_", "-----begin",
		"akia", "asia", "aiza",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' || r == ',' || r == ';' || r == '{' || r == '}'
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
		if at := strings.LastIndex(field, "@"); at > 0 {
			return true // email-shaped, dotless included
		}
	}
	return false
}

// normalizeLabel folds an identity label, lookalike/
// format-folded and lower-cased: padded or lookalike
// spellings of one identity aggregate instead of
// fabricating a cross-identity write, and no label can
// inject Detail lines. The full folded label is the key
// (review 2026-12-28, enumeration parity): first-field
// keying merged "alice smith" and "alice jones" into one
// account and hid the cross-identity write. Control-
// character padding ("alice\nmallory") is injection, so
// only the first field counts there. displayLabel
// renders the key safely.
func normalizeLabel(label string) string {
	folded := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if d, ok := foldDigitRune(r); ok {
			return d
		}
		return foldLookalikeRune(r)
	}, label)
	fields := strings.Fields(folded)
	if len(fields) == 0 {
		return ""
	}
	for _, r := range label {
		if r < 0x20 || r == 0x7f {
			return strings.ToLower(fields[0])
		}
	}
	return strings.ToLower(strings.Join(fields, " "))
}

// foldDigitRune folds non-ASCII decimal digits to the
// ASCII digit they render as: Arabic-Indic, Devanagari
// and kin, and the mathematical digit blocks. A digit
// spelling of one object ID (or identity) must not split
// it in two and hide a cross-identity write (review
// 2026-12-28; enumeration folds Arabic-Indic).
func foldDigitRune(r rune) (rune, bool) {
	for _, zero := range []rune{
		0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66,
		0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6, 0x0d66,
		0x0de6, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090,
		0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90,
		0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0,
		0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0x104a0,
		0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0,
		0x112f0, 0x11450, 0x114d0, 0x11650, 0x116c0,
		0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50,
		0x11da0, 0x11f50, 0x16a60, 0x16ac0, 0x16b50,
		0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6,
		0x1e140, 0x1e2f0,
	} {
		if r >= zero && r <= zero+9 {
			return '0' + r - zero, true
		}
	}
	return r, false
}

// displayLabel renders an identity key without leaking
// secret/email-shaped labels; a short hash keeps
// distinct secret labels distinct records.
func displayLabel(key string) string {
	if containsSecretShape(key) {
		sum := sha256.Sum256([]byte(key))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(key); len(runes) > 128 {
		return string(runes[:128])
	}
	return key
}

// normalizeMethod upper-cases a method, folding
// lookalikes and dropping whitespace/format/control
// characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return foldLookalikeRune(r)
	}, method)
	return strings.ToUpper(method)
}

// effectiveMethod applies method-override tunnelling
// (_method / method_override in query or body, or an
// X-HTTP-Method-Override / X-Method-Override / X-HTTP-Method
// header when the recording carries its value): a GET, HEAD
// or POST tunnelling a state-changing verb exercised that
// verb. Candidates are considered in a fixed order — query,
// body, header — and the first naming a state-changing verb
// wins, so duplicate parameters (_method=GET&_method=DELETE,
// which frameworks resolve inconsistently) and the presence
// of both parameter spellings can neither hide a tunnelled
// write nor make the result depend on map iteration order.
// Override to a safe/junk verb only changes nothing — the
// recorded verb stands.
// unescapeRepeated decodes percent-escapes until stable
// (bounded): double-encoded override carriers
// (%255Fmethod, _method=%2544ELETE) are what a
// twice-decoding stack routes on (lane M).
func unescapeRepeated(s string) string {
	for i := 0; i < 3 && strings.Contains(s, "%"); i++ {
		decoded, err := url.QueryUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	return s
}

func effectiveMethod(ex models.Exchange, method string) string {
	if method != "GET" && method != "HEAD" && method != "POST" {
		return method
	}
	firstWrite := func(candidates []string) (string, bool) {
		for _, candidate := range candidates {
			switch verb := normalizeMethod(candidate); verb {
			case "PUT", "PATCH", "DELETE", "POST":
				return verb, true
			}
		}
		return "", false
	}
	candidates := []string{}
	if strings.Contains(strings.ToLower(ex.URL), "method") {
		if parsed, err := url.Parse(normalizeRawURL(ex.URL)); err == nil {
			query := parsed.Query()
			keys := make([]string, 0, len(query))
			for name := range query {
				keys = append(keys, name)
			}
			sort.Strings(keys)
			for _, wanted := range []string{"_method", "method_override"} {
				for _, name := range keys {
					if strings.EqualFold(unescapeRepeated(name), wanted) {
						for _, v := range query[name] {
							candidates = append(candidates, unescapeRepeated(v))
						}
					}
				}
			}
		}
	}
	if verb, ok := firstWrite(candidates); ok {
		return verb
	}
	candidates = candidates[:0]
	if ex.RequestBody != "" && strings.Contains(strings.ToLower(ex.RequestBody), "method") {
		body := strings.TrimPrefix(ex.RequestBody, "\ufeff")
		if len(body) > 1<<20 {
			body = body[:1<<20]
		}
		if strings.HasPrefix(strings.TrimSpace(body), "{") {
			candidates = append(candidates, jsonOverrideCandidates(body)...)
		} else {
			for _, pair := range strings.FieldsFunc(body, func(r rune) bool { return r == '&' || r == ';' }) {
				name, value, found := strings.Cut(pair, "=")
				if !found {
					continue
				}
				// The parameter name itself may be encoded
				// (%5Fmethod=DELETE is _method to a form
				// parser); decode it before matching.
				name = unescapeRepeated(name)
				if strings.EqualFold(name, "_method") || strings.EqualFold(name, "method_override") {
					candidates = append(candidates, unescapeRepeated(value))
				}
			}
		}
	}
	if verb, ok := firstWrite(candidates); ok {
		return verb
	}
	candidates = candidates[:0]
	for _, name := range []string{
		"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
	} {
		for _, value := range models.HeaderValues(ex.RequestHeaders, name) {
			// A combined header line ("DELETE, GET") is a
			// list of values, not one verb.
			for _, v := range strings.Split(value, ",") {
				candidates = append(candidates, unescapeRepeated(v))
			}
		}
	}
	if verb, ok := firstWrite(candidates); ok {
		return verb
	}
	return method
}

// jsonOverrideCandidates collects the values of top-level
// _method / method_override string fields of a JSON object
// body, in document order (duplicates kept). Parsing, not
// pattern-matching: a note field whose text merely quotes
// `"_method": "DELETE"` is data, not tunnelling, and a
// nested data._method is not the parameter frameworks read.
// A malformed body yields the candidates read before the
// error, never invented ones.
func jsonOverrideCandidates(body string) []string {
	decoder := json.NewDecoder(strings.NewReader(body))
	token, err := decoder.Token()
	if err != nil {
		return nil
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil
	}
	candidates := []string{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			break
		}
		key, _ := keyToken.(string)
		var value any
		if err := decoder.Decode(&value); err != nil {
			break
		}
		if strings.EqualFold(unescapeRepeated(key), "_method") ||
			strings.EqualFold(unescapeRepeated(key), "method_override") {
			if verb, ok := value.(string); ok {
				candidates = append(candidates, unescapeRepeated(verb))
			}
		}
	}
	return candidates
}

// normalizeRawURL applies the spellings a browser/server
// pair folds before parsing: tab/newline stripped,
// backslashes read as slashes for http(s), and a
// percent-encoded host decoded (%6cab is lab to a browser;
// Go's parser rejects the escape in a host outright, which
// used to drop the whole exchange from the inventory).
// Only the host is decoded, and only when the result is
// plain host characters — a decoded structural character
// (/, @, :) leaves the recording untouched.
func normalizeRawURL(rawURL string) string {
	rawURL = wsStripReplacer.Replace(rawURL)
	if lower := strings.ToLower(rawURL); strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	// The authority must open the URL (scheme:// or //):
	// a "://" inside a path or query value is data.
	prefix := 0
	if i := strings.Index(rawURL, "://"); i > 0 && !strings.ContainsAny(rawURL[:i], "/?#") {
		prefix = i + 3
	} else if strings.HasPrefix(rawURL, "//") {
		prefix = 2
	} else {
		return rawURL
	}
	rest := rawURL[prefix:]
	end := len(rest)
	for i, r := range rest {
		if r == '/' || r == '?' || r == '#' {
			end = i
			break
		}
	}
	hostport := rest[:end]
	at := strings.LastIndex(hostport, "@")
	host := hostport[at+1:]
	if strings.HasPrefix(host, "[") || !strings.Contains(host, "%") {
		return rawURL
	}
	name, port, hasPort := strings.Cut(host, ":")
	decoded, err := url.PathUnescape(name)
	if err != nil || decoded == name {
		return rawURL
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '.' || r == '_' || r > 127) {
			return rawURL
		}
	}
	rebuilt := decoded
	if hasPort {
		rebuilt += ":" + port
	}
	return rawURL[:prefix] + hostport[:at+1] + rebuilt + rest[end:]
}

// pathSegments returns the URL path segments of an
// exchange, judged as a browser/server pair would:
// tab/newline stripped, backslashes read as slashes for
// http(s), matrix parameters dropped (a ;jsessionid=
// value is never route structure and never recorded),
// control characters stripped, and dot segments
// resolved so spelling variants of one family group.
// Segments are split on the escaped path and decoded one
// by one: an encoded separator (%2F, %3B) is segment data,
// not route structure, so /documents%2F9 and /documents/
// 9%3Bfoo do not fabricate the object /documents/9 — while
// encoded digits (%39) still decode to the same object.
func pathSegments(rawURL string) []string {
	parsed, err := url.Parse(normalizeRawURL(rawURL))
	if err != nil {
		return nil
	}
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		doubleSep := strings.Contains(strings.ToLower(seg), "%252f") ||
			strings.Contains(strings.ToLower(seg), "%255c")
		for i := 0; i < 3 && strings.Contains(seg, "%"); i++ {
			decoded, err := url.PathUnescape(seg)
			if err != nil || decoded == seg {
				break
			}
			seg = decoded
		}
		if doubleSep {
			// A double-encoded separator is a disguised
			// route boundary (documents%252f9); a single
			// %2F stays segment data (pinned above).
			for _, sub := range strings.FieldsFunc(seg, func(r rune) bool {
				return r == '/' || r == '\\'
			}) {
				out = append(out, sub)
			}
			continue
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			if d, ok := foldDigitRune(r); ok {
				return d
			}
			return foldLookalikeRune(r)
		}, seg)
		switch seg {
		case "":
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, seg)
		}
	}
	return out
}

// parseInetAton parses the legacy IPv4 spellings browsers
// still resolve (127.1, 127.0.1, 2130706433, 0x7f000001,
// 0177.0.0.1) to the dotted quad they name, so loopback
// and intranet origins aggregate instead of splitting one
// family per spelling. nil for anything that is not
// exactly such a spelling: a hostname with a letter beyond
// a 0x prefix, an out-of-range part, or a plain dotted
// quad (net.ParseIP already owns that).
func parseInetAton(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil
		}
		base := 10
		digits := part
		switch {
		case strings.HasPrefix(part, "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base = 8
		}
		if digits == "" {
			return nil
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil
		}
		values[i] = n
	}
	if len(parts) == 4 && values[0] <= 255 && values[1] <= 255 && values[2] <= 255 && values[3] <= 255 {
		// A plain dotted quad (or its octal/hex spelling):
		// only the non-decimal spellings need folding.
		plain := true
		for _, part := range parts {
			if strings.HasPrefix(part, "0x") || len(part) > 1 && part[0] == '0' {
				plain = false
			}
		}
		if plain {
			return nil
		}
	}
	for _, n := range values[:len(values)-1] {
		if n > 255 {
			return nil
		}
	}
	last := values[len(values)-1]
	remaining := 4 - (len(values) - 1)
	if last >= uint64(1)<<(8*remaining) {
		return nil
	}
	ip := make(net.IP, 4)
	for i, n := range values[:len(values)-1] {
		ip[i] = byte(n)
	}
	for i := 0; i < remaining; i++ {
		ip[3-i] = byte(last >> (8 * i))
	}
	return ip
}

// canonicalOrigin renders scheme://host[:port] with
// spelling variants folded (case, fullwidth, trailing
// dots, leading-zero/default ports, loopback and
// IPv4-mapped spellings). ok is false for a malformed
// recording (out-of-range port). Hostless recordings
// keep the empty origin.
func canonicalOrigin(rawURL string) (string, bool) {
	parsed, err := url.Parse(normalizeRawURL(rawURL))
	if err != nil {
		return "", false
	}
	// Host spellings fold fullwidth/format only: a
	// Cyrillic-homograph host is a different origin from
	// the Latin host it imitates, and pooling them
	// fabricated a cross-identity write; punycode and
	// unicode spellings of one host are one origin
	// (review 2026-12-26).
	host := strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3000 {
			return ' '
		}
		return r
	}, parsed.Hostname())
	if host == "" {
		return "", true
	}
	host = decodePunycodeHosts(strings.TrimRight(strings.ToLower(host), "."))
	if ip := parseInetAton(host); ip != nil {
		host = ip.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if v4 := ip.To4(); v4 != nil {
			host = v4.String()
		} else {
			host = ip.String()
		}
	}
	// A scheme-relative recording (//lab/...) keeps its
	// honest "//host" origin: distinct from both http and
	// https, never rendered as the malformed "://host".
	origin := "//" + host
	if scheme := strings.ToLower(parsed.Scheme); scheme != "" {
		origin = scheme + "://" + host
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n > 65535 {
			return "", false
		}
		if !(parsed.Scheme == "http" && n == 80 || parsed.Scheme == "https" && n == 443) {
			origin += ":" + strconv.Itoa(n)
		}
	}
	return origin, true
}

var (
	prefixedIDRe = regexp.MustCompile(`^[A-Za-z]{2,}(?:[-_]\d+)+$`)
	hexIDRe      = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
	signedIDRe   = regexp.MustCompile(`^[+-]\d+$`)
	digitsRe     = regexp.MustCompile(`\d+`)
	// Slug ID (9-hello-world): the numeric head is the
	// object, the title is spelling. A digit-led suffix
	// is a date or range, never a slug (enumeration rule).
	slugIDRe = regexp.MustCompile(`^(\d+)-[A-Za-z].*$`)
)

// canonicalObjectID recognises one path segment as an
// object ID and returns its canonical spelling plus any
// structural suffix (":cancel" custom method, ".json"
// extension). Prefixed sequential IDs (usr_41, doc-9,
// inv-2026-001), signed, hex, braced/URN UUID and
// parenthesised spellings name objects too; pagination
// prefixes do not.
func canonicalObjectID(segment string) (id, suffix string, ok bool) {
	// id=1001 / order_id=1001 / userId=1001 names its
	// object in the value half (sibling workflow rule):
	// the write was invisible to the inventory before.
	if name, value, found := strings.Cut(segment, "="); found &&
		isIDName(name) && !strings.Contains(value, "=") {
		if vid, _, vok := canonicalObjectID(value); vok {
			return vid, "", true
		}
		return "", "", false
	}
	seg := segment
	for len(seg) >= 2 {
		if (seg[0] == '(' && seg[len(seg)-1] == ')') ||
			(seg[0] == '[' && seg[len(seg)-1] == ']') {
			seg = seg[1 : len(seg)-1]
			continue
		}
		break
	}
	if strings.HasPrefix(strings.ToLower(seg), "urn:uuid:") {
		seg = seg[len("urn:uuid:"):]
	}
	if len(seg) >= 2 && seg[0] == '{' && seg[len(seg)-1] == '}' && uuidRe.MatchString(seg[1:len(seg)-1]) {
		seg = seg[1 : len(seg)-1]
	}
	// Colon custom method / extension suffix on an ID.
	for _, sep := range []string{":", "."} {
		if i := strings.LastIndex(seg, sep); i > 0 {
			head, tail := seg[:i], seg[i+1:]
			if tail != "" && strings.IndexFunc(tail, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
			}) < 0 {
				if id, _, headOK := canonicalObjectID(head); headOK {
					return id, sep + tail, true
				}
			}
		}
	}
	// Grouped (1234_5678_…, comma groups) and float
	// (…789.0, trailing dot) snowflake spellings name the
	// plain integer object (lane M); bounded to long
	// digit runs so versions (1.0) stay route structure.
	if trimmed := strings.TrimSuffix(seg, "."); trimmed != seg &&
		len(trimmed) >= 7 && numericRe.MatchString(trimmed) {
		return strings.TrimLeft(trimmed, "0"), "", true
	}
	if i := strings.Index(seg, "."); i >= 7 && numericRe.MatchString(seg[:i]) &&
		strings.Trim(seg[i+1:], "0") == "" && seg[i+1:] != "" {
		return strings.TrimLeft(seg[:i], "0"), "", true
	}
	if digits := strings.NewReplacer("_", "", ",", "").Replace(seg); digits != seg &&
		len(digits) >= 7 && numericRe.MatchString(digits) {
		return strings.TrimLeft(digits, "0"), "", true
	}
	if id, ok := scientificIntegerID(seg); ok {
		return id, "", true
	}
	switch {
	case numericRe.MatchString(seg):
		id = strings.TrimLeft(seg, "0")
		if id == "" {
			id = "0"
		}
		return id, "", true
	case uuidRe.MatchString(seg), objectIDRe.MatchString(seg):
		return strings.ToLower(seg), "", true
	case signedIDRe.MatchString(seg):
		sign, digits := "", seg
		if seg[0] == '-' {
			sign = "-"
		}
		digits = strings.TrimLeft(seg[1:], "0")
		if digits == "" {
			digits = "0"
			sign = ""
		}
		return sign + digits, "", true
	case hexIDRe.MatchString(seg):
		if n, err := strconv.ParseUint(seg[2:], 16, 64); err == nil {
			return strconv.FormatUint(n, 10), "", true
		}
		// Beyond uint64: leading zeros still fold, so
		// 0x000…f and 0x…f are one object.
		digits := strings.TrimLeft(strings.ToLower(seg[2:]), "0")
		if digits == "" {
			digits = "0"
		}
		return "0x" + digits, "", true
	case prefixedIDRe.MatchString(seg):
		prefix := seg[:strings.IndexFunc(seg, func(r rune) bool { return r == '-' || r == '_' })]
		if strings.EqualFold(prefix, "page") || strings.EqualFold(prefix, "pagination") {
			return "", "", false
		}
		// 041 and 41 are one object under the same prefix;
		// prefix case and the -/_ separator are spelling
		// variants of one ID namespace on one route
		// (USR_41, usr-41), as with UUID case.
		parts := digitsRe.ReplaceAllStringFunc(seg, func(d string) string {
			d = strings.TrimLeft(d, "0")
			if d == "" {
				return "0"
			}
			return d
		})
		return strings.ReplaceAll(strings.ToLower(parts), "-", "_"), "", true
	case slugIDRe.MatchString(seg):
		// Retitling a slug does not move the write to a
		// different object (review 2026-12-28).
		head := slugIDRe.FindStringSubmatch(seg)[1]
		head = strings.TrimLeft(head, "0")
		if head == "" {
			head = "0"
		}
		return head, "", true
	case models.IsOpaqueIDSegment(seg):
		return seg, "", true
	}
	return "", "", false
}

// scientificIntegerID canonicalises an exact-integer
// scientific spelling (1.234567890123456789e18) to the
// plain snowflake integer it names (lane M). Inexact or
// short forms stay opaque: precision must never merge
// neighbouring objects.
func scientificIntegerID(seg string) (string, bool) {
	i := strings.IndexAny(seg, "eE")
	if i <= 0 || i == len(seg)-1 {
		return "", false
	}
	mantissa, expStr := seg[:i], seg[i+1:]
	exp, err := strconv.Atoi(expStr)
	if err != nil || exp < 0 || exp > 64 {
		return "", false
	}
	intPart, fracPart, _ := strings.Cut(mantissa, ".")
	if !numericRe.MatchString(intPart) ||
		(fracPart != "" && !numericRe.MatchString(fracPart)) {
		return "", false
	}
	digits := intPart + fracPart
	shift := exp - len(fracPart)
	switch {
	case shift > 0:
		if len(digits)+shift > 64 {
			return "", false
		}
		digits += strings.Repeat("0", shift)
	case shift < 0:
		if -shift >= len(digits) ||
			strings.Trim(digits[len(digits)+shift:], "0") != "" {
			return "", false
		}
		digits = digits[:len(digits)+shift]
	}
	if len(digits) < 7 {
		return "", false
	}
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		digits = "0"
	}
	return digits, true
}

// displaySegment renders one template segment: secret
// shapes and credential pairs redact, IDs fold to {id}
// keeping a structural suffix, oversized segments fold.
func displaySegment(segment string) string {
	if containsSecretShape(segment) {
		return "{redacted}"
	}
	if name, _, found := strings.Cut(segment, "="); found {
		switch strings.ToLower(name) {
		case "password", "passwd", "token", "secret", "api_key", "apikey", "auth", "session", "credential":
			return "{redacted}"
		}
	}
	if _, _, ok := canonicalObjectID(segment); ok {
		// A ":cancel" custom method or ".json" extension
		// is a sub-action on the object, like /9/share:
		// same family, suffix not part of the template.
		return "{id}"
	}
	if len([]rune(segment)) > 128 {
		return "{redacted}"
	}
	// A decoded segment is data, not route structure: an
	// encoded separator (%2F) must not render as a slash
	// (which merged /api/x%2Fdocuments/9 into the real
	// /api/x/documents/{id} family and fabricated a
	// cross-identity write), a literal "{id}"/"{redacted}"
	// segment must not forge the placeholder, and a
	// matrix-parameter tail that arrived encoded
	// (%3Bjsessionid%3D...) must not print its value.
	// Judged before FoldPathSegment, which now folds the
	// whole credential-glued segment and would erase the
	// honest route head with it (2026-12-25 lane AI).
	if i := strings.IndexAny(segment, ";="); i >= 0 {
		head := segment[:i]
		if folded := models.FoldPathSegment(head); folded != head {
			head = folded
		} else {
			head = encodeTemplateSegment(head)
		}
		return head + string(segment[i]) + "{redacted}"
	}
	folded := models.FoldPathSegment(segment)
	if folded != segment {
		return folded
	}
	return encodeTemplateSegment(segment)
}

// encodeTemplateSegment percent-encodes the characters
// that carry template structure, so one recorded segment
// always renders as one template segment.
func encodeTemplateSegment(segment string) string {
	return perfReplacer1.Replace(segment)
}

// isCredentialName reports a name=value name that
// carries credential material, whatever the value.
func isCredentialName(name string) bool {
	normalised := strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, strings.ToLower(name))
	switch normalised {
	case "password", "passwd", "pwd", "token", "secret",
		"apikey", "auth", "session", "cookie", "bearer",
		"credential", "jsessionid", "sid", "csrf", "otp",
		"accesstoken", "authtoken", "refreshtoken",
		"clientsecret", "privatekey":
		return true
	}
	return false
}

// namedValueSegment reports a name=value / name:value
// segment whose name is an ordinary identifier (not a
// credential name): the value names a subtree — a
// tenant, an org — and is part of object identity.
func namedValueSegment(seg string) bool {
	i := strings.IndexAny(seg, "=:")
	if i <= 0 || i == len(seg)-1 || isCredentialName(seg[:i]) {
		return false
	}
	for j, r := range seg[:i] {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '_':
		case j > 0 && (r >= '0' && r <= '9' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return true
}

// credentialPairSegment reports a name=value /
// name:value segment carrying a credential value.
func credentialPairSegment(seg string) bool {
	i := strings.IndexAny(seg, "=:")
	return i > 0 && i < len(seg)-1 && isCredentialName(seg[:i])
}

// familyOf derives the object family from a URL: the
// canonical origin, the template up to and including
// the last ID-shaped segment (/api/documents/9/share →
// /api/documents/{id}), the collection segment before
// that ID, and the canonical object identity itself. The
// identity is the tuple of every ID-shaped segment up to
// the last, not the last ID alone: /users/1/documents/9
// and /users/2/documents/9 are different objects under
// different parents, and keying on "9" alone fabricated a
// cross-identity write between them. ok is false when the
// path names no object or the recording is malformed.
// Same path on different origins is a different family —
// merging would fabricate cross-identity writes between
// unrelated objects.
func familyOf(rawURL string) (origin, template, collection, objectID, subaction string, ok bool) {
	origin, originOK := canonicalOrigin(rawURL)
	if !originOK {
		return "", "", "", "", "", false
	}
	segments := pathSegments(rawURL)
	last := -1
	canonical := make([]string, len(segments))
	lastSuffix := ""
	for i, seg := range segments {
		if id, suffix, isID := canonicalObjectID(seg); isID {
			canonical[i] = id
			last = i
			lastSuffix = suffix
		}
	}
	if last < 0 {
		return "", "", "", "", "", false
	}
	if last > 0 && isSensitiveCollection(segments[last-1]) {
		return "", "", "", "", "", false
	}
	// The custom action: the whole tail after the last
	// ID, or a :action suffix glued to the ID itself
	// (plus any tail behind it).
	// Case is preserved: actionTokens needs camelCase
	// boundaries (exportAll, exportAndDelete).
	if strings.HasPrefix(lastSuffix, ":") {
		subaction = lastSuffix[1:]
	}
	if last+1 < len(segments) {
		tail := strings.Join(segments[last+1:], "/")
		if subaction != "" {
			subaction += "/" + tail
		} else {
			subaction = tail
		}
	}
	parts := make([]string, 0, last+1)
	ids := []string{}
	for i := 0; i <= last; i++ {
		parts = append(parts, displaySegment(segments[i]))
		if canonical[i] != "" {
			ids = append(ids, canonical[i])
		} else if namedValueSegment(segments[i]) {
			// tenant=acme/docs/9 and tenant=globex/docs/9
			// are different objects: the template folds
			// the value to tenant={redacted}, so without
			// it in the tuple bob's globex write
			// fabricated a cross-identity success on
			// alice's acme object (review 2026-12-28
			// second pass). Hashed: the tuple keys
			// identity, never prints. A credential pair
			// (session=…) is not object identity and
			// stays out, so rotating it cannot split
			// one object.
			sum := sha256.Sum256([]byte(segments[i]))
			ids = append(ids, "seg="+hex.EncodeToString(sum[:8]))
		}
	}
	collection = "/"
	if last > 0 {
		collection = displaySegment(segments[last-1])
	}
	return origin, "/" + strings.Join(parts, "/"), collection, strings.Join(ids, "\x00"), subaction, true
}

// displayOrigin redacts token-shaped host labels in a
// rendered origin (a secret riding in a subdomain); the
// family key keeps the real origin, so two token
// subdomains stay two families.
func displayOrigin(origin string) string {
	if containsSecretShape(origin) {
		return "{redacted}"
	}
	scheme, rest, found := strings.Cut(origin, "://")
	if !found {
		scheme, rest = "", strings.TrimPrefix(origin, "//")
	}
	host, port := rest, ""
	if i := strings.LastIndex(rest, ":"); i >= 0 && !strings.Contains(rest[i:], "]") {
		host, port = rest[:i], rest[i:]
	}
	if strings.HasPrefix(host, "[") {
		return origin
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if models.IsTokenPathSegment(label) ||
			(len(label) >= 16 && models.FoldPathSegment(label) != label) {
			labels[i] = "{redacted}"
		}
	}
	host = strings.Join(labels, ".")
	if scheme != "" {
		return scheme + "://" + host + port
	}
	return "//" + host + port
}

// displayTemplate bounds a rendered template; the
// family key keeps the full spelling so distinct
// families never merge through truncation.
func displayTemplate(template string) string {
	if len(template) <= 512 {
		return template
	}
	// Truncate on a rune boundary: a byte cut through a
	// multibyte segment rendered invalid UTF-8.
	cut := 500
	for cut > 0 && !utf8.RuneStart(template[cut]) {
		cut--
	}
	return template[:cut] + "/{redacted}"
}

// VerbStat is one state-changing verb's record within a
// family: attempts, outcomes, and the cross-identity split.
type VerbStat struct {
	Verb           string
	Attempts       int
	Successes      int
	Refusals       int
	CrossAttempts  int
	CrossSuccesses int
	CrossRefusals  int
	Identities     []string
}

// Family is one object family's action-level record: verb
// coverage, cross-identity write evidence, and the verdict.
// Origin is the canonical scheme://host[:port] the family was
// recorded on (empty for hostless recordings): the same
// template on two origins is two families, and Origin is
// what tells their records apart.
type Family struct {
	Origin                string
	Template              string
	Collection            string
	Objects               int
	Identities            []string
	Reads                 int
	Writes                int
	CrossWrites           int
	CrossWriteSuccesses   int
	CrossWriteRefusals    int
	RereadAfterCrossWrite bool
	Verbs                 []VerbStat
	Verdict               string
}

// detailSafe renders a caller-supplied Family field for
// Detail: lookalikes folded, controls/newlines flattened,
// secret shapes redacted — a hand-built Family must not be
// able to inject lines or leak a credential through Detail
// any more than a recorded one can.
func detailSafe(s string) string {
	if containsSecretShape(s) {
		return "{redacted}"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return foldLookalikeRune(r)
	}, s)
}

// Detail explains the family in one sentence.
func (f Family) Detail() string {
	verbs := []string{}
	seenVerbs := map[string]bool{}
	for _, v := range f.Verbs {
		// Only real state-changing verbs render, once
		// each; a read (GET/HEAD) or anything else in a
		// hand-built VerbStat is not write-coverage
		// evidence (review 2026-12-30 second pass).
		switch verb := normalizeMethod(v.Verb); verb {
		case "PUT", "PATCH", "DELETE", "POST", "PURGE":
			if !seenVerbs[verb] {
				seenVerbs[verb] = true
				verbs = append(verbs, verb)
			}
		}
	}
	// Counts that refute the verdict downgrade the claim
	// to inconclusive; negative counts clamp at zero
	// (review 2026-12-26). Positive counts refuting the
	// verdict outright — a recorded success under a
	// refused claim, cross writes under own-only — move
	// the claim to what the counts support (review
	// 2026-12-28). Zero counts are unset in a hand-built
	// struct, not refutation.
	verdict := f.Verdict
	switch verdict {
	case VerdictCrossWriteSucceeded:
		if f.CrossWriteSuccesses <= 0 {
			verdict = VerdictCrossWriteInconclusive
		}
	case VerdictCrossWriteRefused:
		switch {
		case f.CrossWrites <= 0:
			verdict = VerdictUnexercised
		case f.CrossWriteSuccesses > 0:
			verdict = VerdictCrossWriteSucceeded
		case f.CrossWriteRefusals > 0 &&
			f.CrossWriteRefusals < f.CrossWrites:
			// Some, not every, cross write refused:
			// inconclusive, not a proven check
			// (review 2026-12-30). Zero refusals
			// stays unset, as before.
			verdict = VerdictCrossWriteInconclusive
		}
	case VerdictCrossWriteInconclusive:
		switch {
		case f.CrossWrites <= 0:
			verdict = VerdictUnexercised
		case f.CrossWriteSuccesses > 0:
			verdict = VerdictCrossWriteSucceeded
		case f.CrossWriteRefusals > 0 &&
			f.CrossWriteRefusals == f.CrossWrites:
			verdict = VerdictCrossWriteRefused
		}
	case VerdictOwnOnly:
		switch {
		case f.Writes <= 0:
			verdict = VerdictUnexercised
		case f.CrossWriteSuccesses > 0:
			verdict = VerdictCrossWriteSucceeded
		case f.CrossWrites > 0:
			verdict = VerdictCrossWriteInconclusive
		}
	case VerdictUnexercised:
		if f.CrossWriteSuccesses > 0 {
			verdict = VerdictCrossWriteSucceeded
		} else if f.CrossWrites > 0 {
			verdict = VerdictCrossWriteInconclusive
		} else if f.Writes > 0 {
			verdict = VerdictOwnOnly
		}
	}
	clamp := func(n int) int {
		if n < 0 {
			return 0
		}
		return n
	}
	// A hand-built template carrying a raw object ID must
	// not print it: ID-shaped segments fold to {id}
	// exactly as Analyze renders them, and a token-shaped
	// origin label redacts (review 2026-12-28;
	// enumeration Detail re-folds its family segments).
	parts := strings.Split(detailSafe(f.Template), "/")
	for i, part := range parts {
		if part == "" || part == "{id}" || part == "{redacted}" {
			continue
		}
		if credentialPairSegment(part) {
			// Analyze redacts a password=/token=
			// segment; a hand-built template carrying
			// one must not print the value (review
			// 2026-12-28 second pass).
			parts[i] = "{redacted}"
		} else if _, _, isID := canonicalObjectID(part); isID {
			parts[i] = "{id}"
		}
	}
	template := strings.Join(parts, "/")
	if f.Origin != "" {
		template = displayOrigin(detailSafe(f.Origin)) + template
	}
	coverage := "no state-changing verb was ever exercised"
	if len(verbs) > 0 {
		coverage = "state-changing verbs exercised: " + strings.Join(verbs, ", ")
	}
	switch verdict {
	case VerdictCrossWriteSucceeded:
		reread := "and no later re-read by another identity verified the change"
		if f.RereadAfterCrossWrite {
			reread = "and a later re-read by another identity followed it"
		}
		return fmt.Sprintf("%s: %d cross-identity write(s) returned 2xx on objects another identity also touched (%s); %s — ownership is not proven by recordings, the oracle must confirm the change from the owner's account", template, clamp(f.CrossWriteSuccesses), coverage, reread)
	case VerdictCrossWriteRefused:
		return fmt.Sprintf("%s: %d cross-identity write(s) attempted, every one refused (401/403/404) — evidence a check exists on the write path (%s)", template, clamp(f.CrossWrites), coverage)
	case VerdictCrossWriteInconclusive:
		return fmt.Sprintf("%s: %d cross-identity write(s) attempted, none succeeded but not every one was refused — the non-refusal outcomes say nothing about the authorisation check (%s)", template, clamp(f.CrossWrites), coverage)
	case VerdictOwnOnly:
		return fmt.Sprintf("%s: %d write(s) observed, never on an object another identity also touched — the write path is untested cross-identity (%s)", template, clamp(f.Writes), coverage)
	default:
		return fmt.Sprintf("%s: %d read(s) observed and %s — the severe half of this family is uninventoried", template, clamp(f.Reads), coverage)
	}
}

// touch is one recorded exchange reduced to what the
// inventory needs, kept in recording order for the re-read
// check.
type touch struct {
	family   string
	object   string
	identity string
	method   string
	status   int
	location string
}

// Analyze inventories the action-level record of every object
// family in the recordings, in verdict-severity order, then
// template and origin order.
func Analyze(exchanges []models.Exchange) []Family {
	// First pass: reduce exchanges to anchored touches and
	// learn which identities touched each object without
	// being cleanly refused (see the package doc).
	touches := []touch{}
	collections := map[string]string{}
	objectIdentities := map[string]map[string]bool{}
	for _, ex := range exchanges {
		method := effectiveMethod(ex, normalizeMethod(ex.Method))
		if !isReadVerb(method) && !isWriteVerb(method) {
			continue
		}
		origin, template, collection, objectID, subaction, ok := familyOf(ex.URL)
		if !ok {
			continue
		}
		if dispatch := dispatchWriteMethod(ex); dispatch != "" &&
			(isReadVerb(method) || method == "POST") {
			method = dispatch
		} else if method == "POST" && isReadLikeSubaction(subaction) {
			method = "GET" // read-like custom action, not a write
		}
		if isReadVerb(method) && subaction != "" {
			// A state-changing subaction riding a safe
			// verb (GET /9/delete, the soft-delete shape)
			// exercised that write (lane M).
			for _, tok := range actionTokens(subaction) {
				if !writeActionWords[tok] {
					continue
				}
				switch tok {
				case "delete", "trash", "destroy", "remove", "purge", "deletion", "discard":
					method = "DELETE"
				default:
					method = "POST"
				}
				break
			}
		}
		familyKey := origin + "\x00" + template
		key := familyKey + "\x00" + objectID
		identity := normalizeLabel(ex.IdentityLabel)
		location, _ := models.HeaderValue(ex.ResponseHeaders, "Location")
		touches = append(touches, touch{
			family:   familyKey,
			object:   key,
			identity: identity,
			method:   method,
			status:   ex.Status,
			location: location,
		})
		collections[familyKey] = collection
		// Touch must succeed (review 2026-12-27): a
		// 500/302/400 touch is not ownership evidence.
		if identity != "" && (ex.Status >= 200 && ex.Status < 300 || ex.Status == 304) {
			if objectIdentities[key] == nil {
				objectIdentities[key] = map[string]bool{}
			}
			objectIdentities[key][identity] = true
		}
	}

	// Second pass: aggregate per family. A write is
	// cross-identity when some other identity also touched
	// the same object anywhere in the recordings without
	// being cleanly refused.
	type verbAgg struct {
		stat       VerbStat
		identities map[string]bool
	}
	type familyAgg struct {
		family     Family
		objects    map[string]bool
		identities map[string]bool
		verbs      map[string]*verbAgg
	}
	families := map[string]*familyAgg{}
	order := []string{}
	get := func(familyKey string) *familyAgg {
		fa, ok := families[familyKey]
		if !ok {
			origin, template, _ := strings.Cut(familyKey, "\x00")
			origin = displayOrigin(origin)
			fa = &familyAgg{
				family:     Family{Origin: origin, Template: displayTemplate(template), Collection: collections[familyKey]},
				objects:    map[string]bool{},
				identities: map[string]bool{},
				verbs:      map[string]*verbAgg{},
			}
			families[familyKey] = fa
			order = append(order, familyKey)
		}
		return fa
	}
	// Successful cross-identity writers per object, in
	// recording order, for the re-read check: a read by a
	// different labelled identity after such a write.
	crossWriters := map[string]map[string]bool{}
	for _, t := range touches {
		fa := get(t.family)
		fa.objects[t.object] = true
		if t.identity != "" {
			fa.identities[t.identity] = true
		}
		if isReadVerb(t.method) {
			fa.family.Reads++
			if t.identity != "" && (isSuccess(t.status) || t.status == 304 || t.status == 404 || t.status == 410) {
				// A 404/410 owner re-read after a cross
				// delete verifies the deletion exactly as
				// a readable soft-deleted row does (lane M).
				for writer := range crossWriters[t.object] {
					if writer != t.identity {
						fa.family.RereadAfterCrossWrite = true
						break
					}
				}
			}
			continue
		}
		fa.family.Writes++
		va, ok := fa.verbs[t.method]
		if !ok {
			va = &verbAgg{stat: VerbStat{Verb: t.method}, identities: map[string]bool{}}
			fa.verbs[t.method] = va
		}
		va.stat.Attempts++
		if t.identity != "" {
			va.identities[t.identity] = true
		}
		if isWriteSuccess(t) {
			va.stat.Successes++
		}
		if isRefusal(t.status) {
			va.stat.Refusals++
		}
		// An unlabelled write cannot be attributed
		// cross-identity: it may be the owner's own.
		cross := false
		if t.identity != "" {
			for other := range objectIdentities[t.object] {
				if other != t.identity {
					cross = true
					break
				}
			}
		}
		if !cross {
			continue
		}
		fa.family.CrossWrites++
		va.stat.CrossAttempts++
		if isWriteSuccess(t) {
			fa.family.CrossWriteSuccesses++
			va.stat.CrossSuccesses++
			if crossWriters[t.object] == nil {
				crossWriters[t.object] = map[string]bool{}
			}
			crossWriters[t.object][t.identity] = true
		}
		if isRefusal(t.status) {
			fa.family.CrossWriteRefusals++
			va.stat.CrossRefusals++
		}
	}
	out := []Family{}
	for _, familyKey := range order {
		fa := families[familyKey]
		f := fa.family
		f.Objects = len(fa.objects)
		f.Identities = displayKeys(fa.identities)
		for _, verb := range verbPriority {
			if va, ok := fa.verbs[verb]; ok {
				va.stat.Identities = displayKeys(va.identities)
				f.Verbs = append(f.Verbs, va.stat)
			}
		}
		switch {
		case f.CrossWriteSuccesses > 0:
			f.Verdict = VerdictCrossWriteSucceeded
		case f.CrossWrites > 0 && f.CrossWriteRefusals == f.CrossWrites:
			f.Verdict = VerdictCrossWriteRefused
		case f.CrossWrites > 0:
			f.Verdict = VerdictCrossWriteInconclusive
		case f.Writes > 0:
			f.Verdict = VerdictOwnOnly
		default:
			f.Verdict = VerdictUnexercised
		}
		out = append(out, f)
	}
	severity := map[string]int{
		VerdictCrossWriteSucceeded:    0,
		VerdictCrossWriteInconclusive: 1,
		VerdictCrossWriteRefused:      2,
		VerdictOwnOnly:                3,
		VerdictUnexercised:            4,
	}
	// Stable: families that tie on every rendered field
	// (e.g. distinct templates truncated to one display)
	// keep recording order instead of an arbitrary one.
	sort.SliceStable(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Origin != out[j].Origin {
			return out[i].Origin < out[j].Origin
		}
		return out[i].Collection < out[j].Collection
	})
	return out
}

func displayKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, displayLabel(k))
	}
	sort.Strings(out)
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("%", "%25", "/", "%2F", "\\", "%5C",
	"{", "%7B", "}", "%7D", "?", "%3F", "#", "%23",
	" ", "%20")
