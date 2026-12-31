package report

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Scrubbing and bounds (wave 53, 2026-12-17).
//
// Signal fields are derived from recorded traffic, so a
// hostile target — or a hand-edited signal — can carry a
// raw canary marker, a credential, or markup into a
// client report. The package doc always promised "no
// secret values", but rendering only escaped markup: a
// subject like https://user:pass@host/x?token=… or a
// detail quoting a bearer token was printed verbatim.
// Every dynamic string now passes through scrubField /
// scrubSubject before escaping:
//
//   - encoded spellings are normalised first (percent
//     and numeric-entity decoding of printable ASCII,
//     fullwidth forms, zero-width/format characters), so
//     b0la%2Dcanary%2D…, b0la&#45;canary&#45;… and a
//     zero-width-split marker are judged as the marker;
//   - canary markers, bearer/basic credentials, JWTs,
//     labelled secrets (api_key=…, "password": "…"),
//     known key prefixes, PEM blocks, emails and bare
//     token-shaped strings are replaced by fixed
//     placeholders, never partial echoes;
//   - URLs in prose and URL/path subjects go through
//     models.RedactURL/RedactPath: userinfo, query and
//     fragment dropped, token path segments folded;
//   - whitespace (including newlines, tabs, unicode line
//     separators) collapses to single spaces and control
//     / bidi-override characters are removed, so a field
//     cannot forge headings, table rows or loud markers;
//   - fields are truncated for display and the signal /
//     module / calibration lists are capped, with the
//     truncation stated on the report and summary counts
//     still covering the full input.
//
// Inputs are never mutated and output is deterministic:
// module rows sort by scrubbed name, signals and
// calibration rows keep caller order.

const (
	// maxFieldRunes bounds one rendered field.
	maxFieldRunes = 512
	// maxScanBytes bounds how much of a field is examined
	// for secrets; anything past it is cut before display
	// truncation, so a secret straddling the display cap
	// is still seen whole by the scrubber.
	maxScanBytes = 8192
	// maxSignalsRendered bounds rendered signal entries;
	// summary counts still cover every input signal.
	maxSignalsRendered = 1000
	// maxModuleRows bounds the per-module summary table.
	maxModuleRows = 100
	// maxCalibrationRows bounds the calibration table.
	maxCalibrationRows = 100
)

// fieldKey keys the per-render scrub caches without
// copying a potentially huge raw field into a new string.
type fieldKey struct {
	placeholder string
	raw         string
}

type cleanSignal struct {
	module  string
	verdict string
	subject string
	detail  string
	loud    bool
	// remediation is looked up from the original
	// module/verdict; it is an internal constant string,
	// escaped at render but never secret-scrubbed (its
	// prose legitimately mentions tokens and passwords).
	remediation string
}

type moduleCount struct {
	name  string
	count int
}

type cleanReport struct {
	signals           []cleanSignal // rendered, capped
	total             int
	loud              int
	modules           []moduleCount // sorted, capped
	moreModules       int
	moreModuleSignals int
	truncatedSignals  int
}

// prepare scrubs and bounds the signal list. Counts and
// the module summary cover the full input; only the
// rendered entries are capped.
func prepare(found []signals.Signal) cleanReport {
	r := cleanReport{total: len(found)}
	byModule := map[string]int{}
	moduleCache := map[string]string{}
	fieldCache := map[fieldKey]string{}
	subjectCache := map[string]string{}
	cachedField := func(raw, placeholder string) string {
		key := fieldKey{placeholder, raw}
		if v, ok := fieldCache[key]; ok {
			return v
		}
		v := scrubField(raw, placeholder)
		fieldCache[key] = v
		return v
	}
	for i, s := range found {
		if s.Loud {
			r.loud++
		}
		// Bound the per-module scan: module names are
		// short identifiers, and the summary must not
		// scrub an 8 KiB field per distinct module in a
		// huge input. Anything past the bound cannot
		// render (fields cap at 512 runes) and modules
		// differing only past it merge in the summary.
		// The cut is stated like every other field
		// truncation (review 2026-12-28), and the cache
		// key distinguishes a truncated module from an
		// exact-256-byte module sharing its prefix.
		moduleKey := s.Module
		moduleTruncated := false
		if len(moduleKey) > 256 {
			moduleKey = moduleKey[:256]
			moduleTruncated = true
		}
		cacheKey := moduleKey
		if moduleTruncated {
			cacheKey += "\x00truncated"
		}
		module, ok := moduleCache[cacheKey]
		if !ok {
			module = neutraliseClaimLabel(scrubField(moduleKey, "(no module)"))
			if moduleTruncated {
				module += " … [truncated]"
			}
			moduleCache[cacheKey] = module
		}
		byModule[module]++
		if i < maxSignalsRendered {
			subject, ok := subjectCache[s.Subject]
			if !ok {
				subject = neutraliseClaims(scrubSubject(s.Subject))
				subjectCache[s.Subject] = subject
			}
			r.signals = append(r.signals, cleanSignal{
				module:      module,
				verdict:     neutraliseClaimLabel(cachedField(s.Verdict, "(no verdict)")),
				subject:     subject,
				detail:      neutraliseClaims(cachedField(s.Detail, "(no detail)")),
				loud:        s.Loud,
				remediation: signals.Remediation(s.Module, s.Verdict),
			})
		}
	}
	if r.total > maxSignalsRendered {
		r.truncatedSignals = r.total - maxSignalsRendered
	}
	names := make([]string, 0, len(byModule))
	for name := range byModule {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		if i < maxModuleRows {
			r.modules = append(r.modules, moduleCount{name, byModule[name]})
		} else {
			r.moreModules++
			r.moreModuleSignals += byModule[name]
		}
	}
	return r
}

type cleanCalibration struct {
	label, precision, recall, f1 string
	tp, fp, fn, tn               int
}

func prepareCalibration(calibration []Calibration) ([]cleanCalibration, int) {
	rows := make([]cleanCalibration, 0, len(calibration))
	cache := map[fieldKey]string{}
	cached := func(raw, placeholder string) string {
		key := fieldKey{placeholder, raw}
		if v, ok := cache[key]; ok {
			return v
		}
		v := scrubField(raw, placeholder)
		cache[key] = v
		return v
	}
	for i, c := range calibration {
		if i >= maxCalibrationRows {
			break
		}
		tp, fp, fn, tn := clampCount(c.TP), clampCount(c.FP),
			clampCount(c.FN), clampCount(c.TN)
		rows = append(rows, cleanCalibration{
			// A calibration label is not a finding claim
			// either (wave-7 2026-12-26).
			label: neutraliseClaims(neutraliseClaimLabel(cached(c.Label, "(no label)"))),
			// Wave3 lane C: metric strings were echoed
			// after scrubbing only, so "1.000" beside
			// FP>0 (or free claim text) printed as a
			// scorecard figure. Validate shape and
			// arithmetic against the counts; anything
			// else renders as an em dash, never a claim.
			precision: cleanMetric(c.Precision, ratio(tp, fp)),
			recall:    cleanMetric(c.Recall, ratio(tp, fn)),
			f1:        cleanMetric(c.F1, f1Ratio(tp, fp, fn)),
			tp:        tp,
			fp:        fp,
			fn:        fn,
			tn:        tn,
		})
	}
	truncated := 0
	if len(calibration) > maxCalibrationRows {
		truncated = len(calibration) - maxCalibrationRows
	}
	return rows, truncated
}

// clampCount renders malformed negative counts as zero
// rather than printing a negative scanned/confusion
// count a client would read as data.
func clampCount(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// scrubField normalises, secret-scrubs and truncates one
// free-text field, substituting placeholder when nothing
// printable remains.
func scrubField(s, placeholder string) string {
	normalised, cut := normalise(s)
	out := truncateField(scrubSecrets(normalised), cut)
	if out == "" {
		return placeholder
	}
	return out
}

var knownMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
	"TRACE": true, "CONNECT": true,
}

// scrubSubject renders a signal subject safe: a
// "METHOD /path" or "METHOD https://…" subject keeps its
// method (upper-cased, padding collapsed) and redacts
// the target; a bare path/URL subject is redacted whole;
// anything else is scrubbed as prose.
func scrubSubject(s string) string {
	normalised, cut := normalise(s)
	if normalised == "" {
		return "(no subject)"
	}
	out := ""
	if method, rest, ok := strings.Cut(normalised, " "); ok &&
		knownMethods[strings.ToUpper(method)] &&
		(strings.HasPrefix(rest, "/") || strings.Contains(rest, "://")) {
		target, tail, _ := strings.Cut(rest, " ")
		out = strings.ToUpper(method) + " " + redactTarget(target)
		if tail != "" {
			out += " " + scrubSecrets(tail)
		}
	} else if strings.HasPrefix(normalised, "/") {
		target, tail, _ := strings.Cut(normalised, " ")
		out = redactTarget(target)
		if tail != "" {
			out += " " + scrubSecrets(tail)
		}
	} else if !strings.Contains(normalised, " ") && strings.Contains(normalised, "://") {
		out = models.RedactURL(normalised)
	} else {
		out = scrubSecrets(normalised)
	}
	// A marker or token can still ride a surviving path
	// segment or host label; judge the rendered form too.
	out = truncateField(scrubSecrets(out), cut)
	if out == "" {
		return "(no subject)"
	}
	return out
}

// redactTarget drops query and fragment and folds
// token-shaped path segments (and URL userinfo).
func redactTarget(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	out := ""
	if strings.Contains(target, "://") {
		out = models.RedactURL(target)
	} else {
		out = models.RedactPath(target)
	}
	parts := strings.Split(out, "/")
	for i, part := range parts {
		if part == "." || part == ".." {
			parts[i] = "{redacted}"
		}
	}
	return strings.Join(parts, "/")
}

// normalise bounds, repairs and canonicalises a field:
// scan cap, valid UTF-8, encoded-spelling decoding,
// fullwidth folding, control/bidi/format removal and
// whitespace collapse. It reports whether the scan cap
// cut the input.
func normalise(s string) (string, bool) {
	cut := false
	if len(s) > maxScanBytes {
		s = s[:maxScanBytes]
		cut = true
	}
	s = strings.ToValidUTF8(s, "�")
	for i := 0; i < 8; i++ {
		decoded := decodeEncoded(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= '！' && r <= '～': // fullwidth ASCII
			r = r - '！' + '!'
		case r == '　': // ideographic space
			r = ' '
		}
		switch {
		case isCombiningMark(r):
			// dropped: a combining accent spliced into a
			// label (p\u0301assword) renders as the label
			// and must be judged as it.
		case isFormatRune(r):
			// dropped: zero-width, bidi overrides, BOM,
			// soft hyphen — they only split markers or
			// spoof reading order.
		case unicode.IsSpace(r) || r < 0x20 || (r >= 0x7f && r <= 0x9f):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " "), cut
}

// isCombiningMark covers the combining diacritical
// blocks that splice into Latin/Greek labels. Indic and
// other script vowel signs (Mc/Mn outside these blocks)
// are left alone.
func isCombiningMark(r rune) bool {
	return (r >= 0x0300 && r <= 0x036f) ||
		(r >= 0x1ab0 && r <= 0x1aff) ||
		(r >= 0x1dc0 && r <= 0x1dff) ||
		(r >= 0x20d0 && r <= 0x20ff) ||
		(r >= 0xfe20 && r <= 0xfe2f)
}

func isFormatRune(r rune) bool {
	// Wave4: aligned with the SARIF fold list and widened
	// (variation selectors, tag characters, braille blank,
	// interlinear annotation, shorthand/musical format):
	// every invisible or blank-rendering rune that can
	// split a marker or label past the shape checks.
	switch {
	case r >= 0x200b && r <= 0x200f, // zero-width + directional marks
		r >= 0x202a && r <= 0x202e,   // bidi embeddings/overrides
		r >= 0x2060 && r <= 0x206f,   // word joiner, invisible operators, isolates
		r >= 0x180b && r <= 0x180f,   // Mongolian free variation selectors
		r >= 0x17b4 && r <= 0x17b5,   // Khmer inherent vowels
		r >= 0xfe00 && r <= 0xfe0f,   // variation selectors
		r >= 0xe0000 && r <= 0xe01ef, // tag characters + VS supplement
		r >= 0xfff9 && r <= 0xfffc,   // interlinear annotation / object replacement
		r >= 0x1bca0 && r <= 0x1bca3, // shorthand format controls
		r >= 0x1d173 && r <= 0x1d17a, // musical format controls
		r == 0xfeff, r == 0x00ad, r == 0x061c, r == 0x034f,
		r == 0x115f, r == 0x1160, r == 0x2800, // braille blank
		r == 0x3164, r == 0xffa0:
		return true
	}
	return false
}

var numericEntityRe = regexp.MustCompile(`&#([xX][0-9a-fA-F]+|[0-9]+);?`)

// namedEntities covers separator spellings that could
// hide a label/marker boundary. Markup entities such as
// &lt; are deliberately left alone: they are inert text
// and the renderers escape the ampersand.
var namedEntities = map[string]string{
	"&amp;": "&", "&hyphen;": "-", "&lowbar;": "_",
	"&equals;": "=", "&colon;": ":", "&sol;": "/",
	"&period;": ".", "&commat;": "@", "&quest;": "?",
	"&num;": "#", "&percnt;": "%", "&plus;": "+",
	"&semi;": ";", "&comma;": ",", "&lpar;": "(",
	"&rpar;": ")", "&lsqb;": "[", "&rsqb;": "]",
	"&lcub;": "{", "&rcub;": "}", "&verbar;": "|",
	"&bsol;": "\\", "&quot;": "\"", "&apos;": "'",
	"&grave;": "`", "&Hat;": "^", "&tilde;": "~",
	"&dollar;": "$", "&excl;": "!", "&ast;": "*",
	"&nbsp;": " ",
}

// decodeEncoded decodes one pass of percent-escapes and
// HTML entities that spell printable ASCII, so encoded
// secrets are judged in decoded form. Non-ASCII
// percent bytes (e.g. UTF-8 sequences) stay encoded.
func decodeEncoded(s string) string {
	if !strings.ContainsAny(s, "%&\\") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == '\\' && i+2 < len(s) && s[i+1] == 'u' && s[i+2] == '{' {
			// JS code-point escape: \u{70}assword.
			if end := strings.IndexByte(s[i:], '}'); end > 3 && end <= 10 {
				if v, err := strconv.ParseInt(s[i+3:i+end], 16, 32); err == nil &&
					v >= 0x20 && v <= 0x7e {
					b.WriteByte(byte(v))
					i += end + 1
					continue
				}
			}
		}
		if c == '\\' && i+1 < len(s) &&
			(s[i+1] == 'u' || s[i+1] == 'x' || s[i+1] == 'U') {
			// JSON/JS escape spellings (\u0070assword,
			// password\u003d…) are judged decoded, like
			// percent and entity spellings.
			n := 4
			if s[i+1] == 'x' {
				n = 2
			}
			if s[i+1] == 'U' {
				n = 8
			}
			if i+2+n <= len(s) {
				if v, err := strconv.ParseInt(s[i+2:i+2+n], 16, 32); err == nil &&
					v >= 0x20 && v <= 0x7e {
					b.WriteByte(byte(v))
					i += 2 + n
					continue
				}
			}
		}
		if c == '%' && i+2 < len(s) {
			if hi, ok1 := hexVal(s[i+1]); ok1 {
				if lo, ok2 := hexVal(s[i+2]); ok2 {
					if v := hi<<4 | lo; v >= 0x20 && v <= 0x7e {
						b.WriteByte(byte(v))
						i += 3
						continue
					}
				}
			}
		}
		if c == '&' {
			if loc := numericEntityRe.FindStringSubmatchIndex(s[i:]); loc != nil && loc[0] == 0 {
				raw := s[i+loc[2] : i+loc[3]]
				var v int64
				var err error
				if raw[0] == 'x' || raw[0] == 'X' {
					v, err = strconv.ParseInt(raw[1:], 16, 32)
				} else {
					v, err = strconv.ParseInt(raw, 10, 32)
				}
				if err == nil && v >= 0x20 && v <= 0x7e {
					b.WriteByte(byte(v))
					i += loc[1]
					continue
				}
			}
			matched := false
			for entity, repl := range namedEntities {
				if strings.HasPrefix(s[i:], entity) {
					b.WriteString(repl)
					i += len(entity)
					matched = true
					break
				}
			}
			if matched {
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func hexVal(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

var (
	pemRe = regexp.MustCompile(
		`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
	urlRe = regexp.MustCompile(
		`(?i)(?:[a-z][a-z0-9+.-]{1,30}://|//)[^\s<>"'\)\]]+`)
	canaryRe = regexp.MustCompile(
		`(?i)\bb0la[-_. ]?canary[-_. ]?[0-9a-f]{8,}`)
	bearerRe = regexp.MustCompile(
		`(?i)\b(bearer|basic|digest|negotiate|ntlm|token|apikey|api[-_. ]?key)(?:\s*[:=]\s*|\s+)[A-Za-z0-9._~+/=-]{4,}`)
	// Unsigned JWTs (empty signature part) and PASETO
	// tokens are credentials too.
	jwtRe = regexp.MustCompile(
		`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.(?:[A-Za-z0-9_-]{8,})?` +
			`|\bv[1-4]\.(?:local|public)\.[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)?`)
	prefixRe = regexp.MustCompile(
		`\b(?:sk-[A-Za-z0-9_-]{8,}|sk_live_[A-Za-z0-9]{8,}|sk_test_[A-Za-z0-9]{8,}` +
			`|rk_live_[A-Za-z0-9]{8,}|rk_test_[A-Za-z0-9]{8,}` +
			`|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}` +
			`|glpat-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|xapp-[A-Za-z0-9-]{8,}` +
			`|hf_[A-Za-z0-9]{8,}|npm_[A-Za-z0-9]{8,}|pypi-[A-Za-z0-9_-]{8,}` +
			`|dop_v1_[A-Za-z0-9]{8,}|gsk_[A-Za-z0-9]{8,}` +
			`|SG\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}` +
			`|ya29\.[A-Za-z0-9_-]{8,}|GOCSPX-[A-Za-z0-9_-]{8,}` +
			`|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{10,}` +
			`|AGE-SECRET-KEY-1[0-9A-Z]{20,}|shpat_[A-Za-z0-9]{8,}` +
			`|sq0atp-[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9]{8,}` +
			`|lin_api_[A-Za-z0-9]{8,}|pplx-[A-Za-z0-9]{8,}|tvly-[A-Za-z0-9]{8,}` +
			`|whsec_[A-Za-z0-9]{8,})`)
	// RE2 has no backreferences or lookbehind, so the
	// non-word prefix before the label is captured and
	// re-emitted. Wave4: compound keys (aws_secret_access_key,
	// x-signature, webhook_secret) via separator-terminated
	// prefix segments; backslash-escaped JSON quotes;
	// "password is …" prose form; passphrase/pin/cvv/
	// signature/auth/access-key labels.
	// Wave30 (second pass): glued camel/lowercase prefixes
	// (userPassword, csrfmiddlewaretoken, jsessionid) and
	// camel/separator suffixes (passwordHash, password_hash,
	// tokenValue) are the same label — a lowercase suffix
	// (secretary, tokenizer, author, sidebar) still cannot
	// match, so ordinary words survive. Session-cookie names
	// (sid, JSESSIONID, PHPSESSID, connect.sid), one-time /
	// verification / backup codes, account/license/
	// encryption/master keys, remember-me, nonce, Digest
	// response and PII labels (phone/passport/cnic/ssn/iban)
	// join the label set.
	labelledRe = regexp.MustCompile(
		`(?i)((?:^|[^A-Za-z0-9_])(?:[A-Za-z0-9]+[-_.])*(?:[A-Za-z]+)?)(\\?")?` +
			`((?:www-authenticate|proxy-authenticate|authorization|set-cookie|cookie` +
			`|verification[-_. ]?code|one[-_. ]?time[-_. ]?(?:code|password|pin)` +
			`|backup[-_. ]?code|recovery[-_. ]?code|auth[-_. ]?code|mfa[-_. ]?code` +
			`|passcode|access[-_. ]?code|login[-_. ]?code` +
			`|(?:security|confirmation|sms|email|authenticator)[-_. ]?code` +
			`|api[-_. ]?key|access[-_. ]?token|refresh[-_. ]?token|id[-_. ]?token` +
			`|client[-_. ]?secret|private[-_. ]?key|signing[-_. ]?key` +
			`|encryption[-_. ]?key|account[-_. ]?key|license[-_. ]?key` +
			`|activation[-_. ]?key|product[-_. ]?key|master[-_. ]?key|ssh[-_. ]?key` +
			`|access[-_. ]?key|secret[-_. ]?key` +
			`|session[-_. ]?id|jsessionid|phpsessid|sessid|sid|session` +
			`|csrf(?:[-_. ]?token)?|remember[-_. ]?me|passphrase|pass[-_. ]?word|password` +
			`|passwd|pwd|credentials?|secret|token` +
			`|otp|totp|hotp|pin|cvv|cvc|signature|sig|auth|nonce|response` +
			`|phone|mobile|telephone|passport|cnic|ssn|iban` +
			`)(?:s)?(?:(?-i:[A-Z])[A-Za-z0-9]*|[-_.][A-Za-z0-9]+|hash|value|cookie|header|field|key)*)` +
			`(\\?")?(\s*[:=]\s*|\s+(?:is\s+)?)` +
			`(\\?"[^"]*\\?"|\\?'[^']*\\?'|[^\s,;|)\]}"']+)`)
	headerRe = regexp.MustCompile(
		`(?i)\b(set-cookie|cookie|proxy-authorization|authorization|www-authenticate|proxy-authenticate)(\s*:\s*)(\S.*)?$`)
	opaqueURIRe = regexp.MustCompile(
		`(?i)\b(?:javascript|data|file|vbscript|tel|mailto|sms):[^\s"'<>]+`)
	userinfoRe = regexp.MustCompile(
		`\b[A-Za-z0-9._%+-]+:[^\s@/"'<>]{3,}@(?:localhost|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?:/[^\s"'<>]*)?`)
	// XML element text is a labelled value too:
	// <password>…</password>, <userPassword>…</…>.
	xmlSecretRe = regexp.MustCompile(
		`(?i)<\s*((?:[A-Za-z0-9]+:)?[A-Za-z]*(?:password|passwd|pwd|passphrase` +
			`|secret|token|api[-_]?key|access[-_]?token|client[-_]?secret` +
			`|private[-_]?key|account[-_]?key|session[-_]?id|sid|credential` +
			`|signature|otp|totp|pin|cvv|nonce|verification[-_]?code)[A-Za-z]*)` +
			`\s*(?:\s[^>]*)?>[^<]+</\s*[^>]+>`)
	cardRe = regexp.MustCompile(`\b\d(?:[ .-]?\d){12,18}\b`)
	ssnRe  = regexp.MustCompile(`\b\d{3}[- .]\d{2}[- .]\d{4}\b`)
	// IBANs print grouped in fours and in either case.
	ibanRe       = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?\b`)
	cnicRe       = regexp.MustCompile(`\b\d{5}[- ]\d{7}[- ]\d\b`)
	phoneRe      = regexp.MustCompile(`\+\d{1,3}(?:[ -]\d{2,7}){1,4}\b`)
	queryParamRe = regexp.MustCompile(
		`(?i)([?&#](?:code|sig|signature|key|auth|session|sid|csrf|otp|pin|cvv|token|password|secret|state)=)[^&\s"'<>\]]+`)
	emailRe = regexp.MustCompile(
		`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	genericTokenRe = regexp.MustCompile(
		`[A-Za-z0-9][A-Za-z0-9+/_=-]{23,}`)
	loudForgeryRe = regexp.MustCompile(`(?i)\[\s*loud\s*\]`)
)

// labelStoplist values are prose, not secrets:
// "token: missing" must stay readable.
var labelStoplist = map[string]bool{
	"missing": true, "absent": true, "none": true,
	"null": true, "nil": true, "true": true, "false": true,
	"present": true, "observed": true, "required": true,
	"invalid": true, "expired": true, "redacted": true,
	"unknown": true, "empty": true, "unset": true,
	"n/a": true, "yes": true, "no": true, "verified": true,
	"valid": true, "checked": true, "ok": true,
	"bearer": true, "basic": true,
}

// scrubSecrets replaces secret-shaped substrings with
// fixed placeholders. It assumes normalised input
// (single-spaced, decoded spellings).
func scrubSecrets(s string) string {
	// Wave3 lane C: email/userinfo shapes first — the
	// sensitive-word fold below leet-mangled an address
	// containing a sensitive word
	// (alice.private@example.test ->
	// aliceprivateaexampletest), destroying the email
	// shape before emailRe could redact it and leaving
	// the readable local part in the report.
	if strings.Contains(s, "@") {
		s = userinfoRe.ReplaceAllString(s, "[redacted]")
		s = emailRe.ReplaceAllString(s, "[redacted-email]")
	}
	// Trigger guards keep the wide alternation regexes
	// off fields that cannot match them (a 8 KiB field
	// of filler must not cost a full NFA scan per rule).
	s = foldIfSensitive(s)
	lower := strings.ToLower(s)
	if strings.Contains(lower, "private key") {
		s = pemRe.ReplaceAllString(s, "[redacted-private-key]")
	}
	if strings.Contains(s, "<") {
		s = xmlSecretRe.ReplaceAllString(s, "<$1>[redacted]</$1>")
		lower = strings.ToLower(s)
	}
	if containsAny(lower, "cookie", "authorization", "authenticate") {
		// Whole header value: every cookie pair and
		// every Digest parameter is as secret as the
		// first (the SARIF rule); a stoplist first word
		// ("Authorization: missing …") stays prose.
		s = headerRe.ReplaceAllStringFunc(s, scrubHeaderMatch)
		lower = strings.ToLower(s)
	}
	if containsAny(lower, "javascript:", "data:", "file:",
		"vbscript:", "tel:", "mailto:", "sms:") {
		s = opaqueURIRe.ReplaceAllString(s, "[redacted]")
		lower = strings.ToLower(s)
	}
	if strings.Contains(s, "://") || strings.Contains(s, "//") {
		s = urlRe.ReplaceAllStringFunc(s, scrubURLMatch)
		lower = strings.ToLower(s)
	}
	if strings.Contains(lower, "canary") {
		s = canaryRe.ReplaceAllString(s, "[redacted-canary]")
	}
	if containsAny(lower, "bearer", "basic", "digest", "negotiate", "ntlm", "token", "apikey", "api-key", "api_key", "api key") {
		s = bearerRe.ReplaceAllStringFunc(s, scrubBearerMatch)
	}
	if strings.Contains(s, "eyJ") {
		s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	}
	if containsAny(lower, "sk-", "sk_live", "sk_test", "rk_live", "rk_test",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
		"xox", "xapp-", "hf_", "npm_", "pypi-", "dop_v1_", "gsk_",
		"sg.", "ya29.", "gocspx-", "akia", "asia", "abia", "acca", "aiza",
		"age-secret-key-", "shpat_", "sq0atp-", "xai-", "lin_api_", "pplx-", "tvly-", "whsec_") {
		s = prefixRe.ReplaceAllString(s, "[redacted]")
	}
	// The stem list must cover every labelledRe label:
	// pass-word/pass word via "pass", one-time/mfa code
	// via "code"/"mfa", product key via "product"
	// (review 2026-12-28 third pass — those labels leaked
	// whenever the value carried no trigger word itself).
	if containsAny(lower, "authorization", "authenticate", "cookie", "api", "access",
		"refresh", "id_token", "id-token", "id token", "client",
		"private", "token", "pass", "code", "product", "mfa", "pwd",
		"secret", "session", "sessid", "sid", "csrf", "credential", "otp",
		"totp", "hotp", "pin", "cvv", "cvc", "signature", "sig", "auth",
		"signing", "verification", "backup", "recovery", "license",
		"encryption", "account", "activation", "master", "ssh",
		"remember", "nonce", "response", "phone", "mobile", "login",
		"telephone", "passport", "cnic", "ssn", "iban", "middleware") {
		s = labelledRe.ReplaceAllStringFunc(s, scrubLabelledMatch)
	}
	if strings.ContainsAny(s, "?&#") && strings.Contains(s, "=") {
		s = queryParamRe.ReplaceAllString(s, "$1[redacted]")
	}
	if strings.Contains(s, "@") {
		s = userinfoRe.ReplaceAllString(s, "[redacted]")
		s = emailRe.ReplaceAllString(s, "[redacted-email]")
	}
	s = scrubPII(s)
	if len(s) >= 20 {
		s = genericTokenRe.ReplaceAllStringFunc(s, scrubGenericToken)
	}
	if strings.Contains(s, "[") {
		s = loudForgeryRe.ReplaceAllString(s, "[loud ]")
	}
	return s
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// scrubURLMatch renders a URL found in prose through
// models.RedactURL (userinfo/query/fragment dropped).
// A protocol-relative match with no authority shape
// (a "// comment") is left as prose.
func scrubURLMatch(match string) string {
	trimmed := strings.TrimRight(match, ".,;:!?")
	trailing := match[len(trimmed):]
	if strings.HasPrefix(trimmed, "//") {
		authority := trimmed[2:]
		if i := strings.IndexAny(authority, "/?#"); i >= 0 {
			authority = authority[:i]
		}
		if !strings.ContainsAny(authority, "@.") {
			return match
		}
	}
	return models.RedactURL(trimmed) + trailing
}

func scrubLabelledMatch(match string) string {
	parts := labelledRe.FindStringSubmatch(match)
	if parts == nil {
		return match
	}
	prefix, quote, label, closeQuote, sep, value :=
		parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
	bare := strings.Trim(value, "\\\"'")
	if strings.HasPrefix(bare, "[redacted") {
		return match
	}
	if labelStoplist[strings.ToLower(bare)] {
		return match
	}
	if strings.HasPrefix(strings.ToLower(label), "response") &&
		isAllDigits(bare) {
		// "response: 200" is a status, not a Digest value.
		return match
	}
	strong := strings.ContainsAny(sep, ":=")
	if !strong {
		switch strings.ToLower(label) {
		case "iban", "ssn", "cnic":
			// Space form is judged by the validating
			// PII pass, so an invalid IBAN/SSN in prose
			// stays readable and a valid one still goes.
			return match
		}
	}
	if !strong && !secretishValue(bare) &&
		!numericCodeLabel(label, bare) {
		// "token missing", "secret question": prose.
		return match
	}
	if len(bare) < 3 {
		return match
	}
	return prefix + quote + label + closeQuote + sep + "[redacted]"
}

// secretishValue judges the space-separated labelled
// form ("password hunter2…"): long, or mixing digits /
// case / symbols. Plain dictionary words stay prose.
func isAllDigits(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

func secretishValue(v string) bool {
	if len(v) >= 16 {
		return true
	}
	if len(v) < 8 {
		return false
	}
	var digit, upper, lower, symbol bool
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		default:
			symbol = true
		}
	}
	return digit || symbol || (upper && lower)
}

// scrubGenericToken folds a bare token-shaped string:
// 32+ hex with a letter, or a long mixed-class
// base64/base64url shape. Slugs, snake_case verdicts
// and UUIDs are route/identifier structure, not tokens.
func scrubGenericToken(candidate string) string {
	core := strings.TrimRight(candidate, "=_-")
	if isUUIDShape(core) {
		return candidate
	}
	separators := strings.Count(core, "-") + strings.Count(core, "_")
	if separators > 2 {
		// Lane W: a split token (Ab3-xY9-pQ7-…) hides
		// behind its separators; a slug does not.
		if splitTokenShape(core) {
			return "[redacted]"
		}
		return candidate
	}
	var digit, upper, lower, hexLetter, nonHex bool
	distinct := map[byte]bool{}
	for i := 0; i < len(core); i++ {
		c := core[i]
		distinct[c] = true
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'f':
			lower, hexLetter = true, true
		case c >= 'A' && c <= 'F':
			upper, hexLetter = true, true
		case c >= 'g' && c <= 'z':
			lower, nonHex = true, true
		case c >= 'G' && c <= 'Z':
			upper, nonHex = true, true
		}
	}
	switch {
	case !nonHex && len(core) >= 32 && hexLetter:
		return "[redacted]"
	case len(core) >= 32 && digit && upper && lower:
		return "[redacted]"
	case len(core) >= 32 && upper && lower && len(distinct) >= 12:
		// A long mixed-case string with this alphabet
		// breadth is a token (or a WireGuard-style key
		// with no digit), not a camelCase route word.
		return "[redacted]"
	case len(core) >= 40 && digit && (upper || lower) && len(distinct) >= 10:
		return "[redacted]"
	}
	// A shorter base64 blob that actually decodes to
	// secret-sized material (an encoded credential pair
	// is the classic) does not survive on length alone.
	if len(core) >= 20 && upper && lower && digit {
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			if raw, err := enc.DecodeString(core); err == nil && len(raw) >= 14 {
				return "[redacted]"
			}
		}
	}
	return candidate
}

func isUUIDShape(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if _, ok := hexVal(s[i]); !ok {
				return false
			}
		}
	}
	return true
}

// truncateField caps a scrubbed field for display,
// stating the truncation. Scrubbing ran on the longer
// scan window first, so no partial secret can straddle
// the display boundary.
func truncateField(s string, scanCut bool) string {
	if utf8.RuneCountInString(s) <= maxFieldRunes {
		if scanCut && s != "" {
			return s + " … [truncated]"
		}
		return s
	}
	runes := []rune(s)
	return string(runes[:maxFieldRunes]) + " … [truncated]"
}

// scrubHeaderMatch redacts a whole Cookie/Authorization
// header value (rest of the normalised field), keeping
// stoplist prose ("Authorization: missing on /admin").
func scrubHeaderMatch(match string) string {
	parts := headerRe.FindStringSubmatch(match)
	if parts == nil {
		return match
	}
	first := strings.Fields(parts[3])
	if len(first) == 0 || labelStoplist[strings.ToLower(
		strings.Trim(first[0], "\"';,"))] {
		return match
	}
	return parts[1] + parts[2] + "[redacted]"
}

// numericCodeLabel: "pin 4829" / "otp 847291" space forms
// are codes even though a short digit string is not
// secretish on its own.
func numericCodeLabel(label, value string) bool {
	lower := strings.ToLower(label)
	code := strings.Contains(lower, "code")
	for _, prefix := range []string{"pin", "cvv", "cvc", "otp", "totp", "hotp"} {
		if strings.HasPrefix(lower, prefix) {
			code = true
		}
	}
	if !code {
		return false
	}
	if len(value) < 3 || len(value) > 8 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// scrubPII folds payment-card, SSN and IBAN shapes that
// validate (Luhn / SSA ranges / mod-97), so ordinary
// order numbers, dates and slugs survive.
func scrubPII(s string) string {
	if strings.ContainsAny(s, "0123456789") {
		s = cardRe.ReplaceAllStringFunc(s, func(m string) string {
			if validCard(m) {
				return "[redacted-card]"
			}
			return m
		})
		s = ssnRe.ReplaceAllStringFunc(s, func(m string) string {
			if validSSN(m) {
				return "[redacted-ssn]"
			}
			return m
		})
		s = ibanRe.ReplaceAllStringFunc(s, func(m string) string {
			if validIBAN(m) {
				return "[redacted-iban]"
			}
			return m
		})
		s = cnicRe.ReplaceAllString(s, "[redacted-cnic]")
	}
	if strings.Contains(s, "+") {
		s = phoneRe.ReplaceAllStringFunc(s, func(m string) string {
			digits := 0
			for i := 0; i < len(m); i++ {
				if m[i] >= '0' && m[i] <= '9' {
					digits++
				}
			}
			if digits >= 10 && digits <= 15 {
				return "[redacted-phone]"
			}
			return m
		})
	}
	return s
}

func validCard(m string) bool {
	var digits []int
	for i := 0; i < len(m); i++ {
		if m[i] >= '0' && m[i] <= '9' {
			digits = append(digits, int(m[i]-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 ||
		digits[0] < 2 || digits[0] > 6 {
		return false
	}
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if (len(digits)-i)%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func validSSN(m string) bool {
	area := int(m[0]-'0')*100 + int(m[1]-'0')*10 + int(m[2]-'0')
	group := int(m[4]-'0')*10 + int(m[5]-'0')
	serial := int(m[7]-'0')*1000 + int(m[8]-'0')*100 +
		int(m[9]-'0')*10 + int(m[10]-'0')
	return area != 0 && area != 666 && area < 900 &&
		group != 0 && serial != 0
}

func validIBAN(m string) bool {
	m = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(m))
	if len(m) < 15 || len(m) > 34 {
		return false
	}
	rem := 0
	for _, c := range m[4:] + m[:4] {
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			v := int(c-'A') + 10
			rem = (rem*10 + v/10) % 97
			rem = (rem*10 + v%10) % 97
		}
	}
	return rem == 1
}

// foldIfSensitive folds lookalike spellings (Cyrillic/
// Greek confusables, circled and mathematical letters,
// small caps) to ASCII, word by word, but only for a
// word whose folded form carries a sensitive label or
// marker — ordinary non-Latin prose in the same field
// is never mangled.
func foldIfSensitive(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); {
		if !isWordRuneForFold(runes[i]) {
			b.WriteRune(runes[i])
			i++
			continue
		}
		j := i
		for j < len(runes) && isWordRuneForFold(runes[j]) {
			j++
		}
		word := string(runes[i:j])
		if folded, ok := sensitiveFold(word); ok {
			b.WriteString(folded)
		} else {
			b.WriteString(word)
		}
		i = j
	}
	return b.String()
}

func isWordRuneForFold(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) ||
		r == '-' || r == '_' || r == '.' || r == '@' || r == '$'
}

// sensitiveFold returns the ASCII form of a word when
// that form carries a sensitive label: lookalike folding
// (Cyrillic/Greek/circled/math/small-caps), separator
// stripping (pass-word, pass.word, session.id) and
// leetspeak (passw0rd, p@ssword, $ecret) are all the
// label a reader sees. Ordinary words are untouched.
func sensitiveFold(word string) (string, bool) {
	folded, changed := foldLookalikes(word)
	if changed && sensitiveFoldedWord(folded) {
		return folded, true
	}
	if strings.Contains(strings.ToLower(folded), "canary") {
		// Leet/stripping would mangle the marker itself
		// (b0la -> bola) past the canary pass.
		return word, false
	}
	stripped := strings.NewReplacer("-", "", "_", "", ".", "").Replace(folded)
	leet := strings.NewReplacer(
		"0", "o", "1", "i", "3", "e", "4", "a",
		"5", "s", "7", "t", "@", "a", "$", "s").Replace(stripped)
	if leet != stripped && sensitiveFoldedWord(leet) {
		return leet, true
	}
	// Separator stripping only when it lands exactly on
	// a label (pass-word, session.id, api.key): ordinary
	// compound labels (verification_code, license_key)
	// keep their spelling for the labelled pass.
	if stripped != word && exactSensitiveLabel(stripped) &&
		!compoundLabelSpelling(word) {
		return stripped, true
	}
	return word, false
}

func exactSensitiveLabel(s string) bool {
	switch strings.ToLower(s) {
	case "password", "passwd", "passphrase", "secret", "token",
		"apikey", "sessionid", "authorization", "cookie",
		"credential", "credentials", "signature", "bearer",
		"privatekey", "secretkey", "accesskey", "authtoken",
		"accesstoken", "refreshtoken", "clientsecret", "canary":
		return true
	}
	return false
}

// compoundLabelSpelling reports whether a separated
// word is already a normal compound label (api_key,
// auth-token, session.id, pass-word): the labelled pass
// owns those spellings, folding must not mangle them.
// Arbitrary splits (sec-ret, tok-en) are not compound
// spellings and still fold to the exact label.
func compoundLabelSpelling(word string) bool {
	parts := strings.FieldsFunc(strings.ToLower(word), func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		switch part {
		case "api", "key", "auth", "token", "client", "secret",
			"session", "id", "pass", "word", "private", "access",
			"refresh", "signing", "encryption", "account",
			"license", "master", "verification", "code",
			"backup", "recovery", "remember", "me", "csrf",
			"credential", "credentials", "signature", "bearer",
			"password", "passwd", "passphrase", "cookie",
			"authorization", "sid", "nonce", "otp", "totp":
		default:
			return false
		}
	}
	return true
}

func sensitiveFoldedWord(folded string) bool {
	lower := strings.ToLower(folded)
	switch lower {
	case "api", "otp", "totp", "pin", "cvv", "cvc", "sig", "auth",
		"sid", "nonce", "iban", "cnic", "ssn", "phone":
		return true
	}
	for _, w := range []string{"password", "passwd", "passphrase",
		"secret", "token", "canary", "authorization", "cookie",
		"credential", "session", "private", "bearer", "apikey",
		"api-key", "api_key", "signature", "verification",
		"accountkey", "licensekey", "encryptionkey", "remember",
		"passport", "middleware", "jsessionid", "phpsessid"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

var confusableLatin = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041d': 'H',
	'\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
	'\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03bf': 'o',
	'\u03c1': 'p', '\u03c4': 't', '\u03c7': 'x',
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
	'\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
	'\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u',
	'\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u0405': 'S', '\u0455': 's', '\u0408': 'J', '\u0458': 'j',
	'\u04ba': 'H', '\u04bb': 'h', '\u0585': 'o', '\u03b2': 'B',
	'\u03ba': 'k', '\u03bd': 'v', '\u03c5': 'u', '\u03c9': 'w',
	'\u0433': 'r', '\u0454': 'e',
}

func foldLookalikes(s string) (string, bool) {
	changed := false
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		mapped := r
		switch {
		case r >= 0x24b6 && r <= 0x24cf: // circled A-Z
			mapped = 'A' + (r - 0x24b6)
		case r >= 0x24d0 && r <= 0x24e9: // circled a-z
			mapped = 'a' + (r - 0x24d0)
		default:
			if m, ok := confusableLatin[r]; ok {
				mapped = m
			} else if m, ok := mathAlphanumeric(r); ok {
				mapped = m
			}
		}
		if mapped != r {
			changed = true
		}
		b.WriteRune(mapped)
	}
	return b.String(), changed
}

func mathAlphanumeric(r rune) (rune, bool) {
	for _, start := range []rune{0x1d400, 0x1d434, 0x1d468,
		0x1d49c, 0x1d504, 0x1d538, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670} {
		if r >= start && r < start+26 {
			return 'A' + (r - start), true
		}
		if r >= start+26 && r < start+52 {
			return 'a' + (r - start - 26), true
		}
	}
	for _, start := range []rune{0x1d7ce, 0x1d7d8, 0x1d7e2,
		0x1d7ec, 0x1d7f6} {
		if r >= start && r < start+10 {
			return '0' + (r - start), true
		}
	}
	return r, false
}

// scrubBearerMatch redacts an auth-scheme value. Bearer/
// Basic values always go; Token/ApiKey space forms keep
// stoplist prose ("token missing") and plain dictionary
// words, matching the labelled-space rule.
func scrubBearerMatch(match string) string {
	parts := bearerRe.FindStringSubmatch(match)
	if parts == nil {
		return match
	}
	scheme := strings.ToLower(parts[1])
	rest := match[len(parts[1]):]
	authScheme := scheme == "bearer" || scheme == "basic" ||
		scheme == "digest" || scheme == "negotiate" || scheme == "ntlm"
	if !authScheme {
		trimmed := strings.TrimSpace(rest)
		if strings.HasPrefix(trimmed, ":") || strings.HasPrefix(trimmed, "=") {
			// "Token: …" / "apiKey=…" is a labelled value;
			// the labelled pass owns it (and its separator).
			return match
		}
	}
	value := strings.Trim(rest, " \t:=")
	if authScheme {
		return parts[1] + " [redacted]"
	}
	if labelStoplist[strings.ToLower(value)] ||
		!secretishValue(value) {
		return match
	}
	return parts[1] + " [redacted]"
}

// ratio is tp/(tp+other) as a float, nil when
// undefined. Float sums: int sums of extreme counts
// could overflow.
func ratio(tp, other int) *float64 {
	den := float64(tp) + float64(other)
	if den <= 0 {
		return nil
	}
	v := float64(tp) / den
	return &v
}

func f1Ratio(tp, fp, fn int) *float64 {
	p, r := ratio(tp, fp), ratio(tp, fn)
	if p == nil || r == nil {
		return nil
	}
	if *p+*r == 0 {
		v := 0.0
		return &v
	}
	v := 2 * *p * *r / (*p + *r)
	return &v
}

// cleanMetric accepts only the metric spellings the CLI
// formatter emits ("n/a", "0.714", ">0.000", "<1.000")
// and only when the figure agrees with the counts to
// its printed rounding. Undefined metrics must say
// "n/a"; defined ones must not.
func cleanMetric(s string, actual *float64) string {
	s = strings.TrimSpace(s)
	if actual == nil {
		if s == "n/a" || s == "—" || s == "" {
			if s == "" {
				return "—"
			}
			return s
		}
		return "—"
	}
	prefix := ""
	body := s
	if strings.HasPrefix(body, "<") || strings.HasPrefix(body, ">") {
		prefix, body = body[:1], body[1:]
	}
	// Plain decimal in [0,1] only: no sign, exponent,
	// percent or claim text.
	if body == "" || len(body) > 8 {
		return "—"
	}
	for i, r := range body {
		if r == '.' {
			if i == 0 || i == len(body)-1 {
				return "—"
			}
			continue
		}
		if r < '0' || r > '9' {
			return "—"
		}
	}
	v, err := strconv.ParseFloat(body, 64)
	if err != nil || v < 0 || v > 1 {
		return "—"
	}
	if prefix == ">" && !(*actual > 0 && v == 0) {
		return "—"
	}
	if prefix == "<" && !(*actual < 1 && v == 1) {
		return "—"
	}
	diff := v - *actual
	if diff < 0 {
		diff = -diff
	}
	if diff > 0.00051 {
		return "—"
	}
	return s
}
