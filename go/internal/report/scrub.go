package report

import (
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
		module, ok := moduleCache[s.Module]
		if !ok {
			module = scrubField(s.Module, "(no module)")
			moduleCache[s.Module] = module
		}
		byModule[module]++
		if i < maxSignalsRendered {
			subject, ok := subjectCache[s.Subject]
			if !ok {
				subject = scrubSubject(s.Subject)
				subjectCache[s.Subject] = subject
			}
			r.signals = append(r.signals, cleanSignal{
				module:      module,
				verdict:     cachedField(s.Verdict, "(no verdict)"),
				subject:     subject,
				detail:      cachedField(s.Detail, "(no detail)"),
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
		rows = append(rows, cleanCalibration{
			label:     cached(c.Label, "(no label)"),
			precision: cached(c.Precision, "—"),
			recall:    cached(c.Recall, "—"),
			f1:        cached(c.F1, "—"),
			tp:        clampCount(c.TP),
			fp:        clampCount(c.FP),
			fn:        clampCount(c.FN),
			tn:        clampCount(c.TN),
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
	if strings.Contains(target, "://") {
		return models.RedactURL(target)
	}
	return models.RedactPath(target)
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

func isFormatRune(r rune) bool {
	switch {
	case r >= 0x200b && r <= 0x200f, // zero-width + directional marks
		r >= 0x202a && r <= 0x202e, // bidi embeddings/overrides
		r >= 0x2060 && r <= 0x2064, // word joiner, invisible operators
		r >= 0x2066 && r <= 0x2069, // bidi isolates
		r == 0xfeff, r == 0x00ad, r == 0x061c, r == 0x180e:
		return true
	}
	return false
}

var numericEntityRe = regexp.MustCompile(`&#(x[0-9a-fA-F]+|[0-9]+);`)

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
	if !strings.ContainsAny(s, "%&") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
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
				if raw[0] == 'x' {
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
		`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	urlRe = regexp.MustCompile(
		`(?i)(?:[a-z][a-z0-9+.-]{1,30}://|//)[^\s<>"'\)\]]+`)
	canaryRe = regexp.MustCompile(
		`(?i)\bb0la[-_. ]?canary[-_. ]?[0-9a-f]{8,}`)
	bearerRe = regexp.MustCompile(
		`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}`)
	jwtRe = regexp.MustCompile(
		`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	prefixRe = regexp.MustCompile(
		`\b(?:sk-[A-Za-z0-9_-]{8,}|sk_live_[A-Za-z0-9]{8,}|rk_live_[A-Za-z0-9]{8,}` +
			`|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}` +
			`|glpat-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}` +
			`|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{10,})`)
	// RE2 has no backreferences or lookbehind, so the
	// non-word prefix before the label is captured and
	// re-emitted; it also stops "mypassword=" matching.
	labelledRe = regexp.MustCompile(
		`(?i)(^|[^A-Za-z0-9_])("?)(authorization|set-cookie|cookie|api[-_ ]?key` +
			`|access[-_ ]?token|refresh[-_ ]?token|id[-_ ]?token` +
			`|client[-_ ]?secret|private[-_ ]?key|token|password` +
			`|passwd|pwd|secret|session(?:[-_ ]?id)?` +
			`|csrf(?:[-_ ]?token)?|credential|otp)"?` +
			`(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;|)\]}"']+)`)
	queryParamRe = regexp.MustCompile(
		`(?i)([?&#](?:code|sig|signature|key|auth|session|sid|csrf|otp|state)=)[^&\s"'<>\]]+`)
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
	"n/a": true, "yes": true, "no": true,
	"bearer": true, "basic": true,
}

// scrubSecrets replaces secret-shaped substrings with
// fixed placeholders. It assumes normalised input
// (single-spaced, decoded spellings).
func scrubSecrets(s string) string {
	// Trigger guards keep the wide alternation regexes
	// off fields that cannot match them (a 8 KiB field
	// of filler must not cost a full NFA scan per rule).
	lower := strings.ToLower(s)
	if strings.Contains(lower, "private key") {
		s = pemRe.ReplaceAllString(s, "[redacted-private-key]")
	}
	if strings.Contains(s, "://") || strings.Contains(s, "//") {
		s = urlRe.ReplaceAllStringFunc(s, scrubURLMatch)
		lower = strings.ToLower(s)
	}
	if strings.Contains(lower, "canary") {
		s = canaryRe.ReplaceAllString(s, "[redacted-canary]")
	}
	if strings.Contains(lower, "bearer") || strings.Contains(lower, "basic") {
		s = bearerRe.ReplaceAllString(s, "$1 [redacted]")
	}
	if strings.Contains(s, "eyJ") {
		s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	}
	if containsAny(lower, "sk-", "sk_live", "rk_live", "ghp_", "gho_",
		"ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox",
		"akia", "asia", "aiza") {
		s = prefixRe.ReplaceAllString(s, "[redacted]")
	}
	if containsAny(lower, "authorization", "cookie", "api", "access",
		"refresh", "id_token", "id-token", "id token", "client",
		"private", "token", "password", "passwd", "pwd", "secret",
		"session", "csrf", "credential", "otp") {
		s = labelledRe.ReplaceAllStringFunc(s, scrubLabelledMatch)
	}
	if strings.ContainsAny(s, "?&#") && strings.Contains(s, "=") {
		s = queryParamRe.ReplaceAllString(s, "$1[redacted]")
	}
	if strings.Contains(s, "@") {
		s = emailRe.ReplaceAllString(s, "[redacted-email]")
	}
	if len(s) >= 32 {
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
	prefix, quote, label, sep, value := parts[1], parts[2], parts[3], parts[4], parts[5]
	bare := strings.Trim(value, "\"'")
	if labelStoplist[strings.ToLower(bare)] {
		return match
	}
	strong := strings.ContainsAny(sep, ":=")
	if !strong && !secretishValue(bare) {
		// "token missing", "secret question": prose.
		return match
	}
	if len(bare) < 3 {
		return match
	}
	return prefix + quote + label + quote + sep + "[redacted]"
}

// secretishValue judges the space-separated labelled
// form ("password hunter2…"): long, or mixing digits /
// case / symbols. Plain dictionary words stay prose.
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
	case len(core) >= 40 && digit && (upper || lower) && len(distinct) >= 10:
		return "[redacted]"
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
