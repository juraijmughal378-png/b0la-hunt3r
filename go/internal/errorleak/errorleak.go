// Package errorleak is the verbose-error disclosure
// inventory over recorded traffic: the fourth extra-session
// build of 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-d.md
// §1).
//
// A stack trace, SQL query or file path in an error
// response hands the attacker the technology stack,
// versions, code layout and query shape — reconnaissance
// for free (CWE-209; OWASP A10 mishandling of exceptional
// conditions). One database parse error can reveal the
// engine, the install path, column names and a
// SQL-injection hint at once. The fix is a generic message
// plus a request ID for the caller, detail in server logs.
//
// This module inventories leak categories matched in error
// response bodies (status >= 400) per endpoint template:
//
//   - stack_trace: traceback frames, "at pkg.Class(File:NN)"
//     shapes, Python/Java/Node/.NET/PHP trace markers.
//   - sql_error: database error text (SQL syntax, ORA-,
//     ER_PARSE_ERROR, psql/SQLSTATE shapes).
//   - file_path: absolute server paths (/var/www, /opt/,
//     /home/, Windows drive paths) with line references.
//   - internal_host: private-range IPs and internal
//     hostnames in connection-error shapes.
//   - framework_debug: debug-page markers (Django/Flask/
//     Laravel/Rails/Spring debug screens).
//   - version_banner: server/framework name-plus-version
//     strings in error bodies.
//
// Verdicts per template:
//   - error_leak_observed: at least one leak category
//     matched an error body.
//   - error_generic: error responses observed, no category
//     matched — the safe shape, inventoried.
//
// Category names and counts only are recorded — body text
// is never copied into the inventory, so the report cannot
// re-leak what it found. A flag is a signal, not a
// finding — exactly the xloc/authasym/existoracle/grants/
// secondpath/bulk/actionlevel/shadow/versiondrift/
// adminpath/fieldvis/tenantid/redirect/enumeration rule:
// a "trace" field may be a correlation ID, a path may be a
// public asset URL. A human reads the original recording
// before anything is reported externally.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package errorleak

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictLeak    = "error_leak_observed"
	VerdictGeneric = "error_generic"
)

// Leak categories.
const (
	CategoryStackTrace     = "stack_trace"
	CategorySQLError       = "sql_error"
	CategoryFilePath       = "file_path"
	CategoryInternalHost   = "internal_host"
	CategoryFrameworkDebug = "framework_debug"
	CategoryVersionBanner  = "version_banner"
)

// octet and validPort keep invalid addresses
// (10.999.1.1, db.internal:99999) from fabricating an
// internal-host signal.
const (
	octet     = `(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)`
	validPort = `(?:6553[0-5]|655[0-2]\d|65[0-4]\d\d|6[0-4]\d{3}|[1-5]\d{4}|[1-9]\d{0,3})`
)

// categoryPatterns match leak shapes in error bodies.
// Patterns are deliberately specific: a generic word like
// "error" or "trace" alone never matches.
var categoryPatterns = []struct {
	category string
	patterns []*regexp.Regexp
}{
	{CategoryStackTrace, []*regexp.Regexp{
		regexp.MustCompile(`(?i)traceback \(most recent call last\)`),
		regexp.MustCompile(`(?i)\bat [\w.$]+\([\w.$]+\.(java|kt|scala):\d+\)`),
		regexp.MustCompile(`(?i)\bat .+ \(/.+:\d+:\d+\)`),
		regexp.MustCompile(`(?i)stack trace:`),
		regexp.MustCompile(`(?i)goroutine \d+ \[`),
		regexp.MustCompile(`(?i)fatal error:.*on line \d+`),
		regexp.MustCompile(`(?i)[\w./-]+\.rb:\d+:in `),
		regexp.MustCompile(`(?i)thread '[^']+' panicked at `),
		regexp.MustCompile(`(?i)\bat .+ in [a-z]:\\[^\n]+:line \d+`),
		regexp.MustCompile(`(?i)\bat .+ \([a-z]:\\.+:\d+:\d+\)`),
		// A lone Python frame line (no traceback header
		// survived), a Go panic line, and a Java
		// exception class name each disclose the stack
		// shape on their own.
		regexp.MustCompile(`(?i)\bFile "[^"]+", line \d+`),
		regexp.MustCompile(`(?i)\bpanic: (runtime error|index out of range|nil pointer|assignment to entry|concurrent map|send on closed|interface conversion)`),
		regexp.MustCompile(`\bjava\.lang\.\w+(Exception|Error)\b`),
	}},
	{CategorySQLError, []*regexp.Regexp{
		regexp.MustCompile(`(?i)you have an error in your sql syntax`),
		regexp.MustCompile(`(?i)\bORA-\d{5}\b`),
		regexp.MustCompile(`(?i)\bER_(PARSE_ERROR|NO_SUCH_TABLE|BAD_FIELD_ERROR)\b`),
		regexp.MustCompile(`(?i)sqlstate(\[\w+\]|\s+\w{5}\b)`),
		regexp.MustCompile(`(?i)relation "[^"]+" does not exist`),
		regexp.MustCompile(`(?i)column "[^"]+" does not exist`),
		regexp.MustCompile(`(?i)sqlite3?\.(operational|integrity)error`),
		regexp.MustCompile(`(?i)unknown column '[^']+' in 'field list'`),
		regexp.MustCompile(`(?i)table '[^']+' doesn't exist`),
		regexp.MustCompile(`(?i)(java\.sql|microsoft\.data\.sqlclient|system\.data\.sqlclient|mysql\.data\.mysqlclient)\.sqlexception`),
		regexp.MustCompile(`(?i)\bE11000 duplicate key\b`),
		regexp.MustCompile(`(?i)duplicate key value violates unique constraint`),
	}},
	{CategoryFilePath, []*regexp.Regexp{
		regexp.MustCompile(`(?i)/(var/www|opt|home|srv|usr/local|app|root|tmp)/[\w./-]+:\d+`),
		regexp.MustCompile(`(?i)[a-z]:\\(inetpub|www|users|program files)\\`),
		regexp.MustCompile(`(?i)in /[\w./-]+\.(php|py|rb|js|java|ini|conf|env|json|ya?ml) on line \d+`),
		regexp.MustCompile(`(?i)\\\\[\w.-]+\\[\w\\.-]+`),
		regexp.MustCompile(`(?i)\b[a-z]:\\[\w .\\-]+:\d+\b`),
		// A server path with a code/config extension
		// discloses layout even with no line number
		// (Warning: include(/var/www/.../config.php)).
		regexp.MustCompile(`(?i)/(var/www|srv|home|opt|app|root|usr/local|etc)/[\w./-]+\.(php|py|rb|js|ts|java|json|ya?ml|env|ini|conf)\b`),
	}},
	{CategoryInternalHost, []*regexp.Regexp{
		regexp.MustCompile(`(?i)(could not connect|connection refused|connect ECONNREFUSED|dial tcp|upstream)[^\n]{0,60}\b(10\.` + octet + `\.` + octet + `\.` + octet + `|172\.(1[6-9]|2\d|3[01])\.` + octet + `\.` + octet + `|192\.168\.` + octet + `\.` + octet + `|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.` + octet + `\.` + octet + `|169\.254\.` + octet + `\.` + octet + `|127\.` + octet + `\.` + octet + `\.` + octet + `|127\.\d{1,3}(?:\.\d{1,3})?|2130706433|0x7f[0-9a-f]{6}|0177\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost(?::` + validPort + `)?)\b`),
		regexp.MustCompile(`(?i)(could not connect|connection refused|connect ECONNREFUSED|dial tcp|upstream)[^\n]{0,60}\[::1\](?::` + validPort + `)?\b`),
		regexp.MustCompile(`(?i)\b[\w-]+\.(internal|local|corp|lan|intranet|home\.arpa)\b:` + validPort + `\b`),
		regexp.MustCompile(`(?i)\[(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*\]:` + validPort + `\b`),
	}},
	{CategoryFrameworkDebug, []*regexp.Regexp{
		regexp.MustCompile(`(?i)django.*debug|you're seeing this error because you have debug = true`),
		regexp.MustCompile(`(?i)werkzeug debugger|flask.*debugger`),
		regexp.MustCompile(`(?i)whoops, looks like something went wrong|laravel.*exception`),
		regexp.MustCompile(`(?i)actioncontroller::|rails.*exception caught`),
		regexp.MustCompile(`(?i)whitelabel error page`),
		regexp.MustCompile(`(?i)server error in '/' application`),
		regexp.MustCompile(`(?i)symfony\\component\\`),
	}},
	{CategoryVersionBanner, []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(apache|nginx|tomcat|jetty|iis|php|python|node(\.js)?|openssl)[/ ]\d+\.\d+`),
		regexp.MustCompile(`(?i)powered by (php|asp\.net|express)[ /]\d`),
		regexp.MustCompile(`(?i)server at [\w.-]+ port \d+`),
		regexp.MustCompile(`(?i)\b(werkzeug|gunicorn|uvicorn|django|flask|express|rails|puma)/\d+\.\d+`),
		regexp.MustCompile(`(?i)\bnode\.js v\d+\.\d+`),
		regexp.MustCompile(`(?i)(\.net framework|asp\.net) version:?\s*\d+\.\d+`),
	}},
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// homoglyphs folds lookalike letters (Cyrillic/Greek
// letters that render as Latin ones) to the Latin letter
// they imitate, so a signature or route word cannot hide
// behind a swapped code point (2026-12-19 hardening; same
// direction as the exposure/shadow folds).
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
}

func isFormatRune(r rune) bool {
	return r == 0x00ad || r == 0x061c || r == 0x180e ||
		(0x200b <= r && r <= 0x200f) || (0x202a <= r && r <= 0x202e) ||
		(0x2060 <= r && r <= 0x2064) || (0x2066 <= r && r <= 0x206f) ||
		r == 0xfeff || (0xfe00 <= r && r <= 0xfe0f) ||
		(0xe0000 <= r && r <= 0xe007f) || (0xe0100 <= r && r <= 0xe01ef)
}

// foldLookalikes strips format/bidi characters, folds
// fullwidth ASCII and homoglyph letters. Control
// characters are dropped except newline/tab when
// keepWhitespace is set (error-body scanning).
func foldLookalikes(s string, keepWhitespace bool) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) || isCombiningMark(r) {
			return -1
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if folded, ok := foldExtraDigit(r); ok {
			return folded
		}
		if r < 0x20 || r == 0x7f {
			if keepWhitespace && (r == '\n' || r == '\t') {
				return r
			}
			return -1
		}
		if 0xff01 <= r && r <= 0xff5e {
			r -= 0xfee0
		} else if r == 0x3000 {
			r = ' '
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var (
	// credentialPrefixRe matches provider credential
	// shapes (not just prefixes) anywhere in a segment:
	// a generic sk-…, AWS, Google, Stripe-webhook, npm,
	// HF or Groq shape riding in a path segment must
	// redact, not print as template structure.
	credentialPrefixRe = regexp.MustCompile(`(?i)(sk-(?:proj-)?[a-z0-9_-]{20,}|sk_live_|gh[pousr]_[a-z0-9]{36,}|github_pat_|(?:glpat|glrt)-[a-z0-9_-]{20,}|(?:xox[baprs]|xapp|xoxe)-|-----begin|(?:akia|asia)[0-9a-z]{16}|aiza[0-9a-z_-]{35}|(?:[rs]k_live|whsec)_[a-z0-9]{16,}|gocspx-|sg\.[a-z0-9_-]{22}\.[a-z0-9_-]{43}|npm_[a-z0-9]{36}|pypi-[a-z0-9_-]{32,}|dop_v1_[a-f0-9]{64}|shp(?:at|ca|pa|ss)_[a-f0-9]{32}|hf_[a-z0-9]{34,}|gsk_[a-z0-9]{40,})`)
	credentialKVRe     = regexp.MustCompile(`(?i)^(password|passwd|pwd|passphrase|passcode|token|secret|api[-_]?key|access[-_]?key|auth|session|jsessionid|sid|csrf|otp|totp|credential|private[-_]?key)\s*[=:]\s*\S`)
)

// displaySegment renders one template segment safe to
// print and stable to aggregate: lookalikes folded,
// matrix parameters dropped, credential name=value and
// credential-prefix segments redacted, ID/token shapes
// folded by the shared models rule, overlong segments
// redacted rather than printed whole.
func displaySegment(seg string) string {
	seg = foldLookalikes(seg, false)
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	if seg == "" {
		return ""
	}
	if models.IsTokenPathSegment(seg) {
		return "{redacted}"
	}
	if isIDShaped(seg) || shortIDSegment(seg) {
		return "{id}"
	}
	if at := strings.LastIndex(seg, "@"); at > 0 && at < len(seg)-1 &&
		!strings.ContainsAny(seg, " /") {
		return "{redacted}"
	}
	// An auth-scheme segment ("Bearer <token>",
	// "Basic <base64>") carries the credential itself
	// (2026-12-28 wave-AK).
	if lower := strings.ToLower(seg); strings.HasPrefix(lower, "bearer ") ||
		strings.HasPrefix(lower, "basic ") {
		return "{redacted}"
	}
	if name, ok := credentialPairName(seg); ok {
		return name + "={redacted}"
	}
	if credentialPrefixRe.MatchString(seg) {
		return "{redacted}"
	}
	if loc := credentialKVRe.FindStringIndex(seg); loc != nil {
		name := seg[:loc[1]]
		if i := strings.IndexAny(name, "=:"); i >= 0 {
			name = name[:i]
		}
		return strings.TrimSpace(name) + "={redacted}"
	}
	if piiSegment(seg) {
		return "{redacted}"
	}
	if len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// scrubTemplate renders a (possibly hand-built) template
// safe for Detail: every segment through displaySegment,
// dot segments resolved.
func scrubTemplate(template string) string {
	segments := []string{}
	for _, seg := range strings.Split(strings.ReplaceAll(template, "\\", "/"), "/") {
		seg = foldLookalikes(seg, false)
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if shown := displaySegment(seg); shown != "" {
			segments = append(segments, shown)
		}
	}
	return "/" + strings.Join(segments, "/")
}

func templateOf(rawURL string) string {
	if strings.Contains(rawURL, "://") {
		// Browsers treat backslash as a separator in
		// special-scheme URLs; the recorded spelling
		// must aggregate with the slash spelling.
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// Percent-escaped host: keep the path only, so
		// userinfo/query secrets never reach the template.
		rest := rawURL
		if i := strings.Index(rest, "://"); i >= 0 {
			rest = rest[i+3:]
			if j := strings.Index(rest, "/"); j >= 0 {
				rest = rest[j:]
			} else {
				rest = "/"
			}
		}
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		parsed = &url.URL{Path: rest}
	}
	return scrubTemplate(parsed.Path)
}

// maxBodyScan bounds the error body scanned per exchange.
const maxBodyScan = 1 << 20

var jsonUnicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// categoriesIn returns the leak categories matched by one
// error body. The scan is bounded and HTML entities /
// JSON unicode escapes decode first, as a client reading
// the body sees the decoded text. Category names only are
// returned — body text and secret values never are.
func categoriesIn(body string) []string {
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	body = jsonUnicodeEscapeRe.ReplaceAllStringFunc(body, func(m string) string {
		var code int
		fmt.Sscanf(m[2:], "%04x", &code)
		if code == 0 {
			return m
		}
		return string(rune(code))
	})
	body = html.UnescapeString(body)
	// JSON string escapes a client decodes: \/ is a
	// plain slash in the rendered error text, and \"
	// is a plain quote — the canonical spelling of a
	// quoted shape (relation \"users\") inside a JSON
	// error body (2026-12-29 second pass).
	body = strings.ReplaceAll(body, `\/`, "/")
	// A double-encoded error body escapes the quotes
	// twice (relation \\\"users\\\"): collapse the
	// triple-backslash spelling to the single escape
	// first, so the plain-quote fold below judges it
	// (2026-12-29 third pass).
	for strings.Contains(body, `\\\"`) {
		body = strings.ReplaceAll(body, `\\\"`, `\"`)
	}
	body = strings.ReplaceAll(body, `\"`, `"`)
	// JS string escapes, form '+' spaces and base64/hex
	// blobs decode just as trivially (2026-12-28 wave-J).
	if decoded := decodedEncodedForms(body); decoded != "" {
		body = body + "\n" + decoded
	}
	// A percent-encoded signature is trivially decodable
	// by whoever received the error; scan the decoded
	// form alongside the raw form. A stray invalid %
	// elsewhere in the body must not poison the decode:
	// fall back to decoding each valid %XX on its own.
	// Chained passes: double- and triple-encoded
	// signatures (%2520, %252520, &amp;#84;) decode just
	// as trivially (2026-12-26 wave-7; depth raised
	// 2026-12-28 wave-AK). Chaining one form instead of
	// branching keeps the form count bounded.
	forms := []string{body}
	current := body
	for pass := 0; pass < 4; pass++ {
		next := current
		if decoded, err := url.PathUnescape(next); err == nil {
			next = decoded
		} else {
			next = percentDecodeLoose(next)
		}
		next = html.UnescapeString(next)
		if next == current {
			break
		}
		forms = append(forms, next)
		current = next
	}
	body = strings.Join(forms, "\n")
	// JSON string escaping doubles backslashes: the
	// client reading the body sees Symfony\Component
	// and C:\inetpub, so scan the collapsed form too
	// (the raw form stays, keeping plain-text UNC
	// paths matchable).
	if strings.Contains(body, `\\`) {
		body = body + "\n" + strings.ReplaceAll(body, `\\`, `\`)
	}
	// Format characters and lookalike letters do not
	// hide a signature from a human reader.
	body = foldLookalikes(body, true)
	matched := []string{}
	for _, cp := range categoryPatterns {
		for _, pattern := range cp.patterns {
			if pattern.MatchString(body) {
				matched = append(matched, cp.category)
				break
			}
		}
	}
	return matched
}

// percentDecodeLoose decodes each valid %XX escape to
// its printable ASCII character and leaves invalid
// escapes untouched, unlike url.PathUnescape which
// fails the whole string on one stray %.
func percentDecodeLoose(body string) string {
	if !strings.Contains(body, "%") {
		return body
	}
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); i++ {
		if body[i] == '%' && i+2 < len(body) {
			if n, err := strconv.ParseUint(body[i+1:i+3], 16, 8); err == nil &&
				(n == '\t' || n == '\n' || n == '\r' || (n >= 0x20 && n <= 0x7e)) {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(body[i])
	}
	return b.String()
}

// Entry is one template's error-disclosure record.
type Entry struct {
	Template   string
	ErrorHits  int
	Statuses   []int
	Categories map[string]int
	LeakHits   int
	Verdict    string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	// Scrub even hand-built entries: a template or
	// category name carrying a secret or bidi character
	// must not ride into a report through Detail.
	template := scrubTemplate(e.Template)
	errorHits, leakHits := e.ErrorHits, e.LeakHits
	if errorHits < 0 {
		errorHits = 0
	}
	if leakHits < 0 {
		leakHits = 0
	}
	if leakHits > errorHits {
		leakHits = errorHits
	}
	// Only positive counts support a category claim, and
	// an unknown verdict fabricates neither shape
	// (2026-12-28 wave-J).
	known := map[string]bool{
		CategoryStackTrace: true, CategorySQLError: true,
		CategoryFilePath: true, CategoryInternalHost: true,
		CategoryFrameworkDebug: true, CategoryVersionBanner: true,
	}
	names := []string{}
	for name, count := range e.Categories {
		if known[name] && count > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	switch e.Verdict {
	case VerdictLeak:
		if leakHits == 0 || len(names) == 0 {
			return fmt.Sprintf("%s carries an error-leak verdict without supporting leak counts — not judged here; %d error response(s) recorded", template, errorHits)
		}
		return fmt.Sprintf("%s error responses matched leak categories %s in %d of %d error(s) — category names only are recorded here; a human reads the original recording before reporting", template, strings.Join(names, ", "), leakHits, errorHits)
	case VerdictGeneric:
		if len(names) > 0 || leakHits > 0 {
			return fmt.Sprintf("%s returned %d error response(s) with leak categories recorded — see the category counts", template, errorHits)
		}
		return fmt.Sprintf("%s returned %d error response(s) with no leak category matched — the generic shape", template, errorHits)
	default:
		return fmt.Sprintf("%s carries an unrecognised error verdict — not judged here; %d error response(s) recorded", template, errorHits)
	}
}

// Analyze inventories verbose-error disclosure per template
// over error responses (status >= 400), in
// verdict-severity order, then template order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry    Entry
		statuses map[int]bool
	}
	entries := map[string]*entryAgg{}
	for _, ex := range exchanges {
		if ex.Status < 400 || ex.Status >= 600 {
			continue
		}
		template := templateOf(ex.URL)
		agg, ok := entries[template]
		if !ok {
			agg = &entryAgg{
				entry:    Entry{Template: template, Categories: map[string]int{}},
				statuses: map[int]bool{},
			}
			entries[template] = agg
		}
		agg.entry.ErrorHits++
		agg.statuses[ex.Status] = true
		categories := categoriesIn(ex.ResponseBody)
		if len(categories) > 0 {
			agg.entry.LeakHits++
		}
		for _, category := range categories {
			agg.entry.Categories[category]++
		}
	}
	out := []Entry{}
	for _, agg := range entries {
		entry := agg.entry
		for status := range agg.statuses {
			entry.Statuses = append(entry.Statuses, status)
		}
		sort.Ints(entry.Statuses)
		if entry.LeakHits > 0 {
			entry.Verdict = VerdictLeak
		} else {
			entry.Verdict = VerdictGeneric
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictLeak: 0, VerdictGeneric: 1}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		return out[i].Template < out[j].Template
	})
	return out
}
