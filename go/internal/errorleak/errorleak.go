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
	}},
	{CategorySQLError, []*regexp.Regexp{
		regexp.MustCompile(`(?i)you have an error in your sql syntax`),
		regexp.MustCompile(`(?i)\bORA-\d{5}\b`),
		regexp.MustCompile(`(?i)\bER_(PARSE_ERROR|NO_SUCH_TABLE|BAD_FIELD_ERROR)\b`),
		regexp.MustCompile(`(?i)sqlstate\[\w+\]`),
		regexp.MustCompile(`(?i)relation "[^"]+" does not exist`),
		regexp.MustCompile(`(?i)column "[^"]+" does not exist`),
		regexp.MustCompile(`(?i)sqlite3?\.(operational|integrity)error`),
	}},
	{CategoryFilePath, []*regexp.Regexp{
		regexp.MustCompile(`(?i)/(var/www|opt|home|srv|usr/local)/[\w./-]+:\d+`),
		regexp.MustCompile(`(?i)[a-z]:\\(inetpub|www|users|program files)\\`),
		regexp.MustCompile(`(?i)in /[\w./-]+\.(php|py|rb|js|java) on line \d+`),
		regexp.MustCompile(`(?i)\\\\[\w.-]+\\[\w\\.-]+`),
	}},
	{CategoryInternalHost, []*regexp.Regexp{
		regexp.MustCompile(`(?i)(could not connect|connection refused|connect ECONNREFUSED)[^\n]{0,60}\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|169\.254\.\d+\.\d+)\b`),
		regexp.MustCompile(`(?i)\b[\w-]+\.(internal|local|corp|lan|intranet|home\.arpa)\b:\d+`),
		regexp.MustCompile(`(?i)\[(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*\]:\d+`),
	}},
	{CategoryFrameworkDebug, []*regexp.Regexp{
		regexp.MustCompile(`(?i)django.*debug|you're seeing this error because you have debug = true`),
		regexp.MustCompile(`(?i)werkzeug debugger|flask.*debugger`),
		regexp.MustCompile(`(?i)whoops, looks like something went wrong|laravel.*exception`),
		regexp.MustCompile(`(?i)actioncontroller::|rails.*exception caught`),
		regexp.MustCompile(`(?i)whitelabel error page`),
	}},
	{CategoryVersionBanner, []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(apache|nginx|tomcat|jetty|iis|php|python|node(\.js)?|openssl)[/ ]\d+\.\d+`),
		regexp.MustCompile(`(?i)powered by (php|asp\.net|express)[ /]\d`),
		regexp.MustCompile(`(?i)server at [\w.-]+ port \d+`),
	}},
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func templateOf(rawURL string) string {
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
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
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
	if e.Verdict == VerdictLeak {
		names := []string{}
		for name := range e.Categories {
			names = append(names, name)
		}
		sort.Strings(names)
		return fmt.Sprintf("%s error responses matched leak categories %s in %d of %d error(s) — category names only are recorded here; a human reads the original recording before reporting", e.Template, strings.Join(names, ", "), e.LeakHits, e.ErrorHits)
	}
	return fmt.Sprintf("%s returned %d error response(s) with no leak category matched — the generic shape", e.Template, e.ErrorHits)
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
