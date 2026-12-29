// Package jslib inventories versioned JavaScript
// libraries in recorded HTML script srcs and flags the
// ones below known-fixed or end-of-life thresholds.
//
// Why it matters: an outdated front-end library is a
// known, public vulnerability shipped to every visitor —
// old jQuery, Lodash and Handlebars versions carry
// published XSS/prototype-pollution CVEs, and AngularJS
// and Vue 2 receive no security fixes at all. The version
// is usually printed in the script URL itself, so the
// recorded traffic already contains the evidence; no
// probing is needed.
//
// Threshold table (deterministic, documented here):
//   - jquery < 3.5.0: loud (CVE-2020-11022/11023 XSS).
//   - angularjs (angular 1.x): loud, end-of-life
//     Dec 2021, no fixes.
//   - bootstrap 3.x/4.x < 4.3.1: loud (XSS fixes);
//     5.x is fine.
//   - lodash < 4.17.21: loud (prototype pollution).
//   - handlebars < 4.7.7: loud (prototype pollution /
//     RCE-class fixes).
//   - vue 1.x/2.x: loud, Vue 2 end-of-life Dec 2023.
//   - moment (any version): quiet deprecated — the
//     project itself says do not use it in new code.
//   - react (any versioned): quiet inventory; no
//     threshold asserted here.
//   - underscore < 1.13.1: loud (template RCE /
//     prototype pollution; 2026-12-29 second pass).
//
// Verdicts:
//   - jslib_outdated_vulnerable (loud): below a
//     known-fixed threshold above.
//   - jslib_eol (loud): end-of-life major line
//     (AngularJS 1.x, Vue 1.x/2.x).
//   - jslib_deprecated (quiet): moment, any version.
//   - jslib_versioned (quiet): versioned library at or
//     above its threshold, inventoried.
//
// Library@version strings are recorded; full URLs are
// not. Signals, not findings: a vulnerable version may
// be unused, patched locally, or unreachable — a human
// confirms before calling it a finding.
package jslib

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictOutdatedVulnerable = "jslib_outdated_vulnerable"
	VerdictEOL                = "jslib_eol"
	VerdictDeprecated         = "jslib_deprecated"
	VerdictVersioned          = "jslib_versioned"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// executableScriptType reports whether a browser would
// fetch/execute a script element with this type.
func executableScriptType(typ string) bool {
	// "module" counts only as the exact type value
	// (case-insensitive): a padded or parameterised
	// spelling is neither a module nor a JavaScript
	// MIME type, and a whitespace-only type is inert
	// too — only the empty type is classic by default
	// (2026-12-29). MIME essences below do trim and
	// drop parameters, as MIME parsing does.
	if typ == "" || strings.EqualFold(typ, "module") {
		return true
	}
	typ = strings.ToLower(strings.TrimSpace(typ))
	if i := strings.Index(typ, ";"); i >= 0 {
		typ = strings.TrimSpace(typ[:i])
	}
	switch typ {
	case "text/javascript", "application/javascript",
		"text/ecmascript", "application/ecmascript", "text/jscript":
		return true
	}
	return false
}

// libraryRule extracts one library's version from a
// lower-cased script src. The separator-then-digit shape
// keeps jquery-ui / angular-material from matching as
// jquery / angular.
type libraryRule struct {
	name string
	re   *regexp.Regexp
}

var libraryRules = []libraryRule{
	{"jquery", regexp.MustCompile(`(?:^|[/._-])jquery[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"angularjs", regexp.MustCompile(`(?:^|[/._-])angular(?:js)?[-./@]v?(1\.\d+\.\d+(?:\.\d+)?)`)},
	{"bootstrap", regexp.MustCompile(`(?:^|[/._-])bootstrap[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"lodash", regexp.MustCompile(`(?:^|[/._-])lodash[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"handlebars", regexp.MustCompile(`(?:^|[/._-])handlebars[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"moment", regexp.MustCompile(`(?:^|[/._-])moment[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"vue", regexp.MustCompile(`(?:^|[/._-])vue[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"react", regexp.MustCompile(`(?:^|[/._-])react[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"underscore", regexp.MustCompile(`(?:^|[/._-])underscore[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	// Prototype.js, end-of-life since 1.7.3
	// (2026-12-29 third pass).
	{"prototype", regexp.MustCompile(`(?:^|[/._-])prototype(?:js)?[-./@]v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
}

// cleanScriptSrc reduces a src attribute to the lower-cased
// URL path a browser would request: entity decoding already
// happened in the tag parser; here tab/newline removal,
// backslash authorities, query/fragment stripping (a library
// named only in the query or host is not loaded),
// percent-decoding once, and non-http(s) schemes rejected.
func cleanScriptSrc(raw string) (string, bool) {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = wsStripReplacer.Replace(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.ReplaceAll(raw, `\`, "/")
	authority, hasAuthority := "", false
	if i := strings.Index(raw, "://"); i > 0 {
		scheme := strings.ToLower(raw[:i])
		if scheme != "http" && scheme != "https" {
			return "", false
		}
		authority, hasAuthority = raw[i+3:], true
	} else if strings.HasPrefix(raw, "//") {
		authority, hasAuthority = raw[2:], true
	}
	if hasAuthority {
		// Browsers collapse extra slashes before the
		// authority (https:////host/path loads /path
		// from host), so surplus slashes are not path
		// text a library name can hide in (2026-12-28).
		authority = strings.TrimLeft(authority, "/")
		if j := strings.Index(authority, "/"); j >= 0 {
			raw = authority[j:]
		} else {
			return "", false
		}
	} else if i := strings.Index(raw, ":"); i > 0 && !strings.Contains(raw[:i], "/") {
		// http/https are WHATWG special schemes: a
		// browser resolves "https:jquery-1.0.0.min.js"
		// and "https:/jquery-1.0.0.min.js" as relative
		// paths on the page's host and loads them
		// (2026-12-28), so only the scheme spelling is
		// dropped. Any other scheme here is opaque
		// (data:, blob:, javascript:): the payload text
		// is not a loaded library file.
		if scheme := strings.ToLower(raw[:i]); scheme == "http" ||
			scheme == "https" {
			raw = raw[i+1:]
		} else {
			return "", false
		}
	}
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	return strings.ToLower(raw), true
}

// prereleaseLabel returns the "-beta"-style label right
// after a matched version, or "".
func prereleaseLabel(src string, end int) string {
	if end >= len(src) || src[end] != '-' {
		return ""
	}
	j := end + 1
	for j < len(src) && (src[j] >= 'a' && src[j] <= 'z' || src[j] >= '0' && src[j] <= '9') {
		j++
	}
	label := src[end+1 : j]
	if label == "" || label == "min" {
		return ""
	}
	return label
}

// Entry is one aggregated jslib signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Libraries  []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Hand-built entries render only what their own
	// fields support: duplicates collapse, secret
	// shapes redact, counts clamp (review 2026-12-26).
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	e.Hits = hits
	e.Method = cleanMethodReview(e.Method)
	e.Template = templateOf(e.Template)
	ids := strings.Join(dedupeReview(e.Identities, cleanIdentityReview), ", ")
	libs := strings.Join(dedupeReview(e.Libraries, func(s string) string {
		s = foldExtraLetters(strings.TrimSpace(s))
		if reviewSecretShaped(s) || reviewCredentialPair(s) {
			return "{redacted}"
		}
		return s
	}), ", ")
	statusSeen := map[int]bool{}
	statuses := []int{}
	for _, st := range e.Statuses {
		if st >= 100 && st <= 599 && !statusSeen[st] {
			statusSeen[st] = true
			statuses = append(statuses, st)
		}
	}
	e.Statuses = statuses
	switch e.Verdict {
	case VerdictOutdatedVulnerable:
		return fmt.Sprintf("%s %s loads outdated JS librar(ies) %s below known-fixed thresholds — published client-side CVEs apply; %d hit(s), identities %s, statuses %v — signal only: confirm the library is actually used and unpatched; fix if confirmed: upgrade past the threshold in the package table and re-test",
			e.Method, e.Template, libs, e.Hits, ids, e.Statuses)
	case VerdictEOL:
		return fmt.Sprintf("%s %s loads end-of-life JS librar(ies) %s — no security fixes are published for this line; %d hit(s), identities %s, statuses %v — signal only: confirm usage; fix if confirmed: migrate to a supported framework version",
			e.Method, e.Template, libs, e.Hits, ids, e.Statuses)
	case VerdictDeprecated:
		return fmt.Sprintf("%s %s loads deprecated JS librar(ies) %s; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, libs, e.Hits, ids, e.Statuses)
	case VerdictVersioned:
		return fmt.Sprintf("%s %s loads versioned JS librar(ies) %s at or above known thresholds; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, libs, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s has no jslib verdict for librar(ies) %s; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, libs, e.Hits, ids, e.Statuses)
	}
}

// classify applies the threshold table to one
// library@version pair. A prerelease of the threshold
// version itself (3.5.0-beta) predates the fix.
func classify(name, version string) (string, bool) {
	return classifyPre(name, version, false)
}

func classifyPre(name, version string, prerelease bool) (verdict string, loud bool) {
	below := func(threshold string) bool {
		c := compareVersion(version, threshold)
		return c < 0 || c == 0 && prerelease
	}
	switch name {
	case "jquery":
		if below("3.5.0") {
			return VerdictOutdatedVulnerable, true
		}
	case "angularjs":
		return VerdictEOL, true // rule only matches 1.x
	case "prototype":
		return VerdictEOL, true // last release 1.7.3
	case "bootstrap":
		if majorLE(version, 4) && below("4.3.1") {
			return VerdictOutdatedVulnerable, true
		}
	case "lodash":
		if below("4.17.21") {
			return VerdictOutdatedVulnerable, true
		}
	case "handlebars":
		if below("4.7.7") {
			return VerdictOutdatedVulnerable, true
		}
	case "underscore":
		if below("1.13.1") {
			return VerdictOutdatedVulnerable, true
		}
	case "moment":
		return VerdictDeprecated, false
	case "vue":
		if majorLE(version, 2) {
			return VerdictEOL, true
		}
	}
	return VerdictVersioned, false
}

// Analyze inventories versioned JS libraries in served
// HTML, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		libraries  map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, library string) {
		method := cleanMethodReview(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				libraries:  map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[cleanIdentityReview(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		g.libraries[library] = true
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		// A recorded non-HTML content type means the
		// body is data carrying markup as text, not a
		// document that loads it (2026-12-28). No
		// recorded value: scan as before.
		if ct, ok := models.HeaderValue(ex.ResponseHeaders, "content-type"); ok {
			media := strings.ToLower(strings.TrimSpace(
				strings.Split(ct, ";")[0]))
			if media != "" && media != "text/html" &&
				media != "application/xhtml+xml" {
				continue
			}
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<script") {
			continue
		}
		template := templateOf(ex.URL)
		scanTags(body, func(tag htmlTag) {
			if tag.name != "script" || !executableScriptType(tag.attrs["type"]) {
				return
			}
			src, ok := cleanScriptSrc(tag.attrs["src"])
			if !ok || src == "" {
				return
			}
			for _, rule := range libraryRules {
				loc := rule.re.FindStringSubmatchIndex(src)
				if loc == nil {
					continue
				}
				version := src[loc[2]:loc[3]]
				// The character after the version must be
				// a delimiter, not more name/version text
				// (jquery-1.0.0beta is not 1.0.0).
				if loc[3] < len(src) {
					c := src[loc[3]]
					if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
						continue
					}
				}
				label := prereleaseLabel(src, loc[3])
				verdict, loud := classifyPre(rule.name, version, label != "")
				library := rule.name + "@" + version
				if label != "" {
					library += "-" + label
				}
				add(ex, template, verdict, loud, library)
				break // one library per script src
			}
		})
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Libraries = sortedKeys(g.libraries)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// compareVersion compares dotted numeric versions:
// -1, 0 or +1. Components compare as big integers
// (leading zeros stripped, then length, then lexical)
// so a huge component cannot overflow to 0.
func compareVersion(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var va, vb string
		if i < len(pa) && isAllDigits(pa[i]) {
			va = strings.TrimLeft(pa[i], "0")
		}
		if i < len(pb) && isAllDigits(pb[i]) {
			vb = strings.TrimLeft(pb[i], "0")
		}
		if len(va) != len(vb) {
			if len(va) < len(vb) {
				return -1
			}
			return 1
		}
		if va != vb {
			if va < vb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func majorOf(version string) int {
	head, _, _ := strings.Cut(version, ".")
	if !isAllDigits(head) {
		return 0
	}
	n, err := strconv.Atoi(head)
	if err != nil {
		return 1 << 30 // huge major: above every threshold
	}
	return n
}

// majorLE reports whether the major component is <= n,
// overflow-safe like compareVersion.
func majorLE(version string, n int) bool {
	head, _, _ := strings.Cut(version, ".")
	return compareVersion(head, strconv.Itoa(n)) <= 0
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if reviewIDShaped(seg) {
		return true
	}
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
