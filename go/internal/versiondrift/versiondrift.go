// Package versiondrift is the API-version drift inventory
// over recorded traffic: the extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208.md §1).
//
// Version drift is a classic authorisation bypass: a
// low-privileged user is refused on /api/v2/images but served
// on the unversioned /api/images, because the check was
// applied only on routes matching the version segment and
// the legacy fallback never got it. Old versions deprecated
// but still deployed are the recurring shape — OWASP API9
// improper inventory management. The shadow module already
// inventories routes the spec does not declare; this module
// inventories the version axis of the routes recordings
// actually show.
//
// For each version-stripped family (the path template with
// ID-shaped segments collapsed and the version segment
// removed), the module records the variants observed —
// v1, v2, v2.7, beta, legacy, or unversioned — with each
// variant's identities, successes and refusals. The signal
// is asymmetry: one variant refuses (401/403/404) while
// another serves successes and never refuses. That is the
// version-stripping shape, measurable offline: the check
// exists somewhere in the family, and one variant shows no
// evidence of it.
//
// A version segment is v<digits> with an optional .<digits>
// suffix (v2, v2.7, v4.0), or the named legacy/beta. Only
// the first version segment in a path is treated as the
// variant marker. Families observed under a single variant
// are not reported — one version is not drift — but the CLI
// counts them.
//
// Verdicts per multi-variant family:
//   - version_asymmetry: at least one variant refused and
//     at least one other variant served successes with no
//     refusal ever — the bypass shape.
//   - version_uniform: multiple variants, no such asymmetry
//     (every variant refused at least once, or none did).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow rule. Variants may serve different
// data, the refusing variant may refuse for unrelated
// reasons, and the open variant may check ownership
// perfectly. Confirmation needs cross-identity probes
// against each variant (Week 3 traffic, stopped by the
// user) and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, variants, identities and
// counts.
package versiondrift

import (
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

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	versionRe  = regexp.MustCompile(`^v\d+(\.\d+)?$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictAsymmetry = "version_asymmetry"
	VerdictUniform   = "version_uniform"
)

// VariantUnversioned names the variant with no version
// segment in its path.
const VariantUnversioned = "unversioned"

// maxPathSegments bounds a route template: real API
// paths are far shorter, and an unbounded segment count
// would print a multi-kilobyte template verbatim.
const maxPathSegments = 64

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func isVersionSegment(segment string) bool {
	// A real version marker is short; a segment with
	// thousands of digits is a value, not a variant, and
	// must not bloat the report as a variant name.
	if len(segment) > 16 {
		return false
	}
	lowered := strings.ToLower(segment)
	return versionRe.MatchString(lowered) || lowered == "beta" || lowered == "legacy"
}

// isFormatRune reports invisible format characters
// (zero-width, bidi controls/isolates, soft hyphen,
// variation selectors, tag characters) that split
// aggregation or spoof rendered reports when they ride
// inside a route word, label or method.
func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r >= 0xe0100 && r <= 0xe01ef
}

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate (shadow precedent), so a confusable
// spelling of a route word, version segment, label or
// method cannot split aggregation. Only letters that
// imitate ASCII fold.
func foldLookalike(r rune) rune {
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (shadow precedent).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

// containsSecretShape reports whether a label or method
// carries a credential shape, bare or glued to other
// text ("alice:sk-live-…").
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	if len(s) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if strings.HasPrefix(lowered, prefix) {
				return true
			}
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == ':' || r == '\\' || r == '|' ||
			r == ',' || r == ';'
	}) {
		if !strings.Contains(field, "@") &&
			models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// familyOf derives the version-stripped family template and
// the variant from a URL path: ID-shaped segments collapse
// to {id}, and the first version segment is removed and
// named as the variant (unversioned when there is none).
// Segment spellings canonicalise the way servers resolve
// them: percent-decoding, backslash separators, matrix
// parameters and dot segments name the same route, and
// v02 / V2 / v2.0 are one variant, not three.
func familyOf(rawURL string) (template, variant string) {
	parsed, err := parseBrowserURL(rawURL)
	if err != nil {
		return "/", VariantUnversioned
	}
	segments := []string{}
	variant = VariantUnversioned
	for _, seg := range canonicalSegments(parsed) {
		if variant == VariantUnversioned && isVersionSegment(seg) {
			variant = canonicalVariant(seg)
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else if utf8.RuneCountInString(seg) > 128 {
			// A multi-kilobyte segment is a value, not
			// route structure; never print it verbatim.
			segments = append(segments, "{redacted}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/"), variant
}

// canonicalVariant folds version spellings to one name:
// case, leading zeros and a trailing .0 component are
// spelling, not a different deployed version.
func canonicalVariant(segment string) string {
	lowered := strings.ToLower(segment)
	if !strings.HasPrefix(lowered, "v") {
		return lowered // beta / legacy
	}
	parts := strings.Split(lowered[1:], ".")
	for i, part := range parts {
		trimmed := strings.TrimLeft(part, "0")
		if trimmed == "" {
			trimmed = "0"
		}
		parts[i] = trimmed
	}
	if len(parts) == 2 && parts[1] == "0" {
		parts = parts[:1]
	}
	return "v" + strings.Join(parts, ".")
}

// canonicalSegments splits a URL path the way servers
// resolve it: percent-decoded, backslash as separator,
// matrix parameters dropped, dot segments resolved.
func canonicalSegments(parsed *url.URL) []string {
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.ReplaceAll(seg, "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			// Drop control/format characters and fold
			// lookalikes before any shape check, so an
			// invisible or confusable spelling names
			// the same route and cannot spoof the
			// rendered template (encoded newline/NUL
			// included).
			part = strings.Map(func(r rune) rune {
				if r < 0x20 || r >= 0x7f && r <= 0x9f ||
					isFormatRune(r) {
					return -1
				}
				return foldLookalike(r)
			}, part)
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			part = strings.TrimSpace(part)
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

// exchangeFamily returns the grouping key, template and
// variant for one recording. Families are per origin: a
// refusal on one service and a serve on another is not
// version drift. Empty or unparseable URLs are not
// recordings of a route and are skipped, so malformed
// rows cannot fabricate a family. Relative recordings
// group under the empty origin.
func exchangeFamily(rawURL string) (origin, template, variant, display string, ok bool) {
	if strings.TrimSpace(rawURL) == "" {
		return "", "", "", "", false
	}
	parsed, err := parseBrowserURL(rawURL)
	if err != nil {
		return "", "", "", "", false
	}
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" && scheme != "" {
			return "", "", "", "", false
		}
		// scheme == "" is a protocol-relative recording
		// (//host/...): it groups by host under its own
		// origin and never merges with the http/https
		// origin of the same host, whose scheme the
		// recording does not name.
		if port := parsed.Port(); port != "" {
			// An out-of-range port is not a recording
			// of a real service and must not fabricate
			// a family.
			n, err := strconv.ParseUint(port, 10, 32)
			if err != nil || n > 65535 {
				return "", "", "", "", false
			}
		}
		canonical := canonicalHostPort(scheme, parsed.Host)
		if canonical == "" || strings.HasPrefix(canonical, ":") {
			return "", "", "", "", false
		}
		if scheme == "" {
			origin = "//" + canonical
		} else {
			origin = scheme + "://" + canonical
		}
	} else if parsed.Scheme != "" {
		return "", "", "", "", false
	}
	segments := canonicalSegments(parsed)
	if len(segments) > maxPathSegments {
		// Thousands of segments are a value, not route
		// structure: skipping the row cannot fabricate
		// a family the way truncating the template
		// (merging distinct routes) could.
		return "", "", "", "", false
	}
	template, variant = familyOf(rawURL)
	display = variant
	for _, seg := range segments {
		if isVersionSegment(seg) {
			display = strings.ToLower(seg)
			break
		}
	}
	return origin, template, variant, display, true
}

// betterDisplay picks the reporting spelling for a variant
// group deterministically: the most specific spelling seen
// (v4.0 over v4, v2 over v02), so grouping canonicalises
// without renaming a lone dotted version.
func betterDisplay(current, candidate string) string {
	if current == "" {
		return candidate
	}
	score := func(name string) int {
		n := len(name)
		if strings.Contains(name, ".") {
			n += 100
		}
		for _, part := range strings.Split(
			strings.TrimPrefix(name, "v"), ".") {
			if len(part) > 1 && part[0] == '0' {
				n -= 50 // leading-zero spelling v02 / v2.07
			}
		}
		return n
	}
	if score(candidate) > score(current) ||
		score(candidate) == score(current) && candidate < current {
		return candidate
	}
	return current
}

// Variant is one version variant's record within a family.
type Variant struct {
	Name       string
	Hits       int
	Identities []string
	Successes  int
	Refusals   int
	Methods    []string
}

// Family is one version-stripped family's drift record:
// its variants and the verdict. Only multi-variant families
// are reported.
type Family struct {
	Template string
	Variants []Variant
	Verdict  string
}

// Detail explains the family in one sentence.
func (f Family) Detail() string {
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	if f.Verdict == VerdictAsymmetry {
		open, refusing := []string{}, []string{}
		for _, v := range f.Variants {
			if v.Successes > 0 && v.Refusals == 0 {
				open = append(open, v.Name)
			}
			if v.Refusals > 0 {
				refusing = append(refusing, v.Name)
			}
		}
		return fmt.Sprintf("%s is served under %s; variant(s) %s refuse while %s serve with no refusal ever observed — the version-stripping bypass shape: the check exists somewhere in the family and one variant shows no evidence of it", f.Template, strings.Join(names, ", "), strings.Join(refusing, ", "), strings.Join(open, ", "))
	}
	return fmt.Sprintf("%s is served under %s with no refusal asymmetry between variants", f.Template, strings.Join(names, ", "))
}

// Analyze inventories version drift in the recordings:
// multi-variant families in verdict-severity order, then
// template order. Single-variant families are omitted.
func Analyze(exchanges []models.Exchange) []Family {
	type variantAgg struct {
		variant    Variant
		display    string
		identities map[string]bool
		methods    map[string]bool
	}
	families := map[string]map[string]*variantAgg{}
	// Relative recordings carry no origin; when the whole
	// recording set names exactly one absolute origin they
	// belong to it (mixed relative/absolute captures of one
	// target), otherwise they group under the empty origin.
	type row struct {
		ex                                 models.Exchange
		origin, template, variant, display string
	}
	rows := []row{}
	origins := map[string]bool{}
	for _, ex := range exchanges {
		origin, template, variant, display, ok := exchangeFamily(ex.URL)
		if !ok {
			continue
		}
		rows = append(rows, row{ex, origin, template, variant, display})
		if origin != "" {
			origins[origin] = true
		}
	}
	soleOrigin := ""
	if len(origins) == 1 {
		for origin := range origins {
			soleOrigin = origin
		}
	}
	templates := map[string]string{}
	for _, r := range rows {
		ex := r.ex
		origin := r.origin
		if origin == "" {
			origin = soleOrigin
		}
		key := origin + "\x00" + r.template
		template, variant := r.template, r.variant
		templates[key] = template
		byVariant, ok := families[key]
		if !ok {
			byVariant = map[string]*variantAgg{}
			families[key] = byVariant
		}
		agg, ok := byVariant[variant]
		if !ok {
			agg = &variantAgg{
				variant:    Variant{Name: variant},
				identities: map[string]bool{},
				methods:    map[string]bool{},
			}
			byVariant[variant] = agg
		}
		agg.display = betterDisplay(agg.display, r.display)
		agg.variant.Hits++
		// An empty label is kept as its own identity
		// (pinned); padded spellings normalise.
		label := normalizeLabel(ex.IdentityLabel)
		if label != "" || ex.IdentityLabel == "" {
			agg.identities[label] = true
		}
		if method := normalizeMethod(ex.Method); method != "" {
			agg.methods[method] = true
		}
		if isSuccess(ex.Status) {
			agg.variant.Successes++
		}
		if isRefusal(ex.Status) {
			agg.variant.Refusals++
		}
	}
	type familyRow struct {
		family Family
		origin string
	}
	rowsOut := []familyRow{}
	for key, byVariant := range families {
		if len(byVariant) < 2 {
			continue
		}
		family := Family{Template: templates[key]}
		anyRefusal, anyOpen := false, false
		for _, agg := range byVariant {
			agg.variant.Name = agg.display
			agg.variant.Identities = sortedKeys(agg.identities)
			agg.variant.Methods = sortedKeys(agg.methods)
			family.Variants = append(family.Variants, agg.variant)
			if agg.variant.Refusals > 0 {
				anyRefusal = true
			}
			if agg.variant.Successes > 0 && agg.variant.Refusals == 0 {
				anyOpen = true
			}
		}
		sort.Slice(family.Variants, func(i, j int) bool {
			ri, rj := variantRank(family.Variants[i].Name), variantRank(family.Variants[j].Name)
			if ri != rj {
				return ri < rj
			}
			return family.Variants[i].Name < family.Variants[j].Name
		})
		if anyRefusal && anyOpen {
			family.Verdict = VerdictAsymmetry
		} else {
			family.Verdict = VerdictUniform
		}
		origin, _, _ := strings.Cut(key, "\x00")
		rowsOut = append(rowsOut, familyRow{family, origin})
	}
	severity := map[string]int{VerdictAsymmetry: 0, VerdictUniform: 1}
	sort.Slice(rowsOut, func(i, j int) bool {
		a, b := rowsOut[i].family, rowsOut[j].family
		if severity[a.Verdict] != severity[b.Verdict] {
			return severity[a.Verdict] < severity[b.Verdict]
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if len(a.Variants) != len(b.Variants) {
			return len(a.Variants) < len(b.Variants)
		}
		// Same template on two origins must order
		// deterministically, not by map iteration.
		return rowsOut[i].origin < rowsOut[j].origin
	})
	out := []Family{}
	for _, row := range rowsOut {
		out = append(out, row.family)
	}
	return out
}

// variantRank orders variants oldest-first for reporting:
// legacy, beta, unversioned, then numeric versions by
// their version string.
func variantRank(name string) string {
	switch name {
	case "legacy":
		return "0-legacy"
	case "beta":
		return "1-beta"
	case VariantUnversioned:
		return "2-unversioned"
	default:
		// Numeric versions oldest-first: v2 < v2.9 <
		// v2.10 < v10 (zero-padded components).
		parts := strings.Split(strings.TrimPrefix(name, "v"), ".")
		padded := make([]string, len(parts))
		for i, part := range parts {
			padded[i] = fmt.Sprintf("%08s", part)
		}
		return "3-" + strings.Join(padded, ".")
	}
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normalizeLabel folds an identity label to its first
// field, dropping format characters, folding lookalikes
// and case, and turning controls into field breaks, so
// padded/confusable spellings of one identity aggregate
// and a label cannot inject lines into a rendered detail
// (wave-34 sibling pattern). A secret-shaped label is
// redacted whole: identities are names, never credentials.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	if len(fields[0]) > 64 || containsSecretShape(fields[0]) {
		// Over-long labels redact like over-long
		// methods: identities are names, not payloads.
		return "{redacted}"
	}
	return strings.ToLower(fields[0])
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it. Format/control characters drop and
// lookalikes fold, so a fullwidth or split spelling
// aggregates with the plain form; a secret-shaped or
// over-long method is redacted, never printed.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if r < 0x20 || r >= 0x7f && r <= 0x9f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, method)
	fields := strings.Fields(method)
	if len(fields) == 0 {
		return ""
	}
	if len(fields[0]) > 32 || containsSecretShape(fields[0]) {
		return "{redacted}"
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if strings.HasPrefix(clean, `\\`) {
		// A browser resolves \\host as //host.
		clean = strings.ReplaceAll(clean, "\\", "/")
	}
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			clean = scheme + strings.ReplaceAll(clean[i:], "\\", "/")
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(clean, "://")
	if i < 0 {
		return nil, err
	}
	rest := clean[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return nil, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return nil, err
		}
	}
	return url.Parse(clean[:i+3] + userinfo + decoded + suffix)
}

// canonicalHostPort renders a host[:port] authority in
// canonical form: lower case, trailing dot dropped, IP
// spellings folded (WHATWG IPv4 forms and IPv6), and the
// port dropped only when it is the scheme's default —
// http://host:443 is a different service from
// http://host, and must not merge with it.
func canonicalHostPort(scheme, hostport string) string {
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	} else {
		host = strings.Trim(hostport, "[]")
	}
	host = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, host)
	host = strings.ToLower(strings.TrimRight(host, "."))
	if strings.Contains(host, "xn--") {
		// A punycode label is the unicode label it
		// encodes (redirect/cachepoison precedent).
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok &&
					decoded != "" &&
					!strings.ContainsAny(decoded, "./:\\") {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if v4, ok := parseWHATWGIPv4(host); ok {
		host = v4
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	// Leading-zero spellings name the same port
	// (:0443 is the https default, :08443 is :8443).
	if port != "" {
		if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
			port = trimmed
		} else {
			port = "0"
		}
	}
	defaultPort := map[string]string{"http": "80", "https": "443"}[strings.ToLower(scheme)]
	if port == "" || port == defaultPort {
		return host
	}
	return host + ":" + port
}

// parseWHATWGIPv4 folds WHATWG IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433) to dotted decimal.
func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}
