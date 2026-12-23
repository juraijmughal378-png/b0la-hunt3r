package models

import (
	"html"
	"math"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// Endpoint-template redaction (wave 9, 2026-12-10).
//
// Every inventory module renders an endpoint template by
// folding ID-shaped path segments to "{id}" and keeping the
// rest verbatim. Wave 8's self-review found the residual:
// a non-key-shaped token riding in a path segment (a reset
// token, a signed-link secret, a session id in the URL)
// survived verbatim into templates, reports and the
// signals roll-up. This file is the one shared folding
// rule every module now applies to the segments it would
// otherwise keep: token-shaped segments render as
// "{redacted}", ordinary route words and slugs render
// unchanged, and ID-shaped segments stay the caller's
// "{id}" decision (this rule deliberately does not claim
// numeric IDs, UUIDs or 24-hex ObjectIds, so existing
// "{id}" behaviour is unchanged).
//
// The rule is shape-only and conservative in the slug
// direction: a long lowercase hyphenated slug
// (password-reset-confirmation), a camelCase route word
// and a filename are not tokens. What qualifies:
//
//   - a JWT-shaped segment (three base64url parts), or a
//     segment carrying one;
//   - a hex string of 32+ characters containing a letter
//     (pure digits are a numeric ID, not a token);
//   - a base64url string of 24+ characters mixing upper,
//     lower and digit classes; at 32+ characters a digit
//     plus one letter class with enough distinct
//     characters, or upper+lower at high per-character
//     entropy, also qualifies;
//   - the same shapes after one percent-decoding pass,
//     or as the value half of a "name=value" segment;
//   - an email-shaped segment (an account identifier in
//     the path is not route structure either).
//
// A 24-hex ObjectId is explicitly not a token here: it is
// an ID, and modules fold it to "{id}". All-hex strings
// under 32 characters are likewise left to the ID rule.

// FoldPathSegment returns "{redacted}" for a token-shaped
// path segment and the segment unchanged otherwise. It is
// the shared last step of every endpoint-template
// renderer: fold IDs to "{id}" by the module's own rule,
// then pass each surviving segment through here.
// foldCache memoises the pure FoldPathSegment: the
// signals roll-up folds the same segments through 153
// analyzers (2026-12-21 profile: 1.29s cumulative).
// Bounded: beyond the cap, results are computed but
// not stored, so hostile segment variety cannot grow
// memory without limit.
var foldCache sync.Map // string -> string
var foldCacheSize atomic.Int64

const foldCacheCap = 50000

func FoldPathSegment(segment string) string {
	if v, ok := foldCache.Load(segment); ok {
		return v.(string)
	}
	out := foldPathSegment(segment)
	if foldCacheSize.Load() < foldCacheCap {
		if _, loaded := foldCache.LoadOrStore(segment, out); !loaded {
			foldCacheSize.Add(1)
		}
	}
	return out
}

func foldPathSegment(segment string) string {
	// Template/markup injection (wave 7B, 2026-12-22):
	// endpoint templates are printed into reports other
	// tools render, so a segment carrying template-engine
	// delimiters, markup or control characters folds
	// instead of printing verbatim. Single-brace
	// parameter spellings ({id}, {userId}) and Flask-style
	// <id> are the structure templates exist to print and
	// stay.
	if templateInjectionSegment(segment) {
		return "{redacted}"
	}
	if IsTokenPathSegment(segment) {
		return "{redacted}"
	}
	// Opaque/separator-bearing identifier values fold
	// here centrally (2026-12-15 hardening sweep found
	// them printed verbatim by module templates whose
	// own ID rule covered only numeric/UUID/ObjectId).
	if IsOpaqueIDSegment(segment) && !uuidLikeSegment(segment) && !objectIDLikeSegment(segment) {
		return "{id}"
	}
	// Punctuation-glued identifier values (matrix params,
	// urn:/user: prefixes, @handles, braced UUIDs, dotted
	// mixed-case token parts) fold centrally too: a
	// caller's bare-segment ID rule misses every one of
	// these spellings and would print the value verbatim.
	if gluedIDSegment(segment) {
		return "{id}"
	}
	// A separator-bearing segment whose parts are only
	// opaque-ID-sized (a base64 token split by '/' or
	// '\' into two halves) is judged part by part:
	// neither half may ride through verbatim.
	if strings.ContainsAny(segment, `/\`) {
		for _, part := range strings.FieldsFunc(segment, func(r rune) bool {
			return r == '/' || r == '\\'
		}) {
			if FoldPathSegment(part) != part {
				return "{id}"
			}
		}
	}
	return segment
}

// IsTokenPathSegment reports whether one URL path segment
// is shaped like an opaque token rather than route
// structure. See the file comment for the exact rule.
func IsTokenPathSegment(segment string) bool {
	return isTokenPathSegment(segment, 0)
}

func isTokenPathSegment(segment string, depth int) bool {
	// Encoded spellings recurse one layer at a time
	// (percent, entity, name=value). Past a few layers
	// the segment is an encoding onion, not route
	// structure: fold it rather than recursing
	// quadratically on a hostile huge segment.
	if depth > 8 {
		return true
	}
	if segment == "" {
		return false
	}
	// Entity/fullwidth/zero-width/confusable spellings of
	// a token are still the token once rendered or copied.
	if normalized := normalizeLookalikes(segment); normalized != segment {
		if isTokenPathSegment(normalized, depth+1) {
			return true
		}
		segment = normalized
	}
	// A separator-bearing segment (backslash or slash glued
	// into one segment) is judged part by part: a token
	// after the separator must not ride through verbatim.
	if strings.ContainsAny(segment, `/\`) {
		for _, part := range strings.FieldsFunc(segment, func(r rune) bool {
			return r == '/' || r == '\\'
		}) {
			if isTokenPathSegment(part, depth+1) {
				return true
			}
		}
		return false
	}
	// One percent-decoding pass: a token does not stop
	// being a token because it was escaped for transport.
	if decoded, err := url.PathUnescape(segment); err == nil && decoded != segment {
		if isTokenPathSegment(decoded, depth+1) {
			return true
		}
		// A decoded segment carrying a slash or other
		// separator still gets judged whole below via
		// the raw form; do not fall through with the
		// decoded text as if it were one segment.
		if strings.ContainsAny(decoded, "/\\") {
			for _, part := range strings.FieldsFunc(decoded, func(r rune) bool {
				return r == '/' || r == '\\'
			}) {
				if isTokenPathSegment(part, depth+1) {
					return true
				}
			}
			return false
		}
		segment = decoded
	}
	if isJWTShapedSegment(segment) || carriesJWT(segment) {
		return true
	}
	if isEmailShapedSegment(segment) {
		return true
	}
	// name=value: judge the value half.
	if i := strings.Index(segment, "="); i > 0 {
		if value := strings.TrimRight(segment[i+1:], "="); len(value) >= 16 &&
			isTokenPathSegment(value, depth+1) {
			return true
		}
	}
	// A token glued to punctuation (token:…, a,…,
	// auth|…, token&…, a tab or NBSP prefix) is judged
	// by its maximal token-alphabet runs; the
	// whole-segment shape checks below would reject it
	// on the glue alone. Any rune outside the token
	// alphabet is glue, not just a listed few.
	if strings.IndexFunc(segment, func(r rune) bool {
		return !(('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
			('0' <= r && r <= '9') || r == '-' || r == '_' ||
			r == '+' || r == '.' || r == '=')
	}) >= 0 {
		for _, run := range strings.FieldsFunc(segment, func(r rune) bool {
			return !(('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
				('0' <= r && r <= '9') || r == '-' || r == '_' ||
				r == '+' || r == '.' || r == '=')
		}) {
			if run != segment && len(run) >= 8 &&
				isTokenPathSegment(run, depth+1) {
				return true
			}
		}
	}
	if isNumeric(segment) || isUUID(segment) {
		return false
	}
	if isHex(segment) {
		// 24-hex ObjectId and shorter hex are IDs.
		// 32+ hex with a letter is a token/digest shape.
		return len(segment) >= 32 && hasHexLetter(segment)
	}
	return isBase64URLToken(segment)
}

// RedactPath folds every token-shaped segment of a URL
// path to "{redacted}", leaving other segments (including
// ID-shaped ones — the caller owns the "{id}" rule)
// unchanged. For renderers that print a raw path.
func RedactPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = FoldPathSegment(part)
	}
	return strings.Join(parts, "/")
}

// RedactURL renders a request URL safe to print:
// scheme and host kept (lowercased), token-shaped path
// segments folded to "{redacted}", and query, fragment
// and userinfo dropped — a credential riding in any of
// them must not land in a report. An unparseable URL
// renders "/"; a pathless one renders scheme://host/.
func RedactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	path := RedactPath(parsed.Path)
	if path == "" {
		path = "/"
	}
	if parsed.Host == "" {
		return path
	}
	scheme := strings.ToLower(parsed.Scheme)
	// Hostname/Port split the port (and IPv6 brackets)
	// off before label folding, so a token in the last
	// label folds without eating the port.
	host := foldHostLabels(parsed.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := parsed.Port(); port != "" {
		host += ":" + port
	}
	if scheme == "" {
		return host + path
	}
	return scheme + "://" + host + path
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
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
			if !isHexByte(s[i]) {
				return false
			}
		}
	}
	return true
}

func isHexByte(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') ||
		('A' <= b && b <= 'F')
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

func hasHexLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if ('a' <= s[i] && s[i] <= 'f') || ('A' <= s[i] && s[i] <= 'F') {
			return true
		}
	}
	return false
}

// isJWTShapedSegment: three dot-separated base64url parts,
// the first decoding-shaped (eyJ is the base64url of
// `{"`), or all three long and mixed enough that a
// filename or version string cannot explain them.
func isJWTShapedSegment(segment string) bool {
	parts := strings.Split(segment, ".")
	if len(parts) != 3 {
		return false
	}
	for i, part := range parts {
		part = strings.TrimRight(part, "=")
		parts[i] = part
		// An unsigned JWT has an empty signature part; with
		// an eyJ header that is still a credential shape.
		if part == "" && i == 2 && strings.HasPrefix(parts[0], "eyJ") {
			continue
		}
		if len(part) < 4 || !isBase64URLChars(part) {
			return false
		}
	}
	if strings.HasPrefix(parts[0], "eyJ") {
		return true
	}
	return len(segment) >= 40 && hasUpper(segment) &&
		hasLower(segment) && hasDigit(segment)
}

// carriesJWT reports whether a segment contains an
// eyJ-prefixed three-part JWT as a substring (e.g. glued
// to a prefix), which the whole-segment test would miss.
func carriesJWT(segment string) bool {
	i := strings.Index(segment, "eyJ")
	if i < 0 {
		return false
	}
	rest := segment[i:]
	end := 0
	for end < len(rest) && (isBase64URLByte(rest[end]) || rest[end] == '.') {
		end++
	}
	return isJWTShapedSegment(rest[:end])
}

func isEmailShapedSegment(segment string) bool {
	at := strings.Index(segment, "@")
	if at <= 0 || at == len(segment)-1 {
		return false
	}
	domain := segment[at+1:]
	return strings.Contains(domain, ".") &&
		!strings.ContainsAny(segment, " \t")
}

func isBase64URLByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') ||
		('0' <= b && b <= '9') || b == '-' || b == '_'
}

func isBase64URLChars(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isBase64URLByte(s[i]) {
			return false
		}
	}
	return true
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func hasLower(s string) bool {
	for i := 0; i < len(s); i++ {
		if 'a' <= s[i] && s[i] <= 'z' {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if '0' <= s[i] && s[i] <= '9' {
			return true
		}
	}
	return false
}

// isBase64URLToken applies the length/class/entropy rule
// for opaque base64url-shaped segments. Slug shapes are
// protected three ways: separators splitting the segment
// into several short alpha words, a single character
// class, and low distinct-character count.
func isBase64URLToken(segment string) bool {
	trimmed := strings.TrimRight(segment, "=")
	// Standard-alphabet base64 carries '+' where base64url
	// carries '-'; both are opaque-token shapes.
	if len(trimmed) < 24 || !isBase64TokenChars(trimmed) {
		return false
	}
	upper, lower, digit := hasUpper(trimmed), hasLower(trimmed), hasDigit(trimmed)
	classes := 0
	for _, present := range []bool{upper, lower, digit} {
		if present {
			classes++
		}
	}
	if classes < 2 {
		return false
	}
	// Slug guard: three or more separator-joined parts
	// that are each plain words (letters, maybe trailing
	// digits) read as a route slug, not a token — unless
	// one part is itself token-length.
	if parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '-' || r == '_'
	}); len(parts) >= 3 {
		slug := true
		for _, part := range parts {
			if len(part) >= 24 || !isSlugWord(part) {
				slug = false
				break
			}
		}
		if slug {
			return false
		}
	}
	if upper && lower && digit {
		return true
	}
	if len(trimmed) < 32 {
		return false
	}
	if digit && (upper || lower) {
		return distinctBytes(trimmed) >= 12
	}
	// Upper+lower with no digit: only at entropy a
	// camelCase route word does not reach.
	return upper && lower && shannonPerByte(trimmed) >= 4.2
}

// isSlugWord reports whether a separator-delimited part
// reads as a word: letters with at most a short digit
// tail (reset, confirmation, v2, 2026).
func isBase64TokenChars(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isBase64URLByte(s[i]) && s[i] != '+' {
			return false
		}
	}
	return true
}

func isSlugWord(part string) bool {
	letters := 0
	for i := 0; i < len(part); i++ {
		switch {
		case ('a' <= part[i] && part[i] <= 'z') ||
			('A' <= part[i] && part[i] <= 'Z'):
			letters++
		case '0' <= part[i] && part[i] <= '9':
		default:
			return false
		}
	}
	return letters > 0 || isNumeric(part)
}

func distinctBytes(s string) int {
	var seen [256]bool
	n := 0
	for i := 0; i < len(s); i++ {
		if !seen[s[i]] {
			seen[s[i]] = true
			n++
		}
	}
	return n
}

func shannonPerByte(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(s))
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsOpaqueIDSegment reports whether a path segment looks
// like an opaque identifier value rather than route
// structure: 8+ characters mixing letters and digits,
// separators (- _ .) allowed, or a negative number.
// Printing such a segment verbatim in a template leaks
// the identifier value, so inventories collapse it to
// {id}. Route words (letters only, or short) stay.
func IsOpaqueIDSegment(segment string) bool {
	// Phone-number shape: '+' then 10+ digits, separators
	// allowed. An identifier value, not route structure.
	if strings.HasPrefix(segment, "+") {
		digits := 0
		phone := true
		for _, r := range segment[1:] {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r == '-' || r == '.':
			default:
				phone = false
			}
		}
		if phone && digits >= 10 {
			return true
		}
	}
	if len(segment) < 8 {
		// Negative numeric IDs of 4+ digits.
		if strings.HasPrefix(segment, "-") && len(segment) >= 5 {
			for _, r := range segment[1:] {
				if r < '0' || r > '9' {
					return false
				}
			}
			return true
		}
		return false
	}
	hasLetter, hasDigit := false, false
	digits := 0
	hasSep := false
	for _, r := range segment {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
			digits++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		case r == '-' || r == '_' || r == '.':
			hasSep = true
		default:
			return false
		}
	}
	// One digit in a long route word (version2,
	// grpc.reflection.v1.ServerReflection) is structure,
	// not an identifier value. Dotted qualified names
	// need digit weight to count as identifiers.
	if strings.Contains(segment, ".") {
		return hasLetter && digits >= 3
	}
	return hasLetter && hasDigit && (digits >= 2 || hasSep)
}

func uuidLikeSegment(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !isHex(string(r)) {
				return false
			}
		}
	}
	return true
}

func objectIDLikeSegment(s string) bool {
	if len(s) != 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

// normalizeLookalikes maps entity-encoded, fullwidth,
// zero-width-spliced and common confusable spellings to
// the plain ASCII text they render as, for detection
// only: a segment that normalises to a route word is
// still returned verbatim by FoldPathSegment.
func normalizeLookalikes(s string) string {
	if strings.Contains(s, "&") {
		s = html.UnescapeString(s)
	}
	// ASCII fast path (2026-12-21 speed): every
	// transformation below triggers on runes >= 0x00ad,
	// so a pure-ASCII string is returned unchanged
	// without the rune-by-rune builder rebuild that
	// dominated FoldPathSegment on ordinary segments.
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	changed := false
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xff01 && r <= 0xff5e: // fullwidth ASCII
			r -= 0xfee0
			changed = true
		case r == 0x3000: // ideographic space
			r = ' '
			changed = true
		case r == 0x200b || r == 0x200c || r == 0x200d ||
			r == 0x200e || r == 0x200f || r == 0x2060 ||
			r == 0xfeff || r == 0x00ad ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069):
			changed = true
			continue // zero-width / bidi / soft hyphen
		default:
			if mapped, ok := confusableLatin[r]; ok {
				r = mapped
				changed = true
			}
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

// confusableLatin maps Cyrillic/Greek letters that render
// as Latin letters to the Latin letter they imitate.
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
}

// gluedIDSegment reports whether a punctuation-bearing
// segment carries an identifier value as one of its parts:
// a matrix parameter, a prefixed ID, an @handle, a
// wrapper-braced UUID/ObjectId, or a dotted sequence of
// mixed-case token parts.
func gluedIDSegment(segment string) bool {
	if trimmed := strings.Trim(segment, "{}[]()<>\"'"); trimmed != segment {
		if uuidLikeSegment(trimmed) || objectIDLikeSegment(trimmed) ||
			IsOpaqueIDSegment(trimmed) ||
			(isNumeric(trimmed) && len(trimmed) >= 6) {
			return true
		}
	}
	// Any separator outside the identifier alphabet
	// glues the value to its surroundings: ';', ':',
	// '&', '=', a tab, … (a bare numeric segment has
	// no separator and stays the caller's "{id}" call).
	if strings.IndexFunc(segment, func(r rune) bool {
		return !(('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
			('0' <= r && r <= '9') || r == '-' || r == '_' || r == '.')
	}) >= 0 {
		for _, part := range strings.FieldsFunc(segment, func(r rune) bool {
			return !(('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
				('0' <= r && r <= '9') || r == '-' || r == '_' || r == '.')
		}) {
			candidate := part
			if i := strings.LastIndex(candidate, "="); i >= 0 {
				candidate = candidate[i+1:]
			}
			candidate = strings.Trim(candidate, "{}[]()<>\"'")
			if uuidLikeSegment(candidate) || objectIDLikeSegment(candidate) ||
				IsOpaqueIDSegment(candidate) ||
				(isNumeric(candidate) && len(candidate) >= 6) {
				return true
			}
		}
	}
	// Dotted token parts: three or more mixed-case parts
	// of 6+ characters. Filenames and qualified names
	// have a lowercase or short part and stay.
	if parts := strings.Split(segment, "."); len(parts) >= 3 && len(segment) >= 24 {
		dotted := true
		for _, part := range parts {
			if len(part) < 6 || !hasUpper(part) || !hasLower(part) {
				dotted = false
				break
			}
		}
		if dotted {
			return true
		}
	}
	return false
}

// foldHostLabels lowercases a host and folds any
// token-shaped label (a secret riding in a subdomain)
// to "{redacted}". A long label the path rule would
// fold as an opaque ID (a hyphen-joined token the slug
// guard keeps) folds too; short ordinary labels and IP
// literals pass through lowercased as before.
func foldHostLabels(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if IsTokenPathSegment(label) ||
			(len(label) >= 16 && FoldPathSegment(label) != label) {
			labels[i] = "{redacted}"
		} else {
			labels[i] = strings.ToLower(label)
		}
	}
	return strings.Join(labels, ".")
}

// templateDelimiters are the opener/closer spellings of
// the common template engines (Jinja/Twig/Nunjucks,
// ERB/EJS, EL/SpEL, Thymeleaf, Ruby/JS interpolation).
var templateDelimiters = []string{
	"{{", "}}", "{%", "%}", "${", "#{", "*{",
	"<%", "%>", "[[", "]]",
}

// templateInjectionSegment reports whether a segment
// carries template delimiters, markup, a markdown link,
// a backtick or control characters — in plain form or in
// a percent/entity/fullwidth/zero-width spelling that
// decodes or renders to the same payload.
func templateInjectionSegment(segment string) bool {
	// Fast path: no trigger byte and pure ASCII means no
	// plain or encoded spelling can be present.
	trigger := false
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c < 0x20 || c == 0x7f || c >= 0x80 {
			trigger = true
			break
		}
		switch c {
		case '{', '}', '$', '#', '*', '<', '%', '[', ']', '`', '&':
			trigger = true
		}
		if trigger {
			break
		}
	}
	if !trigger {
		return false
	}
	s := segment
	for pass := 0; pass < 4; pass++ {
		if templateInjectionText(s) {
			return true
		}
		next := normalizeLookalikes(s)
		if decoded, err := url.PathUnescape(next); err == nil {
			next = decoded
		}
		if next == s {
			return false
		}
		s = next
	}
	return templateInjectionText(s)
}

func templateInjectionText(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	for _, delim := range templateDelimiters {
		if strings.Contains(s, delim) {
			return true
		}
	}
	if strings.Contains(s, "](") || strings.Contains(s, "`") {
		return true
	}
	// Markup: '<' opening a tag/comment/PI. A bare
	// placeholder (<id>, <int:id>) is route structure;
	// a bare HTML tag name (<script>) is markup.
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '<' {
			continue
		}
		c := s[i+1]
		if c == '/' || c == '!' || c == '?' {
			return true
		}
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') {
			// A placeholder-shaped <name>/<converter:name>
			// glued into a segment (file-<id>) is structure;
			// anything else tag-shaped is markup.
			if end := strings.IndexByte(s[i:], '>'); end > 0 &&
				placeholderSegment(s[i:i+end+1]) {
				i += end
				continue
			}
			return true
		}
	}
	return false
}

// placeholderSegment reports whether the whole segment is
// a Flask-style parameter placeholder: <name> or
// <converter:name>, where a bare name is not an HTML tag.
func placeholderSegment(s string) bool {
	if len(s) < 3 || s[0] != '<' || s[len(s)-1] != '>' {
		return false
	}
	inner := s[1 : len(s)-1]
	name := inner
	if i := strings.Index(inner, ":"); i >= 0 {
		if !isPlaceholderName(inner[:i]) {
			return false
		}
		name = inner[i+1:]
	} else if htmlTagNames[strings.ToLower(inner)] {
		return false
	}
	return isPlaceholderName(name)
}

func isPlaceholderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

var htmlTagNames = map[string]bool{
	"a": true, "audio": true, "base": true, "body": true,
	"button": true, "div": true, "embed": true, "form": true,
	"frame": true, "head": true, "html": true, "iframe": true,
	"img": true, "input": true, "link": true, "meta": true,
	"object": true, "p": true, "script": true, "span": true,
	"style": true, "svg": true, "table": true, "title": true,
	"video": true,
}
