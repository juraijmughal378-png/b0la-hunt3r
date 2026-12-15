package models

import (
	"math"
	"net/url"
	"strings"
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
func FoldPathSegment(segment string) string {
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
	return segment
}

// IsTokenPathSegment reports whether one URL path segment
// is shaped like an opaque token rather than route
// structure. See the file comment for the exact rule.
func IsTokenPathSegment(segment string) bool {
	if segment == "" {
		return false
	}
	// One percent-decoding pass: a token does not stop
	// being a token because it was escaped for transport.
	if decoded, err := url.PathUnescape(segment); err == nil && decoded != segment {
		if IsTokenPathSegment(decoded) {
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
				if IsTokenPathSegment(part) {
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
			IsTokenPathSegment(value) {
			return true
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
	if scheme == "" {
		return strings.ToLower(parsed.Host) + path
	}
	return scheme + "://" + strings.ToLower(parsed.Host) + path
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
	for _, part := range parts {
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
	if len(trimmed) < 24 || !isBase64URLChars(trimmed) {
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
	for _, r := range s {
		if !isHex(string(r)) {
			return false
		}
	}
	return true
}
