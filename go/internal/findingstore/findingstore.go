// Package findingstore deduplicates BOLA findings
// across runs by a stable fingerprint.
//
// The same access-control hole is rediscovered on
// every run, but rarely with byte-identical evidence:
// the canary object is re-planted (new object id, new
// marker), the replay hits a different instance of
// the same route, and query parameters such as
// pagination or cache-busters drift. Counting those
// as new findings inflates every report and breaks
// run-over-run diffing ("what is actually new since
// yesterday?"), which is the question a client
// paying for re-tests asks first.
//
// A finding's identity is therefore the tuple
// (class, owner, accessed-as, method, URL template),
// where the URL template replaces instance-specific
// path segments — numeric ids, UUIDs, and long opaque
// tokens — with {id} and drops the query string and
// fragment. The marker hash is deliberately NOT part
// of the fingerprint: a re-planted canary proves the
// same hole with fresh evidence and must deduplicate
// against the original, not spawn a twin. Title and
// Reportable are likewise excluded — they are
// presentation and policy, not identity; rewording a
// title or flipping reportability must not resurrect
// a known finding as "new".
//
// The store keeps the first finding seen under each
// fingerprint (first evidence wins; later duplicates
// are reported as not-new and discarded), is safe for
// concurrent use by parallel replay workers, and
// round-trips through JSON so a run can load the
// previous run's store and diff against it.
package findingstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Bounds for untrusted store documents and stored text.
// A store file is previous-run state read back from disk;
// without caps a corrupt or hostile file could force
// unbounded allocation (a few megabytes of "{}" findings
// expand into a huge map). The caps are far above any
// plausible BOLA finding count for one target.
const (
	maxStoreBytes    = 32 << 20
	maxStoreFindings = 100000
	maxJSONDepth     = 32
	maxTitleBytes    = 8192
	maxMarkerBytes   = 512
)

// Finding is one confirmed (or candidate) BOLA /
// access-control finding. OwnerLabel names the
// identity the accessed object belongs to,
// AccessedAs the identity that actually received it,
// and MarkerSHA256 the hash of the canary marker that
// proved the access. Reportable is the reporting
// policy verdict, carried for consumers but excluded
// from the fingerprint.
type Finding struct {
	Title        string `json:"title"`
	Class        string `json:"class"`
	OwnerLabel   string `json:"owner_label"`
	AccessedAs   string `json:"accessed_as"`
	Method       string `json:"method"`
	URL          string `json:"url"`
	MarkerSHA256 string `json:"marker_sha256"`
	Reportable   bool   `json:"reportable"`
}

// Fingerprint returns the stable identity of f: the
// SHA-256 hex digest over the length-prefixed fields
// class, owner, accessedAs, method and url-template.
// Length prefixes keep field boundaries unambiguous: with
// a plain separator join, class "bola|read" + owner
// "victim" would collide with class "bola" + owner
// "read|victim" and a distinct finding would dedupe away.
// Class and method are case-folded (they come from
// fixed vocabularies spelled inconsistently across
// producers); owner and accessed-as labels keep their
// case, since identity labels may be case-significant.
// Padding drift — surrounding/internal whitespace runs,
// BOM/zero-width padding, fullwidth spellings — is
// canonicalised in every identity field so one hole
// does not split into many findings, and secrets are
// redacted exactly as they are at rest, so the stored
// (sanitised) finding fingerprints identically to the
// original. MarkerSHA256, Title, and Reportable never
// contribute.
func Fingerprint(f Finding) string {
	parts := []string{
		canonicalIdentity(f.Class, identityClass),
		canonicalIdentity(f.OwnerLabel, identityLabel),
		canonicalIdentity(f.AccessedAs, identityLabel),
		canonicalIdentity(f.Method, identityMethod),
		TemplateURL(f.URL),
	}
	var b strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&b, "%d:%s;", len(part), part)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// TemplateURL reduces a URL to its route template:
// query and fragment are stripped, the host (when
// present) is lowercased and kept so the same path on
// different hosts stays distinct, and each
// instance-specific path segment becomes {id}. A
// bare path (no scheme/host) templates the same way.
// Unparseable input is templated as a raw path rather
// than rejected — fingerprinting must never fail on
// odd evidence.
//
// Spellings of the same route canonicalise together so
// one hole does not split into many findings: default
// ports and a trailing-dot host are dropped, percent-
// encoded segment characters are decoded (an encoded
// slash stays encoded — it is not a separator), empty
// and "." segments collapse, ".." pops the previous
// segment, and a trailing slash is dropped. Backslash
// separators in special-scheme URLs, scheme-less host
// spellings, and route-placeholder spellings (:id,
// {id}, [id], <id>) canonicalise too.
//
// The authority is parsed by hand, not with url.Parse:
// a URL url.Parse rejects (invalid port, invalid escape
// in the host) used to fall back to raw-path templating
// and leak its userinfo credentials into the template.
// Here userinfo, query, fragment, matrix parameters and
// labelled secrets never appear in a template.
func TemplateURL(raw string) string {
	raw = normaliseURLText(raw)
	raw = canonicaliseSpecialScheme(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	// Redact over the whole URL, not per segment: a marker
	// riding in the authority/scheme or split across path
	// segments must not survive into the template.
	raw = redactSecretsURL(raw)
	scheme, authority, path, opaque := splitURL(raw)
	prefix := ""
	switch {
	case authority != "":
		host := canonicalAuthority(scheme, authority)
		if scheme != "" {
			prefix = scheme + "://" + host
		} else {
			prefix = "//" + host
		}
	case opaque:
		prefix = scheme + ":"
	}
	if path == "" && !opaque {
		path = "/"
	}
	absolute := prefix != "" || strings.HasPrefix(path, "/")
	var stack []string
	for _, rawSeg := range strings.Split(path, "/") {
		seg := decodeSegment(rawSeg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix parameters are instance data
		}
		if i := strings.IndexAny(seg, "?#"); i >= 0 {
			seg = seg[:i] // encoded query/fragment delimiter
		}
		if basis, ok := redactedSegmentBasis(rawSeg); ok {
			seg = basis
		} else {
			seg = redactSecrets(seg, true)
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if n := len(stack); n > 0 && stack[n-1] != ".." {
				stack = stack[:n-1]
			} else if !absolute {
				stack = append(stack, seg)
			}
			continue
		}
		stack = append(stack, templateSegment(seg))
	}
	if opaque {
		return prefix + strings.Join(stack, "/")
	}
	if absolute {
		return prefix + "/" + strings.Join(stack, "/")
	}
	if len(stack) == 0 {
		return "."
	}
	return strings.Join(stack, "/")
}

var schemeRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):(.*)$`)

// canonicaliseSpecialScheme rewrites special-scheme URLs
// the way browsers read them: "https:\\host\api" and
// "https:host/api" are the same route as
// "https://host/api". Non-special schemes and bare
// paths keep their backslashes.
func canonicaliseSpecialScheme(raw string) string {
	m := schemeRe.FindStringSubmatch(raw)
	if m == nil {
		if strings.HasPrefix(raw, "//") {
			return strings.ReplaceAll(raw, "\\", "/")
		}
		return raw
	}
	switch strings.ToLower(m[1]) {
	case "http", "https", "ws", "wss", "ftp":
	default:
		return raw
	}
	rest := strings.TrimLeft(m[2], "/\\")
	rest = strings.ReplaceAll(rest, "\\", "/")
	return strings.ToLower(m[1]) + "://" + rest
}

// splitURL splits a query/fragment-free URL into scheme,
// authority (userinfo still attached), path, and whether
// it is an opaque scheme:path form. A scheme-less first
// segment that is host-like (dotted host, host:port, or
// userinfo@host) is treated as an authority so
// "api.example.com/api/1" and "//api.example.com/api/1"
// are one route.
func splitURL(raw string) (scheme, authority, path string, opaque bool) {
	if i := strings.Index(raw, "://"); i > 0 {
		scheme = strings.ToLower(raw[:i])
		rest := raw[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return scheme, rest[:j], rest[j:], false
		}
		return scheme, rest, "", false
	}
	if strings.HasPrefix(raw, "//") {
		rest := raw[2:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return "", rest[:j], rest[j:], false
		}
		return "", rest, "", false
	}
	// Scheme-less authority?
	first, rest := raw, ""
	if j := strings.Index(raw, "/"); j >= 0 {
		first, rest = raw[:j], raw[j:]
	}
	if isHostLikeSegment(first) {
		return "", first, rest, false
	}
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		// host:port/path was claimed above; anything else
		// with a scheme is opaque (mailto:, custom:).
		return strings.ToLower(m[1]), "", m[2], true
	}
	return "", "", raw, false
}

func isHostLikeSegment(seg string) bool {
	if seg == "" || strings.ContainsAny(seg, " \t") {
		return false
	}
	host := seg
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:] // userinfo@host
		if host == "" {
			return false
		}
	} else if strings.Contains(seg, "@") {
		return false
	}
	if strings.HasPrefix(host, "[") {
		return strings.Contains(host, "]")
	}
	name := host
	if i := strings.LastIndex(host, ":"); i >= 0 {
		name, port := host[:i], host[i+1:]
		if port == "" || !isAllDigits(port) {
			return false
		}
		// host:port — a bare word with a numeric port is
		// a host (localhost:8080), not a scheme.
		return name != "" && !strings.Contains(name, ":")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
	}
	tld := labels[len(labels)-1]
	return isAlpha(tld) && len(tld) >= 2
}

// canonicalAuthority renders an authority for a template:
// userinfo dropped, host lowercased with trailing dots
// and percent-encoding canonicalised, default port for
// the scheme dropped, other ports kept (leading zeros
// normalised; a non-numeric port is kept verbatim so
// distinct broken spellings stay distinct, minus any
// credentials).
func canonicalAuthority(scheme, authority string) string {
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		if j := strings.Index(authority, "]"); j >= 0 {
			host = authority[:j+1]
			if rest := authority[j+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, port = authority[:i], authority[i+1:]
	}
	if decoded, err := url.PathUnescape(host); err == nil &&
		!strings.ContainsAny(decoded, "/\\@: ?#") {
		host = decoded
	}
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		// IPv6 spelling drift ([0:0::1] vs [::1], v4-mapped
		// forms) is one host; render the canonical form.
		if ip := net.ParseIP(host[1 : len(host)-1]); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				host = v4.String()
			} else {
				host = "[" + ip.String() + "]"
			}
		}
	}
	if v4, ok := canonicalIPv4Host(host); ok {
		// WHATWG IPv4 spelling drift (2130706433,
		// 0x7f000001, 0177.0.0.1, 127.1) is one host,
		// exactly as the IPv6 drift above is
		// (lane BY wave10 2026-12-30).
		host = v4
	}
	host = hashSecretHostLabels(host)
	if port != "" {
		if isAllDigits(port) {
			port = normalisePort(port)
			if port == defaultPort(scheme) {
				port = ""
			}
		} else if len(port) == 64 && isHex(port) {
			port = strings.ToLower(port) // already hashed
		} else {
			// A non-numeric port is not a port; it is a
			// credential carrier spelling (2026-12-29).
			// Hash it like a secret segment: distinct
			// spellings stay distinct, the value itself
			// never reaches a template.
			sum := sha256.Sum256([]byte(strings.ToLower(port)))
			port = hex.EncodeToString(sum[:])
		}
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// canonicalIPv4Host renders a WHATWG IPv4 host
// spelling — 1-4 dot-separated parts, each decimal,
// 0x-hex or leading-0 octal, the last part spanning
// the remaining bytes — as dotted decimal, so
// 2130706433, 0x7f000001, 0177.0.0.1, 127.1 and
// 127.0.0.1 are one host. Anything that is not a
// valid spelling of that form (a hostname, an
// out-of-range part, five parts) reports false and
// keeps its verbatim spelling: distinct broken
// spellings stay distinct.
func canonicalIPv4Host(host string) (string, bool) {
	parts := strings.Split(strings.TrimRight(host, "."), ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return "", false
		}
	}
	if nums[len(nums)-1] >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := nums[len(nums)-1]
	for i, n := range nums[:len(nums)-1] {
		addr += n << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		addr>>24&0xff, addr>>16&0xff, addr>>8&0xff, addr&0xff), true
}

func parseIPv4Part(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base, digits := 10, part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	for i := 0; i < len(digits); i++ {
		if digitValue(digits[i], base) < 0 {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(digits, base, 64)
	return n, err == nil
}

func digitValue(c byte, base int) int {
	switch {
	case c >= '0' && c <= '9':
		if int(c-'0') < base {
			return int(c - '0')
		}
	case base == 16 && c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case base == 16 && c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func defaultPort(scheme string) string {
	switch scheme {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	case "ftp":
		return "21"
	}
	return ""
}

// decodeSegment percent-decodes one path segment for
// templating, unless the decoding would change the
// segment's structure (an encoded slash, backslash or
// control character): those stay in their encoded form
// so distinct routes cannot collapse together.
func decodeSegment(seg string) string {
	decoded, err := url.PathUnescape(seg)
	if err != nil || decoded == seg {
		return seg
	}
	for _, r := range decoded {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			// A decoded id shape is still an id even if it
			// needed encoding to travel (braced UUIDs).
			if isIDLike(decoded) || isBracedUUID(decoded) {
				return decoded
			}
			return seg
		}
	}
	return decoded
}

// templateSegment maps one path segment to {id} when
// it looks instance-specific, preserving a file
// extension ("/files/123.pdf" -> "/files/{id}.pdf")
// and a word prefix on separator-joined ids
// ("ord_12345" -> "ord_{id}") so distinct routes
// sharing an id shape do not collapse together.
func templateSegment(seg string) string {
	if seg == "" {
		return seg
	}
	if isEmailLike(seg) || isJWTLike(seg) || isBracedUUID(seg) ||
		isDateLike(seg) || strings.Contains(seg, "@") {
		return "{id}"
	}
	// Strip the whole extension chain (".tar.gz", not
	// just ".gz") and template the stem: stripping one
	// extension left "123.tar" untemplated while the
	// placeholder spelling lost ".tar", so template and
	// instance split (review 2026-12-28 second pass).
	// A stem that does not template returns the segment
	// verbatim, so "report.final.json" stays vocabulary.
	stem, ext := seg, ""
	for {
		i := strings.LastIndex(stem, ".")
		if i <= 0 {
			break
		}
		if suffix := stem[i+1:]; !isAlpha(suffix) || len(suffix) > 8 {
			break
		}
		ext = stem[i:] + ext
		stem = stem[:i]
	}
	if templated, ok := templateStem(stem); ok {
		return templated + ext
	}
	return seg
}

// templateStem templates one extension-free segment stem,
// reporting whether it carried an instance id or a
// placeholder at all.
func templateStem(stem string) (string, bool) {
	// A placeholder templates like the instance it stands
	// for, extension included ("{id}.json", ":id.json" ->
	// "{id}.json", as "123.json" does); checking the whole
	// segment only left bracketed forms verbatim and
	// dropped the colon form's extension (2026-12-28).
	if isPlaceholder(stem) {
		return "{id}", true
	}
	if isIDLike(stem) {
		return "{id}", true
	}
	// Wave3 lane P 2026-12-25: composite numeric ids
	// ("1-2", "123_456" — tenant-object pairs) templated
	// only their tail ("1-{id}"), so the same hole split
	// per leading component; and a colon-joined id
	// ("order:123") never templated at all. Both are
	// instance ids, not route vocabulary.
	if isCompositeNumericID(stem) {
		return "{id}", true
	}
	if i := strings.LastIndex(stem, ":"); i > 0 && isIDLike(stem[i+1:]) {
		return stem[:i+1] + "{id}", true
	}
	if i := strings.LastIndexAny(stem, "-_"); i > 0 && isIDLike(stem[i+1:]) {
		return stem[:i+1] + "{id}", true
	}
	// An embedded placeholder ("file-{id}", "{id}-thumb")
	// is the same route as its concrete instance
	// ("file-123", "123-thumb"); whole-segment checking
	// left it verbatim with its placeholder name, so
	// template and instance split (review 2026-12-28
	// second pass).
	if replaced := replaceEmbeddedPlaceholders(stem); replaced != stem {
		return replaced, true
	}
	// A numeric component anywhere in a hyphen/underscore
	// compound ("123-thumb", "file-123-thumb") is the
	// instance id the placeholder spelling names; only
	// the tail templated before, so the concrete form
	// split per id. Word compounds stay vocabulary.
	if replaced, ok := templateNumericComponent(stem); ok {
		return replaced, true
	}
	return "", false
}

// replaceEmbeddedPlaceholders rewrites bracketed
// placeholder substrings ({userId}, [id], <int:id>) in a
// compound segment to {id}.
func replaceEmbeddedPlaceholders(stem string) string {
	var b strings.Builder
	for i := 0; i < len(stem); {
		c := stem[i]
		if c == '{' || c == '[' || c == '<' {
			close := map[byte]byte{'{': '}', '[': ']', '<': '>'}[c]
			if j := strings.IndexByte(stem[i:], close); j > 0 &&
				isPlaceholder(stem[i:i+j+1]) &&
				// A redaction marker is not a route
				// placeholder: "[redacted]" must stay
				// redacted, never become {id}.
				!strings.HasPrefix(strings.ToLower(stem[i+1:i+j]), "redacted") {
				b.WriteString("{id}")
				i += j + 1
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// templateNumericComponent replaces all-numeric
// hyphen/underscore components of a compound stem with
// {id}, when a word component keeps it a route compound
// rather than a bare composite id.
func templateNumericComponent(stem string) (string, bool) {
	var b strings.Builder
	changed, hasWord := false, false
	for i := 0; i < len(stem); {
		j := i
		for j < len(stem) && stem[j] != '-' && stem[j] != '_' {
			j++
		}
		comp := stem[i:j]
		switch {
		case isAllDigits(comp):
			b.WriteString("{id}")
			changed = true
		default:
			if comp != "" {
				hasWord = true
			}
			b.WriteString(comp)
		}
		if j < len(stem) {
			b.WriteByte(stem[j])
			j++
		}
		i = j
	}
	if !changed || !hasWord {
		return "", false
	}
	return b.String(), true
}

// isIDLike reports whether a segment (or segment
// tail) is an instance identifier rather than a
// route word: all-numeric, a UUID, a long hex string,
// or a long opaque token. Short words — including
// version segments like "v2" and "oauth2" — are route
// vocabulary and never match.
func isIDLike(s string) bool {
	if s == "" {
		return false
	}
	if isAllDigits(s) || isUUID(s) {
		return true
	}
	if len(s) >= 8 && (strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X")) &&
		isHex(s[2:]) {
		return true
	}
	if len(s) > 1 && (s[0] == '-' || s[0] == '+') && isAllDigits(s[1:]) {
		return true
	}
	if len(s) >= 16 && isHex(s) {
		return true
	}
	// Long opaque token (base64url-ish session/object
	// tokens, ULIDs, nanoids): long enough that no
	// human route word reaches it, drawn only from
	// token characters, and containing a digit or
	// mixed case so a long lowercase dictionary word
	// in a route survives.
	if len(s) >= 20 && isTokenChars(s) && (hasDigit(s) || hasMixedCase(s)) {
		return true
	}
	return false
}

// isCompositeNumericID reports whether seg is two or
// more all-numeric components joined by - or _
// ("1-2", "123_456"): a composite instance id. A word
// component ("oauth2-1", "v1-2") is route vocabulary
// and does not match.
func isCompositeNumericID(s string) bool {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '-' || r == '_'
	})
	if len(parts) < 2 {
		return false
	}
	// FieldsFunc drops empty components; a leading,
	// trailing or doubled separator is not this shape.
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "_") ||
		strings.HasSuffix(s, "-") || strings.HasSuffix(s, "_") ||
		strings.Contains(s, "--") || strings.Contains(s, "__") ||
		strings.Contains(s, "-_") || strings.Contains(s, "_-") {
		return false
	}
	for _, part := range parts {
		if !isAllDigits(part) {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return len(s) > 0
}

func isBracedUUID(s string) bool {
	return len(s) == 38 && s[0] == '{' && s[len(s)-1] == '}' &&
		isUUID(s[1:len(s)-1])
}

// isPlaceholder reports whether a segment is a route
// template placeholder in some framework's spelling
// (:userId, {userId}, [id], <int:user_id>) rather than a
// concrete instance: all spellings are the same route.
func isPlaceholder(s string) bool {
	var inner string
	switch {
	case len(s) > 1 && s[0] == ':':
		inner = s[1:]
	case len(s) > 2 && s[0] == '{' && s[len(s)-1] == '}':
		inner = s[1 : len(s)-1]
	case len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']':
		inner = s[1 : len(s)-1]
	case len(s) > 2 && s[0] == '<' && s[len(s)-1] == '>':
		inner = s[1 : len(s)-1]
	default:
		return false
	}
	if inner == "" {
		return false
	}
	for _, r := range inner {
		ok := unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '_' || r == '-' || r == '.' || r == ':'
		if !ok {
			return false
		}
	}
	return true
}

// isDateLike reports whether a segment is a calendar
// date (2026-12-17, 2026-12, optionally with a time
// suffix): instance data, not route vocabulary. Without
// this the day templated alone and one route split per
// day/month/year.
func isDateLike(s string) bool {
	digits := func(sub string) bool { return isAllDigits(sub) }
	switch {
	case len(s) == 7: // YYYY-MM
		return digits(s[:4]) && s[4] == '-' && digits(s[5:])
	case len(s) >= 10: // YYYY-MM-DD...
		if !(digits(s[:4]) && s[4] == '-' && digits(s[5:7]) &&
			s[7] == '-' && digits(s[8:10])) {
			return false
		}
		return len(s) == 10 || s[10] == 'T' || s[10] == ' '
	}
	return false
}

// isEmailLike reports whether a segment is an email
// address — an instance identifier (often PII) in the
// path, never route vocabulary.
func isEmailLike(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || strings.Contains(domain, "@") {
		return false
	}
	for _, r := range local {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) ||
			strings.ContainsRune("._%+-", r)) {
			return false
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		for _, r := range label {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-') {
				return false
			}
		}
	}
	return isAlpha(labels[len(labels)-1]) && len(labels[len(labels)-1]) >= 2
}

// isJWTLike reports whether a segment is a JWT/JWS
// compact serialisation: three base64url parts, the
// header part starting with the usual eyJ ("{" in
// base64url). A dotted filename does not match.
func isJWTLike(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "eyJ") {
		return false
	}
	for _, part := range parts {
		part = strings.TrimRight(part, "=") // base64 padding
		if len(part) < 8 || !isTokenChars(part) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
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
			if !isHexRune(r) {
				return false
			}
		}
	}
	return true
}

func isHex(s string) bool {
	for _, r := range s {
		if !isHexRune(r) {
			return false
		}
	}
	return len(s) > 0
}

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func isAlpha(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return len(s) > 0
}

func isTokenChars(s string) bool {
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func hasDigit(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func hasMixedCase(s string) bool {
	var lower, upper bool
	for _, r := range s {
		lower = lower || (r >= 'a' && r <= 'z')
		upper = upper || (r >= 'A' && r <= 'Z')
	}
	return lower && upper
}

// Store is a thread-safe set of findings keyed by
// fingerprint. The zero value is ready to use.
type Store struct {
	mu       sync.RWMutex
	byFinger map[string]Finding
}

// New returns an empty store.
func New() *Store {
	return &Store{byFinger: make(map[string]Finding)}
}

// Add inserts f and reports whether it was new.
// A duplicate fingerprint keeps the first finding
// stored (first evidence wins) and returns false —
// except that a later duplicate carrying
// Reportable=true upgrades a stored non-reportable
// entry (wave3 lane P 2026-12-25: a candidate seen
// first otherwise buried the confirmed reportable
// finding forever, since reportability is excluded
// from the fingerprint). The upgrade never downgrades.
// At the maxStoreFindings cap a new finding also
// returns false (fail closed): growing past the cap
// would produce a Save document Load must reject.
// A nil store cannot be allocated through the receiver,
// so Add on one fails closed (false) rather than panic.
func (s *Store) Add(f Finding) bool {
	if s == nil {
		return false
	}
	fp := Fingerprint(f)
	clean := sanitiseFinding(f) // outside the lock: redaction is CPU work
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byFinger == nil {
		s.byFinger = make(map[string]Finding)
	}
	if stored, seen := s.byFinger[fp]; seen {
		if f.Reportable && !stored.Reportable {
			stored.Reportable = true
			s.byFinger[fp] = stored
		}
		return false
	}
	if len(s.byFinger) >= maxStoreFindings {
		return false
	}
	s.byFinger[fp] = clean
	return true
}

// Has reports whether a finding with f's fingerprint
// is already stored, without inserting it.
func (s *Store) Has(f Finding) bool {
	if s == nil {
		return false
	}
	fp := Fingerprint(f)
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, seen := s.byFinger[fp]
	return seen
}

// Len returns the number of distinct findings stored.
func (s *Store) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byFinger)
}

// All returns every stored finding sorted by
// fingerprint, so output is deterministic across runs
// regardless of insertion or concurrency order.
func (s *Store) All() []Finding {
	if s == nil {
		return []Finding{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	fps := make([]string, 0, len(s.byFinger))
	for fp := range s.byFinger {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	out := make([]Finding, 0, len(fps))
	for _, fp := range fps {
		out = append(out, s.byFinger[fp])
	}
	return out
}

// wire is the JSON form: findings in fingerprint
// order, so a saved store diffs cleanly between runs.
type wire struct {
	Findings []Finding `json:"findings"`
}

// MarshalJSON serialises the store deterministically
// (findings sorted by fingerprint). It fails closed
// rather than emit a document Load would reject as
// oversize (e.g. one finding with a huge identity
// field): the in-memory store is left intact.
func (s *Store) MarshalJSON() ([]byte, error) {
	findings := s.All()
	if findings == nil {
		findings = []Finding{}
	}
	if len(findings) > maxStoreFindings {
		return nil, fmt.Errorf("findingstore: encode: too many findings (%d)", len(findings))
	}
	data, err := json.Marshal(wire{Findings: findings})
	if err != nil {
		return nil, err
	}
	if len(data) > maxStoreBytes {
		return nil, fmt.Errorf("findingstore: encode: store document too large (%d bytes)", len(data))
	}
	return data, nil
}

// UnmarshalJSON replaces the store's contents with
// the serialised findings, deduplicating by
// fingerprint (first occurrence wins). The shape must
// be exactly what MarshalJSON emits: a null document,
// a missing/null findings list, an unknown key (the
// classic mistyped "finding"), a null entry/field or
// trailing data are errors, never a silent wipe.
// Documents are size-, count- and depth-bounded, and
// invalid UTF-8 or lone surrogate escapes are rejected
// instead of being silently coerced to U+FFFD (which
// would collapse distinct identity labels). On error
// the store is left unchanged.
func (s *Store) UnmarshalJSON(data []byte) error {
	if s == nil {
		return fmt.Errorf("findingstore: decode: nil store")
	}
	if len(data) > maxStoreBytes {
		return fmt.Errorf("findingstore: decode: store document too large (%d bytes)", len(data))
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("findingstore: decode: invalid UTF-8")
	}
	if hasLoneSurrogate(data) {
		return fmt.Errorf("findingstore: decode: lone surrogate escape")
	}
	// Duplicate keys (last one wins in Go's decoder) and
	// case-variant keys ("FINDINGS" matches the findings
	// field case-insensitively) would let a tampered store
	// file silently wipe or replace the real findings.
	if err := rejectDuplicateKeys(data); err != nil {
		return fmt.Errorf("findingstore: decode: %w", err)
	}
	canonical, err := json.Marshal(wire{Findings: []Finding{{}}})
	if err != nil {
		return fmt.Errorf("findingstore: decode: %w", err)
	}
	if err := rejectNonCanonicalKeys(data, canonical); err != nil {
		return fmt.Errorf("findingstore: decode: %w", err)
	}
	var w struct {
		Findings *[]*Finding `json:"findings"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return fmt.Errorf("findingstore: decode: %w", err)
	}
	if w.Findings == nil {
		return fmt.Errorf("findingstore: decode: missing findings list")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("findingstore: decode: trailing data after store")
	}
	if len(*w.Findings) > maxStoreFindings {
		return fmt.Errorf("findingstore: decode: too many findings (%d)", len(*w.Findings))
	}
	fresh := make(map[string]Finding, len(*w.Findings))
	for _, fp := range *w.Findings {
		if fp == nil {
			return fmt.Errorf("findingstore: decode: null finding entry")
		}
		f := *fp
		key := Fingerprint(f)
		if stored, seen := fresh[key]; !seen {
			fresh[key] = sanitiseFinding(f)
		} else if f.Reportable && !stored.Reportable {
			// Same upgrade as Add: a reportable duplicate
			// in a loaded document must not be buried by
			// an earlier candidate entry.
			stored.Reportable = true
			fresh[key] = stored
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byFinger = fresh
	return nil
}

// Save serialises the store to JSON bytes for
// persistence between runs.
func (s *Store) Save() ([]byte, error) {
	return s.MarshalJSON()
}

// Load replaces the store's contents from bytes
// produced by Save.
func (s *Store) Load(data []byte) error {
	return s.UnmarshalJSON(data)
}

// sanitiseFinding returns the copy of f that is safe to
// store, print and persist. Raw canary markers — in any
// spelling: upper/mixed case, fullwidth, percent-encoded,
// split by whitespace, zero-width or punctuation, riding
// in the URL authority/scheme or across path segments —
// become their SHA-256 hash in every field (so a
// marker_sha256 field holding the raw marker is
// converted, not copied). Labelled secrets (password=,
// JSON/quoted forms, api_key:, Bearer/Basic/Token
// credentials, Cookie pairs, known token shapes, PEM
// private keys,
// JWTs) are redacted, email addresses in title/URL are
// hashed, control/bidi bytes that could forge log lines
// or spoof reports are neutralised, invalid UTF-8 is
// coerced deterministically, and the title is bounded.
// The stored URL keeps its route and object-id evidence
// but loses userinfo, query, fragment and matrix
// parameters (where credentials ride) and has secret
// path segments hashed.
//
// Sanitising never changes the fingerprint: identity
// fields are canonicalised through the same redaction
// in Fingerprint, title/marker are not fingerprint
// inputs, and a hash in a URL path templates to {id}
// exactly like the secret segment it replaced. Redaction
// is idempotent, so Save/Load/Save is byte-identical.
func sanitiseFinding(f Finding) Finding {
	f.Title = truncateBytes(sanitiseText(f.Title, true), maxTitleBytes)
	f.Class = sanitiseText(f.Class, false)
	f.OwnerLabel = sanitiseText(f.OwnerLabel, false)
	f.AccessedAs = sanitiseText(f.AccessedAs, false)
	f.Method = sanitiseText(f.Method, false)
	f.URL = sanitiseURL(f.URL)
	f.MarkerSHA256 = sanitiseMarkerField(f.MarkerSHA256)
	return f
}

// sanitiseText makes one text field safe at rest. pii
// additionally hashes email addresses; identity labels
// keep theirs (the label is the identity the operator
// chose to record), title/URL/marker fields do not.
func sanitiseText(s string, pii bool) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = redactSecrets(s, pii)
	return normaliseControls(s)
}

// isInvisibleRune reports whether r renders as nothing:
// soft hyphen, zero-width space, word joiner and the
// invisible operators, tag characters, blank fillers and
// the invisible specials. Such a rune inside an identity
// field split one hole into two fingerprints and
// persisted invisibly in the stored label (review
// 2026-12-28 third pass); only U+200B/U+FEFF were dropped
// before. ZWJ/ZWNJ are deliberately absent: they are
// meaningful in several scripts' identity labels.
func isInvisibleRune(r rune) bool {
	return r == '\u00AD' || r == '\u034F' || r == '\u115F' ||
		r == '\u1160' || r == '\u180E' || r == '\u200B' ||
		(r >= '\u2060' && r <= '\u2064') ||
		(r >= '\u206A' && r <= '\u206F') ||
		r == '\u2800' || r == '\u3164' || r == '\uFEFF' ||
		r == '\uFFA0' || (r >= '\uFFF0' && r <= '\uFFF8') ||
		(r >= '\U000E0000' && r <= '\U000E007F')
}

// normaliseControls replaces control characters (log
// forging, terminal escapes) with spaces and drops bidi
// override/isolate controls, BOM and invisible runes
// (report spoofing). Zero-width joiners are kept: they
// are meaningful in several scripts' identity labels.
func normaliseControls(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isInvisibleRune(r) || (r >= '\u202A' && r <= '\u202E') ||
			(r >= '\u2066' && r <= '\u2069'):
			return -1
		case unicode.IsControl(r):
			return ' '
		}
		return r
	}, s)
}

// normaliseURLText is normaliseControls for URLs, with
// browser URL reading: tab/CR/LF are removed outright
// (so "h.te\tst" is the host h.test, not a new route),
// and padding — spaces, BOM, zero-width — is trimmed.
func normaliseURLText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\r' || r == '\n':
			return -1
		case r == '\uFEFF' || (r >= '\u202A' && r <= '\u202E') ||
			(r >= '\u2066' && r <= '\u2069'):
			return -1
		case unicode.IsControl(r):
			return ' '
		}
		return r
	}, s)
	return strings.Trim(s, " \u00A0\u200B\u200C\u200D\uFEFF")
}

type identityKind int

const (
	identityClass identityKind = iota
	identityLabel
	identityMethod
)

// foldFullwidth maps fullwidth ASCII spellings to ASCII
// (and the ideographic space to a space), so a fullwidth
// marker or "ｐａｓｓｗｏｒｄ＝…" label is recognised by the
// redaction patterns instead of persisting decodably.
func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uFF01' && r <= '\uFF5E':
			return r - 0xFEE0 // fullwidth ASCII
		case r == '\u3000':
			return ' '
		}
		return r
	}, s)
}

// canonicalIdentity is the fingerprint form of an
// identity field: sanitised exactly as at rest, then
// padding-canonicalised (fullwidth folded, zero-width
// padding dropped, whitespace runs collapsed). Class is
// lower-cased with separator drift (kebab/snake/dot/
// slash/space) folded to "-", method upper-cased with
// internal spacing removed (fixed vocabularies); labels
// keep their case and separators.
func canonicalIdentity(s string, kind identityKind) string {
	s = sanitiseText(s, false)
	s = foldFullwidth(s)
	s = foldLookalikesCasePreserving(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\u200B' || r == '\uFEFF':
			return -1
		case kind != identityLabel && (r == '\u200C' || r == '\u200D'):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	switch kind {
	case identityClass:
		s = strings.ToLower(s)
		var b strings.Builder
		sep := false
		for _, r := range s {
			if r == '-' || r == '_' || r == '.' || r == '/' || r == ' ' {
				sep = b.Len() > 0
				continue
			}
			if sep {
				b.WriteByte('-')
				sep = false
			}
			b.WriteRune(r)
		}
		return b.String()
	case identityMethod:
		return strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	}
	return s
}

func truncateBytes(s string, max int) string {
	const suffix = "...[truncated]"
	if len(s) <= max {
		return s
	}
	cut := max - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// --- secret redaction ---

// markerRe matches a canary marker in any spelling a
// producer or a target might echo it back in: any case,
// any character percent-encoded, separator characters
// (whitespace, controls, zero-width, and the punctuation
// a marker gets split by in titles/paths: . _ - / : ; ,)
// between characters. The full 128-bit entropy must
// still appear in order, so ordinary text cannot match.
var markerRe = buildMarkerRe()

func buildMarkerRe() *regexp.Regexp {
	sep := `(?:[\s\x00-\x1f\x7f\x{200b}-\x{200d}\x{feff}._\-/:;,@]*)`
	var b strings.Builder
	b.WriteString(`(?i)`)
	for i, c := range canary.MarkerPrefix {
		if i > 0 {
			b.WriteString(sep)
		}
		if c == '-' {
			// The prefix hyphens themselves may be replaced
			// by another separator or dropped entirely
			// (b0la_canary_…, b0la/canary/…, b0lacanary…).
			b.WriteString(`(?:[\s\x00-\x1f\x7f\x{200b}-\x{200d}\x{feff}._\-/:;,@]|%2d)?`)
			continue
		}
		fmt.Fprintf(&b, `(?:%s|%%%02x)`, regexp.QuoteMeta(string(c)), c)
	}
	hexChar := `(?:[0-9a-f]|%3[0-9]|%4[1-6]|%6[1-6])`
	for i := 0; i < canary.MarkerEntropyBytes*2; i++ {
		b.WriteString(sep)
		b.WriteString(hexChar)
	}
	return regexp.MustCompile(b.String())
}

// canonicalMarker reduces a matched marker spelling to
// the canonical marker, or "" if it does not decode to
// one (the regex should prevent that; fail safe).
func canonicalMarker(match string) string {
	s := foldFullwidth(match)
	if decoded, err := url.PathUnescape(s); err == nil {
		s = decoded
	}
	// Keep only the alphanumeric skeleton: separators of
	// any spelling drop out, the prefix and entropy remain.
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') {
			b.WriteRune(r)
		}
	}
	skeleton := b.String()
	prefix := strings.ReplaceAll(canary.MarkerPrefix, "-", "")
	if !strings.HasPrefix(skeleton, prefix) {
		return ""
	}
	canonical := canary.MarkerPrefix + skeleton[len(prefix):]
	if canary.Valid(canonical) {
		return canonical
	}
	return ""
}

func kvSecretPattern(bareValue string) *regexp.Regexp {
	// Compound labels (2026-12-29): db_password=,
	// aws_secret_access_key=, password_hash= and
	// camelCase dbPassword= persisted verbatim when
	// the pattern demanded a boundary immediately
	// before the core label and the separator
	// immediately after it. A separator-joined prefix
	// and an allowlisted suffix (key/value/hash/id/
	// code/access/...) may surround the core;
	// token_count / password_policy stay vocabulary.
	// Core parity (review 2026-12-30): credential/
	// csrf/passphrase/*_key labels persisted verbatim.
	// Bare key is safe: the label boundary and the
	// separator after it keep monkey=/keyboard= whole.
	core := `(?:password|passwd|pwd|passphrase|passcode|api[-_.]?key|access[-_]?token|` +
		`auth[-_]?token|refresh[-_]?token|id[-_]?token|client[-_]?secret|` +
		`secret|token|session[-_]?id|session|sid|otp|totp|pin|cvv|cvc|` +
		`signature|auth[-_]?code|verification[-_]?code|authorization|auth|` +
		`private[-_]?key|credentials?|csrf|xsrf|key|jsessionid|phpsessid|` +
		`recovery[-_]?code|backup[-_]?code|database[-_]?url|` +
		`connection[-_]?string|dsn|assertion|saml[-_]?response|` +
		`refresh|code|hmac)`
	label := `((?:[A-Za-z0-9]+[-_.])*` + core +
		`(?:[-_.](?:key|value|hash|id|code|access|secret|token|password|credential|auth))*` +
		`|[A-Za-z][A-Za-z0-9]*?(?:Password|Passwd|Passphrase|Passcode|Secret|Token|ApiKey|APIKey|PrivateKey|AccessKey|SessionId|SessionID|Credential|Credentials|Assertion|Refresh|Hmac)(?:Value|Hash|Id|ID|Key|Code)?)`
	return regexp.MustCompile(`(?i)\b` + label +
		`(?:(\s*["']?\s*[:=]\s*")([^"]*)"` +
		`|(\s*["']?\s*[:=]\s*')([^']*)'` +
		`|(\s*["']?\s*[:=]\s*)(\[redacted\]|` + bareValue + `))`)
}

var (
	pemRe = regexp.MustCompile(
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)
	jwtRe = regexp.MustCompile(
		`\beyJ[A-Za-z0-9_-]{5,}={0,2}\.[A-Za-z0-9_-]{3,}={0,2}\.[A-Za-z0-9_-]{3,}={0,2}`)
	bearerRe = regexp.MustCompile(
		`(?i)\b(Bearer|Basic|Token|ApiKey)\s+[A-Za-z0-9._~+/=-]{8,}`)
	bearerURLRe = regexp.MustCompile(
		`(?i)\b(Bearer|Basic|Token|ApiKey)\s+[A-Za-z0-9._~+=-]{8,}`)
	// Labelled secrets in plain (password=x), JSON
	// ("password": "x") and quoted-passphrase
	// (password="correct horse …") spellings. Groups:
	// 1 label, 2/3 double-quoted separator+value,
	// 4/5 single-quoted, 6/7 bare.
	kvSecretRe = kvSecretPattern(`[^\s&;,"'<>\)\]\}]+`)
	// URL form: a bare value stops at "/" so redacting a
	// whole URL cannot swallow following route segments
	// (which would merge distinct routes into one finding).
	kvSecretURLRe = kvSecretPattern(`[^\s&;,"'<>\)\]\}/]+`)
	// A Cookie header is a list of pairs; redacting only
	// the first pair leaves later session/auth pairs.
	cookieRe = regexp.MustCompile(
		`(?i)\b(cookie|set-cookie)(\s*[:=]\s*)` +
			`(?:[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+=[^;,\s]*\s*(?:;\s*)?)+`)
	cookieURLRe = regexp.MustCompile(
		`(?i)\b(cookie|set-cookie)(\s*[:=]\s*)` +
			`(?:[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+=[^;,\s/]*\s*(?:;\s*)?)+`)
	// Token-shape parity with evidenceindex
	// (review 2026-12-30).
	knownTokenRe = regexp.MustCompile(
		`\b(?:(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|` +
			`github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|` +
			`sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{8,}|sk_test_[A-Za-z0-9]{8,}|` +
			`rk_live_[A-Za-z0-9]{8,}|whsec_[A-Za-z0-9]{8,}|npm_[A-Za-z0-9]{8,}|` +
			`hf_[A-Za-z0-9]{8,}|glpat-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{35}|` +
			`SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|xapp-[A-Za-z0-9-]{10,}|` +
			`ya29\.[A-Za-z0-9_-]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}|` +
			`xai-[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|` +
			`dop_v1_[a-f0-9]{32,}|shpat_[a-f0-9]{32}|` +
			`sq0(?:atp|csp)-[A-Za-z0-9_-]{16,})\b`)
	emailRe = regexp.MustCompile(
		`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// redactSecrets replaces secrets in s. Markers and JWTs
// become their SHA-256 hash (the designed proof form;
// distinct secrets stay distinct, and a hash segment
// templates to {id}). Labelled/known-shape secrets
// become [redacted] — a placeholder, not a hash, so a
// low-entropy password cannot be brute-forced from the
// store and re-redaction is idempotent. Unlabelled
// arbitrary strings are evidence and are kept: they
// cannot be told apart from route/object vocabulary.
func redactSecrets(s string, pii bool) string {
	return redactSecretsMode(s, pii, false)
}

// redactSecretsURL is redactSecrets for a whole URL:
// bare labelled values and bearer tokens stop at "/"
// so following route segments survive (see kvSecretURLRe).
// Userinfo is stripped before email hashing: hashing
// "pass@host" as an email first would destroy the "@"
// that marks it as userinfo and leak "user:<hash>" as
// the host.
func redactSecretsURL(s string) string {
	s = redactSecretsMode(s, false, true)
	scheme, authority, path, opaque := splitURL(s)
	if authority != "" {
		if i := strings.LastIndex(authority, "@"); i >= 0 {
			authority = authority[i+1:]
		}
		if scheme != "" {
			s = scheme + "://" + authority + path
		} else {
			s = "//" + authority + path
		}
	} else if opaque {
		s = scheme + ":" + path
	} else {
		s = path
	}
	return emailRe.ReplaceAllStringFunc(s, func(m string) string {
		sum := sha256.Sum256([]byte(m))
		return hex.EncodeToString(sum[:])
	})
}

func redactSecretsMode(s string, pii, urlMode bool) string {
	// Drop invisibles before matching, not after: a
	// marker or label split by a word joiner must join
	// and match, never be cleaned into plain sight at
	// rest (review 2026-12-28 third pass).
	s = strings.Map(func(r rune) rune {
		if isInvisibleRune(r) {
			return -1
		}
		return r
	}, s)
	s = foldFullwidth(s)
	s = pemRe.ReplaceAllString(s, "[redacted]")
	s = markerRe.ReplaceAllStringFunc(s, func(m string) string {
		if canonical := canonicalMarker(m); canonical != "" {
			return canary.Hash(canonical)
		}
		return "[redacted]"
	})
	s = jwtRe.ReplaceAllStringFunc(s, func(m string) string {
		sum := sha256.Sum256([]byte(m))
		return hex.EncodeToString(sum[:])
	})
	if urlMode {
		s = bearerURLRe.ReplaceAllString(s, "$1 [redacted]")
	} else {
		s = bearerRe.ReplaceAllString(s, "$1 [redacted]")
	}
	if urlMode {
		s = cookieURLRe.ReplaceAllString(s, "$1$2[redacted]")
	} else {
		s = cookieRe.ReplaceAllString(s, "$1$2[redacted]")
	}
	kvRe := kvSecretRe
	if urlMode {
		kvRe = kvSecretURLRe
	}
	s = kvRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := kvRe.FindStringSubmatch(m)
		// Exactly one separator/value pair is populated.
		for _, pair := range [][2]int{{2, 3}, {4, 5}, {6, 7}} {
			sep, value := parts[pair[0]], parts[pair[1]]
			if sep == "" {
				continue
			}
			if value == "[redacted]" {
				return m // already redacted: idempotent
			}
			out := parts[1] + sep + "[redacted]"
			if strings.HasSuffix(sep, `"`) {
				out += `"`
			} else if strings.HasSuffix(sep, `'`) {
				out += `'`
			}
			return out
		}
		return m
	})
	s = knownTokenRe.ReplaceAllString(s, "[redacted]")
	if pii {
		s = emailRe.ReplaceAllStringFunc(s, func(m string) string {
			sum := sha256.Sum256([]byte(m))
			return hex.EncodeToString(sum[:])
		})
	}
	return s
}

func sanitiseMarkerField(s string) string {
	trimmed := strings.Trim(s, " \t\r\n\u00A0\u200B\u200C\u200D\uFEFF")
	if markerRe.FindString(trimmed) == trimmed && trimmed != "" {
		if canonical := canonicalMarker(trimmed); canonical != "" {
			return canary.Hash(canonical)
		}
	}
	return truncateBytes(sanitiseText(trimmed, true), maxMarkerBytes)
}

// hashSecretHostLabels hashes token-shaped host labels
// (a credential riding as a subdomain) the way secret
// path segments are hashed (2026-12-29). The hash is
// over the lowercased label so the stored URL and the
// template of the original agree; a 64-hex label is
// already hash-shaped and stays (idempotent).
func hashSecretHostLabels(host string) string {
	if strings.HasPrefix(host, "[") {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if isSecretToken(label) {
			sum := sha256.Sum256([]byte(strings.ToLower(label)))
			labels[i] = hex.EncodeToString(sum[:])
		}
	}
	return strings.Join(labels, ".")
}

// sanitiseAuthority cleans a stored authority: userinfo
// dropped, token-shaped host labels and a non-numeric
// port hashed, ordinary host/port spelling preserved.
func sanitiseAuthority(authority string) string {
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := authority, ""
	hasPort := false
	if strings.HasPrefix(authority, "[") {
		if j := strings.Index(authority, "]"); j >= 0 {
			host = authority[:j+1]
			if rest := authority[j+1:]; strings.HasPrefix(rest, ":") {
				port, hasPort = rest[1:], true
			}
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, port, hasPort = authority[:i], authority[i+1:], true
	}
	host = hashSecretHostLabels(host)
	if !hasPort {
		return host
	}
	if port != "" && !isAllDigits(port) &&
		!(len(port) == 64 && isHex(port)) {
		sum := sha256.Sum256([]byte(strings.ToLower(port)))
		port = hex.EncodeToString(sum[:])
	}
	return host + ":" + port
}

// sanitiseURL returns the stored form of a finding URL:
// route and object-id evidence kept, credentials and
// secret segments removed. See sanitiseFinding.
func sanitiseURL(raw string) string {
	s := normaliseURLText(raw)
	s = canonicaliseSpecialScheme(s)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i] // query/fragment: where tokens ride
	}
	// Whole-URL redaction first (marker in authority/scheme
	// or split across segments), exactly as TemplateURL.
	s = redactSecretsURL(s)
	scheme, authority, path, opaque := splitURL(s)
	var head string
	switch {
	case authority != "":
		authority = sanitiseAuthority(authority)
		if scheme != "" {
			head = scheme + "://" + authority
		} else {
			head = "//" + authority
		}
	case opaque:
		head = scheme + ":"
	}
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		segments[i] = sanitisePathSegment(seg)
	}
	return head + strings.Join(segments, "/")
}

// sanitisePathSegment cleans one stored path segment.
// Matrix parameters are dropped; a segment whose decoded
// form contains a secret is stored in its redacted
// decoded form; a secret-shaped segment (long opaque
// token, long hex, anything with @) is hashed, keeping
// any word prefix and file extension. Ordinary object
// ids (numeric, UUID, short hex) are evidence and kept.
// Every replacement templates exactly like the original.
func sanitisePathSegment(seg string) string {
	if basis, ok := redactedSegmentBasis(seg); ok {
		return basis
	}
	decoded := decodeSegment(seg)
	truncated := false
	if i := strings.Index(decoded, ";"); i >= 0 {
		decoded, truncated = decoded[:i], true
	}
	if i := strings.IndexAny(decoded, "?#"); i >= 0 {
		decoded, truncated = decoded[:i], true
	}
	if hashed, ok := hashSecretSegment(decoded); ok {
		return hashed
	}
	if truncated {
		return decoded
	}
	return seg
}

// redactedSegmentBasis returns the redacted form of a
// segment when its fully percent-decoded form contains
// a secret. Probing the decoded form catches secrets
// hidden behind encoded delimiters (api_key%3D...,
// api_key%0A=...) that the structural decode in
// decodeSegment deliberately leaves encoded. The result
// is control-normalised and cut at any query/fragment
// delimiter so storing it cannot change the URL's
// structure. TemplateURL applies the same basis, so the
// stored segment templates exactly like the original.
func redactedSegmentBasis(seg string) (string, bool) {
	probe, err := url.PathUnescape(seg)
	if err != nil {
		probe = seg
	}
	if i := strings.Index(probe, ";"); i >= 0 {
		probe = probe[:i]
	}
	redacted := redactSecrets(probe, true)
	if redacted == probe {
		return "", false
	}
	redacted = normaliseControls(redacted)
	if i := strings.IndexAny(redacted, "?#"); i >= 0 {
		redacted = redacted[:i]
	}
	return redacted, true
}

func hashSecretSegment(seg string) (string, bool) {
	hash := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	if strings.Contains(seg, "@") {
		return hash(seg), true
	}
	stem, ext := seg, ""
	if i := strings.LastIndex(seg, "."); i > 0 {
		if suffix := seg[i+1:]; isAlpha(suffix) && len(suffix) <= 8 {
			stem, ext = seg[:i], seg[i:]
		}
	}
	if isSecretToken(stem) {
		return hash(stem) + ext, true
	}
	if i := strings.LastIndexAny(stem, "-_:"); i > 0 && isSecretToken(stem[i+1:]) {
		return stem[:i+1] + hash(stem[i+1:]) + ext, true
	}
	return "", false
}

// isSecretToken reports whether a segment (or tail) is
// credential-shaped rather than an object id: a long
// opaque token or long hex string. Numeric ids, UUIDs
// and short hex are object evidence and kept, as is a
// 64-hex segment: that is SHA-256-hash-shaped (including
// this package's own redactions, which must be
// idempotent across Save/Load).
func isSecretToken(s string) bool {
	if len(s) == 64 && isHex(s) {
		return false
	}
	if len(s) >= 32 && isHex(s) {
		return true
	}
	return len(s) >= 20 && isTokenChars(s) &&
		(hasDigit(s) || hasMixedCase(s))
}

func normalisePort(port string) string {
	if port == "" {
		return ""
	}
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

// safeErrorKey renders an object key for an error
// message without echoing a secret a tampered document
// used as a key into logs.
func safeErrorKey(key string) string {
	key = redactSecrets(key, true)
	if runes := []rune(key); len(runes) > 32 {
		key = string(runes[:32]) + "..."
	}
	return strconv.Quote(key)
}

// hasLoneSurrogate reports whether any JSON string in
// data contains a \uD800-\uDFFF escape that is not half
// of a valid surrogate pair. Go's decoder silently
// coerces those to U+FFFD, collapsing distinct labels.
func hasLoneSurrogate(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(data) {
				return false // decoder reports the truncation
			}
			if data[i+1] != 'u' {
				i++ // skip the escaped byte
				continue
			}
			code, ok := parseHex4(data, i+2)
			if !ok {
				i++
				continue // decoder reports the bad escape
			}
			i += 5 // consume \uXXXX
			switch {
			case code >= 0xD800 && code <= 0xDBFF:
				// High surrogate: needs \uDC00-\uDFFF next.
				if i+2 < len(data) && data[i+1] == '\\' && data[i+2] == 'u' {
					if low, ok := parseHex4(data, i+3); ok &&
						low >= 0xDC00 && low <= 0xDFFF {
						i += 6
						continue
					}
				}
				return true
			case code >= 0xDC00 && code <= 0xDFFF:
				return true
			}
		}
	}
	return false
}

func parseHex4(data []byte, at int) (int, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(data[at:at+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

// rejectDuplicateKeys token-scans one JSON document and
// fails if any object repeats a key. Nesting is depth-
// bounded: the token decoder itself imposes no limit,
// and this scan recurses.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after store")
	}
	return nil
}

func scanValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return fmt.Errorf("duplicate object key %s", safeErrorKey(key))
			}
			seen[key] = true
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return fmt.Errorf("unexpected delimiter %q", delim)
}

// rejectNonCanonicalKeys fails if the input uses any
// object key not spelled exactly as MarshalJSON emits it.
func rejectNonCanonicalKeys(data, canonical []byte) error {
	var in, canon any
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if err := json.Unmarshal(canonical, &canon); err != nil {
		return err
	}
	return checkKeys(in, canon)
}

func checkKeys(in, canon any) error {
	if in == nil {
		// The store format has no nulls; Go's decoder would
		// silently coerce a null field to its zero value.
		return fmt.Errorf("null value where the store format has none")
	}
	switch inVal := in.(type) {
	case map[string]any:
		canonMap, ok := canon.(map[string]any)
		if !ok {
			return fmt.Errorf("object where the store format has no object")
		}
		for key, val := range inVal {
			canonVal, ok := canonMap[key]
			if !ok {
				return fmt.Errorf("non-canonical object key %s", safeErrorKey(key))
			}
			if err := checkKeys(val, canonVal); err != nil {
				return err
			}
		}
	case []any:
		canonArr, ok := canon.([]any)
		if !ok || len(canonArr) == 0 {
			if len(inVal) == 0 {
				return nil
			}
			return fmt.Errorf("array where the store format has no array")
		}
		for i, val := range inVal {
			template := canonArr[0]
			if i < len(canonArr) {
				template = canonArr[i]
			}
			if err := checkKeys(val, template); err != nil {
				return err
			}
		}
	}
	return nil
}
