// Package authasym is the read-vs-write authorisation asymmetry
// check: the same object, guarded on read but not on write.
//
// The pattern is confirmed in the wild, not a theory. CVE-2026-71507
// (Dolibarr, CVSS 6.5): the read route on a supplier bank account
// enforced the object-level check (403 for a caller who could not
// see that company), while the create/update/delete routes on the
// same object checked only the general "can edit companies" right —
// so a low-privilege API key could replace a supplier's IBAN and
// redirect the next SEPA payment run. The sibling read already had
// the check; the writes did not.
//
// The empirical case is broader than one CVE. In 107 classified
// HackerOne BOLA disclosures (Kaur, arXiv:2605.25865), Action-Level
// Object BOLA — an unauthorised state-changing action on another
// user's object — is 41.7% of confirmed cases, ahead of the classic
// identifier-substitution read (36.9%); state-changing operations
// are 46.4% of confirmed cases, and deletions alone 15.5%. A tool
// that only tests reads misses nearly half of real BOLA.
//
// This package works from the spec alone, like specsecurity: it
// groups the declared-auth inventory by path and flags every write
// operation (PUT, PATCH, DELETE, POST) whose declared auth is
// strictly weaker than the read (GET, or HEAD when no GET is
// declared) on the same resource, on this ladder:
//
//	secured / global (auth declared) > undeclared (not written down)
//	> public / optional (explicitly no auth, or an empty
//	security alternative that lets anonymous callers in)
//
// A flag is a signal, not a finding: declared auth is paperwork,
// and the spec may lie. It becomes a finding only when the Week 4
// oracle confirms the write actually succeeds cross-identity.
// The check therefore never claims a vulnerability — it tells the
// replay engine (Week 3, when it opens) which write operations to
// try first, in the verb order the evidence supports: PUT, then
// PATCH, then DELETE, then POST.
package authasym

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// writeMethods are the state-changing verbs, in the order the
// evidence says to try them: PUT highest BOLA frequency, then
// PATCH, then DELETE, then POST (vibe-eval, AI-generated CRUD
// catalog, Nov 2025–Apr 2026).
var writeMethods = []string{"PUT", "PATCH", "DELETE", "POST"}

// Asymmetry is one write operation whose declared auth is weaker
// than the read operation on the same path.
type Asymmetry struct {
	// Path is the OpenAPI path template, e.g.
	// /identity/api/v2/user/videos/{video_id}.
	Path string
	// ReadMethod is "GET"; ReadState its declared-auth state.
	ReadMethod string
	ReadState  string
	// WriteMethod / WriteState are the weaker write operation.
	WriteMethod string
	WriteState  string
	// Kind names the shape: write-public-while-read-secured,
	// write-undeclared-while-read-secured,
	// write-public-while-read-undeclared,
	// write-optional-while-read-*, or the honest
	// write-unknown-while-read-* for an unrecognised state.
	Kind string
}

// Detail explains the asymmetry in one sentence, naming what a
// caller refused the read could still do.
func (a Asymmetry) Detail() string {
	return fmt.Sprintf("%s on %s declares %s, but %s declares %s — "+
		"a caller refused the read could still perform the write",
		cleanDetail(a.ReadMethod), cleanDetail(a.Path), cleanDetail(a.ReadState),
		cleanDetail(a.WriteMethod), cleanDetail(a.WriteState))
}

// cleanDetail folds control and format characters in a
// spec-supplied string so a hostile path cannot forge
// report lines or spoof its reading order (bidi controls,
// zero-width characters, C1 controls such as NEL). A
// token-shaped path segment is folded too (wave 5C):
// Detail is a printing boundary, so even a hand-built
// asymmetry cannot print a credential segment.
func cleanDetail(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, value)
	if strings.ContainsAny(value, "/\\") {
		// A hand-built path may still carry a query,
		// fragment, matrix tail or URL userinfo credential
		// (FindAsymmetries output is already cleaned, but
		// Detail is the printing boundary): none of it is
		// route structure and none may reach a report.
		// '?'/'#'/';' inside a {template} stay.
		value = stripAuthority(strings.ReplaceAll(value, "\\", "/"))
		var b strings.Builder
		depth := 0
		for i := 0; i < len(value); i++ {
			switch value[i] {
			case '{', '(':
				depth++
			case '}', ')':
				if depth > 0 {
					depth--
				}
			case '?', '#', ';':
				if depth == 0 {
					// Cut this segment's tail; later
					// segments are still route structure.
					for i < len(value) && value[i] != '/' {
						i++
					}
					i--
					continue
				}
			}
			b.WriteByte(value[i])
		}
		parts := strings.Split(b.String(), "/")
		for i, part := range parts {
			parts[i] = stripSegmentTail(part)
			parts[i] = foldIDSegment(parts[i])
		}
		return models.RedactPath(strings.Join(parts, "/"))
	}
	if secretSegment(value) || models.IsTokenPathSegment(value) ||
		strings.ContainsAny(value, "@,;") || credentialPairValue(value) ||
		schemeCredentialValue(value) {
		return "{redacted}"
	}
	return value
}

// schemeCredentialValue reports a credential word followed
// by its value with only whitespace between ("Bearer
// <token>", "Basic <base64>", "password <value>"): no '='
// or ':' for credentialPairValue to see, and the whole
// string is not itself token-shaped, so it printed
// verbatim at the Detail boundary (lane Q 2026-12-29).
// Control/format characters were folded to U+FFFD above,
// so they count as separators here too.
func schemeCredentialValue(value string) bool {
	fields := strings.Fields(strings.ReplaceAll(value, "�", " "))
	if len(fields) < 2 {
		return false
	}
	switch strings.ToLower(fields[0]) {
	case "bearer", "basic", "password", "passwd", "passphrase",
		"token", "secret", "apikey", "api_key", "api-key",
		"auth", "authorization", "cookie", "session",
		"credential", "credentials":
		return true
	}
	return false
}

// normalizeToken folds a method or state spelling: case is
// normalised by the caller, and whitespace, control and
// format characters inside the token are dropped, so
// "sec ured" or a zero-width-joined spelling cannot hide
// (or manufacture) a declared-auth state. Fullwidth
// lookalikes are not the real tokens (wave26 pin).
func normalizeToken(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, foldExtraLetters(value))
}

// strength ranks a declared-auth state on the ladder
// secured/global (3) > undeclared (2) > public/optional
// (1). Optional is specsecurity's empty-alternative state
// (wave 5C): anonymous callers are allowed, so it is
// public-strength — ranking it unknown manufactured a
// gap beside a public read and hid one beside a secured
// read. Unknown states rank 0, so they never hide a
// weaker write.
func strength(state string) int {
	switch state {
	case "secured", "global":
		return 3
	case "undeclared":
		return 2
	case "public", "optional":
		return 1
	default:
		return 0
	}
}

// statePreference breaks equal-strength read-baseline
// ties deterministically (wave17B).
func statePreference(state string) int {
	switch state {
	case "secured", "public":
		return 2
	case "global", "optional":
		return 1
	default:
		return 0
	}
}

// kindName names the shape of a read/write strength gap.
func kindName(readState, writeState string) string {
	readLabel := readState
	if readState == "global" {
		readLabel = "secured"
	}
	switch writeState {
	case "public", "undeclared", "optional":
		return "write-" + writeState + "-while-read-" + readLabel
	default:
		// An unrecognised state is labelled unknown, never
		// dressed up as a state it is not.
		return "write-unknown-while-read-" + readLabel
	}
}

// resourceRoot strips trailing parameter segments from a path
// template, so operations on a collection and on one of its items
// group together: GET /thirdparties/{id}/bankaccounts and PUT
// /thirdparties/{id}/bankaccounts/{rowid} are the same resource,
// and the read-vs-write comparison must see them together — in
// the Dolibarr case the guarded read and the unguarded writes sit
// on exactly those two templates. Only trailing parameters are
// stripped, so /api/users/{id} and /api/users/{id}/posts/{post_id}
// stay separate resources. A parameter may sit inside its segment
// ({id}.json) or be percent-encoded (%7Bid%7D), and a trailing
// slash does not make a different resource.
func resourceRoot(path string) string {
	path = strings.TrimSpace(path)
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = path[:len(path)-1]
	}
	// An action-suffix route acts on the object before it:
	// POST /users/{id}/delete is a write on the user the
	// guarded GET /users/{id} reads, not a separate
	// resource with no read baseline (review 2026-12-28).
	if i := lastTopLevelSlash(path); i > 0 {
		seg := strings.ToLower(path[i+1:])
		for _, ext := range []string{".json", ".xml"} {
			seg = strings.TrimSuffix(seg, ext)
		}
		switch seg {
		case "delete", "remove", "destroy", "transfer",
			"approve", "reject", "publish", "archive",
			"restore", "activate", "deactivate", "suspend",
			"ban", "grant", "revoke", "share", "invite":
			path = path[:i]
		}
	}
	for {
		i := lastTopLevelSlash(path)
		if i < 0 {
			return path
		}
		seg := path[i+1:]
		if !isParamSegment(seg) {
			return path
		}
		path = path[:i]
		if path == "" {
			return "/"
		}
	}
}

// splitPathSegments splits a path on separator slashes
// only: a slash inside a parameter regex constraint
// (:id([^/]+), {id:[^/]+}) is pattern syntax, not a
// separator, and splitting there grouped the write as a
// different resource from its guarded read (review
// 2026-12-28).
func splitPathSegments(path string) []string {
	parts := []string{}
	depth, start := 0, 0
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '(', '{':
			depth++
		case ')', '}':
			if depth > 0 {
				depth--
			}
		case '/':
			if depth == 0 {
				parts = append(parts, path[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, path[start:])
}

// lastTopLevelSlash is strings.LastIndex(path, "/")
// restricted to separator slashes (see splitPathSegments).
func lastTopLevelSlash(path string) int {
	depth, last := 0, -1
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '(', '{':
			depth++
		case ')', '}':
			if depth > 0 {
				depth--
			}
		case '/':
			if depth == 0 {
				last = i
			}
		}
	}
	return last
}

// isParamSegment reports whether a path segment carries a
// parameter template: `{param}` raw or percent-encoded, or
// one of the other framework spellings — Express/Rails
// `:id`, Next.js `[id]` / `[...slug]` / `[[...slug]]`,
// Flask `<id>` / `<int:id>`, wildcard `*path` (wave10: a
// guarded collection read beside an unguarded `:id` write
// grouped as two resources and was missed).
func isParamSegment(seg string) bool {
	if open := strings.Index(seg, "{"); open >= 0 && strings.Contains(seg[open:], "}") {
		return true
	}
	lower := strings.ToLower(seg)
	if open := strings.Index(lower, "%7b"); open >= 0 &&
		strings.Contains(lower[open:], "%7d") {
		return true
	}
	_, _, _, ok := altParamParts(seg)
	return ok
}

// altParamParts splits a non-brace parameter segment into
// its literal prefix, parameter name and any suffix glued
// after it (`:id.json`, `[id].json`, `<int:id>`,
// `file-:id`, `:id(\d+)`). ok is false for a literal
// segment: a parameter at the segment start, or glued
// after a '-'/'_' separator prefix, with a name-shaped
// name — so `urn:user:1` or `v1:beta` stay literal
// (wave38: prefix-glued and Express regex-constrained
// parameters grouped as separate resources and were
// missed). An Express regex constraint is not part of the
// suffix: it does not change which resource this is.
func altParamParts(seg string) (prefix, name, suffix string, ok bool) {
	splitSuffix := func(rest string) (string, string) {
		// An Express regex constraint `:id(\d+)` may sit
		// between the name and a dot suffix.
		var name, suffix string
		if i := strings.Index(rest, "("); i >= 0 {
			name = rest[:i]
			if j := strings.LastIndex(rest, ")"); j > i {
				suffix = rest[j+1:]
			}
		} else if i := strings.Index(rest, "."); i >= 0 {
			name, suffix = rest[:i], rest[i:]
		} else {
			name = rest
		}
		// A second parameter glued into the same segment
		// (`:id-:slug`, wave 5C) ends the first name; the
		// rest is suffix, as with [id]-[slug].
		for _, sep := range []string{"-:", "_:", "-[", "-<"} {
			if i := strings.Index(name, sep); i > 0 {
				suffix = name[i:] + suffix
				name = name[:i]
				break
			}
		}
		// Express cardinality modifiers (`:id+`, `:id*`,
		// `:id?`, also after a regex constraint) do not
		// change which resource this is (wave 5C).
		for len(name) > 1 && strings.ContainsRune("+*?", rune(name[len(name)-1])) {
			name = name[:len(name)-1]
		}
		if len(suffix) > 0 && strings.ContainsRune("+*?", rune(suffix[0])) &&
			(len(suffix) == 1 || suffix[1] == '.') {
			suffix = suffix[1:]
		}
		return name, suffix
	}
	nameShaped := func(s string) bool {
		if s == "" {
			return false
		}
		for i, r := range s {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r == '_' || i > 0 && (r >= '0' && r <= '9' || r == '-')) {
				return false
			}
		}
		return true
	}
	parse := func(seg string) (string, string, bool) {
		switch {
		case strings.HasPrefix(seg, ":"):
			n, sfx := splitSuffix(seg[1:])
			return n, sfx, nameShaped(n)
		case strings.HasPrefix(seg, "*"):
			rest := strings.TrimPrefix(seg, "**")
			if rest == seg {
				rest = seg[1:]
			}
			if rest == "" {
				return "", "", true // bare * / ** wildcard
			}
			n, sfx := splitSuffix(rest)
			return n, sfx, nameShaped(n)
		case strings.HasPrefix(seg, "["):
			end := strings.Index(seg, "]")
			if end < 0 {
				return "", "", false
			}
			inner := seg[1:end]
			sfx := seg[end+1:]
			if strings.HasPrefix(inner, "[") &&
				strings.HasSuffix(sfx, "]") { // [[...slug]]
				// Only a segment that opens "[[" is the
				// optional catch-all; [id]-[slug] is two
				// parameters and its closing bracket is
				// not a suffix to eat (wave17B).
				sfx = sfx[:len(sfx)-1]
				inner = strings.TrimPrefix(inner, "[")
			}
			n := strings.TrimPrefix(inner, "...")
			return n, sfx, nameShaped(n)
		case strings.HasPrefix(seg, "<"):
			end := strings.Index(seg, ">")
			if end < 0 {
				return "", "", false
			}
			inner := seg[1:end]
			sfx := seg[end+1:]
			if i := strings.LastIndex(inner, ":"); i >= 0 {
				inner = inner[i+1:] // <converter:name>
			}
			return inner, sfx, nameShaped(inner)
		}
		return "", "", false
	}
	if n, sfx, ok := parse(seg); ok {
		return "", n, sfx, true
	}
	// Prefix-glued: file-:id, user_[id], file-<id>. The
	// prefix must end in a glue separator and be plain
	// route characters, so a literal colon segment such
	// as v1:beta or urn:user:1 never becomes a parameter.
	for i := 1; i < len(seg); i++ {
		if seg[i-1] != '-' && seg[i-1] != '_' {
			continue
		}
		if seg[i] != ':' && seg[i] != '[' && seg[i] != '<' && seg[i] != '*' {
			continue
		}
		p := seg[:i]
		plain := true
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				plain = false
			}
		}
		if !plain {
			continue
		}
		if n, sfx, ok := parse(seg[i:]); ok && n != "" {
			return p, n, sfx, true
		}
	}
	return "", "", "", false
}

// cleanPath normalises a spec path for grouping and
// reporting: query and fragment (which can carry secrets
// and are never part of a route template) are stripped,
// backslashes become slashes, repeated slashes and dot
// segments collapse, a leading slash is ensured, trailing
// slashes drop, percent-encoded unreserved characters
// decode, and concrete identifier segments (long digit
// runs, UUIDs, ObjectIds, opaque tokens) fold to {id} so
// a recorded concrete ID never reaches a report. Short
// numeric segments such as a year or version stay, so
// distinct routes do not merge. An absolute URL keeps only
// its path (scheme, host and any userinfo credential are
// not route structure), matrix parameters and encoded
// query/fragment/semicolon tails are stripped per segment,
// and a parameter segment is sanitised so a secret glued
// to it cannot ride through unfolded. ok is false for an
// empty or query-only path, which names no resource.
func cleanPath(raw string) (string, bool) {
	path := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\ue000' || r == '\ue001' { // regex placeholder sentinels
			return -1
		}
		switch r {
		case '／', '∕', '＼', '⧵': // unicode slash/backslash lookalikes
			return '/'
		}
		if r >= '！' && r <= '～' { // fullwidth ASCII spelling
			return r - 0xFEE0
		}
		return r
	}, raw)
	path = foldExtraLetters(strings.TrimSpace(path))
	// RFC 6570 operator templates ({;id}, {/id}, {?id},
	// {#id}, wave 5C) name a parameter segment; without
	// this the ?/# cut and matrix stripping below ate
	// them and the write grouped as a different resource.
	path = normalizeURITemplate(path)
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	// A backslash or slash inside a regex constraint
	// (:id(\d+), :id([^/]+)) is pattern syntax, not a
	// separator spelling (wave38; slash review 2026-12-28).
	path = protectRegexSeparators(path)
	path = strings.ReplaceAll(path, "\\", "/")
	// Encoded slash/backslash are the same separator
	// spelling (wave10: /api%2Fusers grouped apart from
	// /api/users; %2e%2e%2f then collapses as ../), and
	// encoded parameter delimiters are the same template
	// spelling (wave38: /users/%3Aid, %5Bid%5D and
	// %3Cid%3E grouped apart from the collection).
	for _, esc := range [][2]string{
		{"%5C", "/"}, {"%5c", "/"}, {"%2F", "/"}, {"%2f", "/"},
		{"%3A", ":"}, {"%3a", ":"}, {"%5B", "["}, {"%5b", "["},
		{"%5D", "]"}, {"%5d", "]"}, {"%3C", "<"}, {"%3c", "<"},
		{"%3E", ">"}, {"%3e", ">"}, {"%2A", "*"}, {"%2a", "*"},
		{"%2B", "+"}, {"%2b", "+"},
	} {
		path = strings.ReplaceAll(path, esc[0], esc[1])
	}
	path = stripAuthority(path)
	if path == "" {
		return "", false
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	parts := []string{}
	for _, seg := range strings.Split(path, "/") {
		seg = decodeUnreserved(seg)
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
			continue
		}
		seg = stripSegmentTail(seg)
		if seg == "" {
			continue
		}
		if isParamSegment(seg) {
			seg = sanitizeParamSegment(seg)
		} else {
			seg = foldIDSegment(seg)
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "/", true
	}
	return strings.NewReplacer("\ue000", "\\", "\ue001", "/").
		Replace("/" + strings.Join(parts, "/")), true
}

// uriTemplateRe matches an RFC 6570 operator expression
// ({;id}, {/id}, {?id}, {#id}, {+id}, {.id}, {&id}).
var uriTemplateRe = regexp.MustCompile(`\{[+#./;?&]([A-Za-z0-9_][A-Za-z0-9_.,*-]*)\}`)

// normalizeURITemplate rewrites an RFC 6570 operator
// expression to a plain parameter segment (wave 5C):
// /users{?id} and /users/{;id} are the /users/{id}
// resource. Only the first variable name is kept (a
// token-shaped name is folded later by
// sanitizeParamSegment); explode/prefix modifiers drop.
func normalizeURITemplate(path string) string {
	return uriTemplateRe.ReplaceAllStringFunc(path, func(expr string) string {
		inner := expr[2 : len(expr)-1]
		if i := strings.IndexAny(inner, ",:*"); i >= 0 {
			inner = inner[:i]
		}
		return "/{" + inner + "}"
	})
}

// protectRegexSeparators swaps raw and percent-encoded
// backslashes and slashes inside parentheses or braces
// for private-use placeholders, restored at the end of
// cleanPath, so the separator folding cannot split an
// Express regex constraint such as :id(\d+) or
// :id([^/]+), or a Spring constraint such as {id:\d+}
// or {id:[^/]+} (wave 5C; slash review 2026-12-28),
// into two segments.
func protectRegexSeparators(path string) string {
	if !strings.ContainsAny(path, "({") {
		return path
	}
	var b strings.Builder
	depth := 0
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '(', '{':
			depth++
		case ')', '}':
			if depth > 0 {
				depth--
			}
		case '\\':
			if depth > 0 {
				b.WriteRune('\ue000')
				continue
			}
		case '/':
			if depth > 0 {
				b.WriteRune('\ue001')
				continue
			}
		case '%':
			if depth > 0 && i+2 < len(path) &&
				strings.EqualFold(path[i:i+3], "%5c") {
				b.WriteRune('\ue000')
				i += 2
				continue
			}
			if depth > 0 && i+2 < len(path) &&
				strings.EqualFold(path[i:i+3], "%2f") {
				b.WriteRune('\ue001')
				i += 2
				continue
			}
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

// stripAuthority drops scheme and authority from an
// absolute URL (https://user:pass@host/users is /users)
// and from a scheme-relative URL whose authority carries
// userinfo (//user:pass@host/users). A plain double slash
// with no userinfo stays a path spelling, as before. The
// scheme must start the string (wave38: a "://" later in
// the path, /api/https://internal/users, truncated the
// route to /users and manufactured an asymmetry against
// an unrelated resource).
func stripAuthority(path string) string {
	if i := strings.Index(path, "://"); i > 0 && isScheme(path[:i]) {
		rest := path[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	if strings.HasPrefix(path, "//") {
		rest := path[2:]
		if j := strings.Index(rest, "/"); j >= 0 &&
			strings.Contains(rest[:j], "@") {
			return rest[j:]
		}
	}
	return path
}

// isScheme reports whether s is a URL scheme spelling
// (letter, then letters/digits/+/-/.).
func isScheme(s string) bool {
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return s != ""
}

// stripSegmentTail cuts a segment at a matrix parameter
// (;jsessionid=...) or an encoded query, fragment or
// semicolon tail (%3F, %23, %3B): none of them is route
// structure, and all of them can carry secrets.
func stripSegmentTail(seg string) string {
	cut := len(seg)
	if i := strings.Index(seg, ";"); i >= 0 {
		cut = i
	}
	lower := strings.ToLower(seg)
	for _, esc := range []string{"%3f", "%23", "%3b"} {
		if i := strings.Index(lower, esc); i >= 0 && i < cut {
			cut = i
		}
	}
	return seg[:cut]
}

// plainColonPair reports a plain word:word segment
// (v1:beta, admin:panel, en:us): route structure, not a
// credential pair. The shared folder now folds colon
// pairs wholesale (2026-12-25), which grouped v1:beta as
// a parameter resource; a credential name (user:…,
// token:…) or a secret-shaped value still folds.
func plainColonPair(seg string) bool {
	name, value, ok := strings.Cut(seg, ":")
	if !ok || strings.Contains(value, ":") || name == "" || value == "" {
		return false
	}
	switch strings.ToLower(name) {
	case "user", "username", "root", "login", "password",
		"passwd", "pwd", "pass", "secret", "token", "auth",
		"apikey", "api-key", "credential", "credentials",
		"session", "sid", "bearer", "basic", "authorization":
		return false
	}
	if secretSegment(value) {
		return false
	}
	for _, part := range []string{name, value} {
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// foldSegmentPart is models.FoldPathSegment with the
// plain-colon-pair and glued-parameter-suffix spellings
// (-:slug, .[slug]) kept: they are template structure
// this package groups by, not values.
func foldSegmentPart(part string) string {
	if plainColonPair(part) {
		return part
	}
	if len(part) > 2 && strings.ContainsRune("-_.", rune(part[0])) {
		rest := part[1:]
		if strings.HasPrefix(rest, ":") && plainColonPair("x"+rest) ||
			strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") ||
			strings.HasPrefix(rest, "<") && strings.HasSuffix(rest, ">") {
			return part
		}
	}
	return models.FoldPathSegment(part)
}

// sanitizeParamSegment keeps a parameter template's shape
// ({id}.json stays) without letting it smuggle a secret:
// a template whose name is not a plain identifier (it
// carries '=', a credential, or a token-shaped value)
// becomes {id}, and a token-shaped or name=value suffix
// glued outside the braces folds the whole segment.
func sanitizeParamSegment(seg string) string {
	if prefix, name, suffix, ok := altParamParts(seg); ok {
		// A token-shaped prefix, name or glued suffix folds
		// the whole segment, as with brace templates; so
		// does a regex constraint carrying a token-shaped
		// literal (wave38).
		if name != "" && !validParamName(name) ||
			strings.ContainsAny(prefix+suffix, "=@") ||
			foldSegmentPart(prefix) != prefix ||
			foldSegmentPart(suffix) != suffix ||
			regexConstraintSecret(seg) {
			return "{id}"
		}
		return seg
	}
	var out strings.Builder
	var rest strings.Builder
	for i := 0; i < len(seg); {
		if seg[i] == '{' {
			if j := strings.Index(seg[i:], "}"); j >= 0 {
				name := seg[i+1 : i+j]
				if validParamName(name) {
					out.WriteString(seg[i : i+j+1])
				} else {
					out.WriteString("{id}")
				}
				i += j + 1
				continue
			}
		}
		if i+2 < len(seg) && strings.EqualFold(seg[i:i+3], "%7b") {
			if j := strings.Index(strings.ToLower(seg[i:]), "%7d"); j >= 0 {
				name := seg[i+3 : i+j]
				if validParamName(name) {
					out.WriteString(seg[i : i+j+3])
				} else {
					out.WriteString("{id}")
				}
				i += j + 3
				continue
			}
		}
		out.WriteByte(seg[i])
		rest.WriteByte(seg[i])
		i++
	}
	suffix := rest.String()
	if strings.ContainsAny(suffix, "=@") ||
		foldSegmentPart(suffix) != suffix {
		return "{id}"
	}
	return out.String()
}

// regexConstraintSecret reports whether an Express regex
// constraint (`:id(...)`) carries a token-shaped literal
// rather than a pattern such as \d+ or [0-9]+.
func regexConstraintSecret(seg string) bool {
	i := strings.Index(seg, "(")
	if i < 0 {
		return false
	}
	j := strings.LastIndex(seg, ")")
	if j <= i {
		return false
	}
	inner := seg[i+1 : j]
	if strings.ContainsAny(inner, "=@") {
		return true
	}
	return models.FoldPathSegment(inner) != inner
}

// validParamName reports whether a template name is a
// plain identifier, not a value: short, identifier
// characters only, and not token-shaped.
func validParamName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' ||
			r == '.' || r == '~') {
			return false
		}
	}
	return models.FoldPathSegment(name) == name &&
		foldIDSegment(name) == name
}

// decodeUnreserved decodes percent-escapes of unreserved
// characters (%75sers is /users), percent-encoded
// UTF-8 (wave38: /caf%C3%A9 grouped apart from /café),
// literal punctuation that is ordinary segment text
// (wave17B: a%26b, a%20b and a%2Cb grouped apart from
// a&b, "a b" and a,b), and %25 itself, so a
// double-encoded parameter (%257Bid%257D) reaches the
// parameter check as %7Bid%7D. Structural escapes stay
// encoded: %3F/%23/%3B tails are stripped by
// stripSegmentTail after this pass (so a double-encoded
// tail, %253F, is stripped too), and %2F/%5C were
// already folded to separators before segment splitting,
// so decoding %25 cannot manufacture a new separator.
// A decoded control or format character (an encoded
// bidi override, %E2%80%AE) is dropped, never carried
// into a report.
func decodeUnreserved(seg string) string {
	if !strings.Contains(seg, "%") {
		return seg
	}
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		if seg[i] == '%' && i+2 < len(seg) {
			if n, err := strconv.ParseUint(seg[i+1:i+3], 16, 8); err == nil {
				c := byte(n)
				if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c >= '0' && c <= '9' || c == '-' || c == '.' ||
					c == '_' || c == '~' || c == '%' ||
					strings.ContainsRune(" !$&'(),=@^`|", rune(c)) {
					b.WriteByte(c)
					i += 2
					continue
				}
				if c >= 0xC2 {
					// A percent-encoded UTF-8 sequence:
					// decode it whole when every byte is
					// escaped and the result is a valid,
					// printable rune. Overlong forms
					// (%C0%AF) are not valid UTF-8 and
					// stay encoded.
					raw := []byte{c}
					j := i + 3
					for len(raw) < 4 && j+2 < len(seg) && seg[j] == '%' {
						m, err := strconv.ParseUint(seg[j+1:j+3], 16, 8)
						if err != nil || m < 0x80 || m > 0xBF {
							break
						}
						raw = append(raw, byte(m))
						j += 3
					}
					if r, size := utf8.DecodeRune(raw); size == len(raw) &&
						r != utf8.RuneError {
						if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
							b.WriteRune(r)
						}
						i = j - 1
						continue
					}
				}
			}
		}
		b.WriteByte(seg[i])
	}
	return b.String()
}

// secretSegment reports a credential-shaped segment the
// shared folder does not fold (2026-12-25): provider key
// prefixes and AKIA/ASIA/AIza key IDs at key length, as
// shadow already treats them. An AKIA… segment printed
// verbatim in Asymmetry.Path and Detail before. The
// bare-letter prefixes need a separator-free alphanumeric
// run, so asia-pacific stays a route word.
func secretSegment(seg string) bool {
	lowered := strings.ToLower(seg)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "xoxa-", "xoxr-", "xoxs-", "-----begin",
		"whsec_", "npm_", "pypi-", "xoxe-", "hf_",
	} {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if strings.HasPrefix(lowered, "hf_") && len(seg) >= 20 {
		return true
	}
	if len(seg) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if !strings.HasPrefix(lowered, prefix) {
				continue
			}
			alnum := true
			for i := 0; i < len(seg); i++ {
				c := seg[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c >= '0' && c <= '9') {
					alnum = false
					break
				}
			}
			if alnum {
				return true
			}
		}
	}
	return false
}

// foldIDSegment folds a concrete identifier segment to
// {id}; route words and short numbers are untouched.
func foldIDSegment(seg string) string {
	if secretSegment(seg) || strings.Contains(seg, "@") {
		return "{redacted}"
	}
	if idSuffixSegment(seg) {
		return "{id}"
	}
	if i := strings.LastIndex(seg, "."); i > 0 && isAllDigits(seg[:i]) {
		ext := seg[i+1:]
		alpha := ext != "" && len(ext) <= 10
		for _, r := range ext {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9') {
				alpha = false
			}
		}
		if alpha {
			return "{id}." + strings.ToLower(ext)
		}
	}
	if len(seg) >= 10 && isAllDigits(seg) {
		return "{id}"
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return "{id}"
	}
	if len(seg) == 24 {
		hex := true
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' ||
				r >= 'A' && r <= 'F') {
				hex = false
				break
			}
		}
		if hex {
			return "{id}"
		}
	}
	return foldSegmentPart(seg)
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

var (
	paramTemplateRe = regexp.MustCompile(`\{[^}]*\}`)
	encodedParamRe  = regexp.MustCompile(`(?i)%7b[^%]*?(?:%7d)`)
	// A second parameter glued after a separator inside
	// one segment (:id-:slug, [id]-[slug], <id>.<slug>):
	// its name is no more route structure than the
	// first parameter's (wave17B).
	gluedAltParamRe = regexp.MustCompile(
		`([-_.])(?::[A-Za-z_][A-Za-z0-9_-]*(?:\([^)]*\))?[+*?]?` +
			`|\[[^\]]+\]|<[^>]+>)`)
)

// normalizedPath replaces parameter names with {} so the
// same resource spelled {id} in one operation and
// {userId} (or %7Bid%7D) in another groups and dedupes
// together; the reported path keeps its original names.
func normalizedPath(path string) string {
	parts := splitPathSegments(path)
	for i, seg := range parts {
		if prefix, _, suffix, ok := altParamParts(seg); ok {
			seg = prefix + "{}" + suffix
		}
		parts[i] = gluedAltParamRe.ReplaceAllString(seg, "$1{}")
	}
	path = strings.Join(parts, "/")
	path = paramTemplateRe.ReplaceAllString(path, "{}")
	return encodedParamRe.ReplaceAllString(path, "{}")
}

// rootKey is the grouping key for a cleaned path: the
// resource root with parameter names normalised.
func rootKey(path string) string {
	return normalizedPath(resourceRoot(path))
}

// FindAsymmetries returns every write operation on a resource
// whose declared auth is strictly weaker than that resource's
// read, sorted by (path, write method in verb-try order). A
// resource is a path template with trailing parameter segments
// stripped, so a guarded read on the collection covers unguarded
// writes on its items (the Dolibarr shape). The read baseline is
// the strongest GET on the resource — or HEAD when no GET is
// declared, GET winning ties; a resource with no read, or with
// no weaker write, contributes nothing. A write that is stronger
// than its read (public read, secured write) is not flagged:
// guarding the write more than the read is not a hole. Method and
// state spelling is normalised (case, padding, embedded
// whitespace/format characters), paths are cleaned (see
// cleanPath) with parameter names normalised for grouping, and
// a duplicate write entry — including the same templated write
// spelled with a different parameter name — is reported once.
// Operations with no path or no method are skipped.
func FindAsymmetries(inventory []models.OperationSecurity) []Asymmetry {
	byRoot := make(map[string][]models.OperationSecurity)
	for _, op := range inventory {
		op.Method = strings.ToUpper(normalizeToken(op.Method))
		op.State = strings.ToLower(normalizeToken(op.State))
		path, ok := cleanPath(op.Path)
		if !ok || op.Method == "" {
			// An operation with no path or no method
			// names no resource; grouping empty paths
			// together would manufacture an asymmetry
			// across unrelated operations.
			continue
		}
		op.Path = path
		root := rootKey(op.Path)
		byRoot[root] = append(byRoot[root], op)
	}
	roots := make([]string, 0, len(byRoot))
	for root := range byRoot {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	type candidate struct {
		asym     Asymmetry
		normPath string
		verb     int
	}
	verbOrder := make(map[string]int, len(writeMethods))
	for i, m := range writeMethods {
		verbOrder[m] = i
	}
	byKey := make(map[string]candidate)
	for _, root := range roots {
		ops := byRoot[root]
		// The baseline is the strongest GET; HEAD counts
		// only when no GET is declared, so a secured HEAD
		// beside a public GET cannot manufacture a gap.
		var read, head *models.OperationSecurity
		for _, op := range ops {
			if op.Method != "GET" && op.Method != "HEAD" {
				continue
			}
			best := &read
			if op.Method == "HEAD" {
				best = &head
			}
			// Ties must not depend on inventory order
			// (wave17B): within one strength the explicit
			// state wins (secured over global, public
			// over optional), then the smallest spelling.
			better := *best == nil ||
				strength(op.State) > strength((*best).State) ||
				(strength(op.State) == strength((*best).State) &&
					(statePreference(op.State) > statePreference((*best).State) ||
						(statePreference(op.State) == statePreference((*best).State) &&
							op.State < (*best).State)))
			if better {
				op := op
				*best = &op
			}
		}
		if read == nil || (strength(read.State) == 0 &&
			head != nil && strength(head.State) > 0) {
			// No GET, or only an unrecognised-state GET:
			// a known-state HEAD is the better baseline
			// (wave10: unknown GET hid a secured HEAD).
			read = head
		}
		if read == nil {
			continue
		}
		for _, write := range ops {
			verb, isWrite := verbOrder[write.Method]
			if !isWrite || strength(write.State) >= strength(read.State) {
				continue
			}
			norm := normalizedPath(write.Path)
			key := norm + "\x00" + write.Method + "\x00" + write.State
			asym := Asymmetry{
				Path:        write.Path,
				ReadMethod:  read.Method,
				ReadState:   read.State,
				WriteMethod: write.Method,
				WriteState:  write.State,
				Kind:        kindName(read.State, write.State),
			}
			// The same write spelled with a different
			// parameter name is one asymmetry; keep the
			// lexicographically smallest spelling so the
			// result does not depend on input order.
			if prev, dup := byKey[key]; !dup || asym.Path < prev.asym.Path {
				byKey[key] = candidate{asym: asym, normPath: norm, verb: verb}
			}
		}
	}
	cands := make([]candidate, 0, len(byKey))
	for _, c := range byKey {
		cands = append(cands, c)
	}
	// Deterministic order: normalised path, then verb-try
	// order, then write state and the reported spelling —
	// the same path and verb in two states must not order
	// by map iteration.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].normPath != cands[j].normPath {
			return cands[i].normPath < cands[j].normPath
		}
		if cands[i].verb != cands[j].verb {
			return cands[i].verb < cands[j].verb
		}
		if cands[i].asym.WriteState != cands[j].asym.WriteState {
			return cands[i].asym.WriteState < cands[j].asym.WriteState
		}
		return cands[i].asym.Path < cands[j].asym.Path
	})
	out := []Asymmetry{}
	for _, c := range cands {
		out = append(out, c.asym)
	}
	return out
}
