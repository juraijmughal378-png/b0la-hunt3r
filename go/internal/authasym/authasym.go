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
//	> public (explicitly no auth)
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
	// write-public-while-read-undeclared, or the honest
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
// zero-width characters, C1 controls such as NEL).
func cleanDetail(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, value)
}

// normalizeToken folds a method or state spelling: case is
// normalised by the caller, and whitespace, control and
// format characters inside the token are dropped, so
// "sec ured" or a zero-width-joined spelling cannot hide
// (or manufacture) a declared-auth state.
func normalizeToken(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
}

// strength ranks a declared-auth state on the ladder
// secured/global (3) > undeclared (2) > public (1). Unknown states
// rank 0, so they never hide a weaker write.
func strength(state string) int {
	switch state {
	case "secured", "global":
		return 3
	case "undeclared":
		return 2
	case "public":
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
	case "public", "undeclared":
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
	for {
		i := strings.LastIndex(path, "/")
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

// isParamSegment reports whether a path segment carries a
// `{param}` template, raw or percent-encoded.
func isParamSegment(seg string) bool {
	if open := strings.Index(seg, "{"); open >= 0 && strings.Contains(seg[open:], "}") {
		return true
	}
	lower := strings.ToLower(seg)
	open := strings.Index(lower, "%7b")
	return open >= 0 && strings.Contains(lower[open:], "%7d")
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
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		switch r {
		case '／', '∕', '＼', '⧵': // unicode slash/backslash lookalikes
			return '/'
		case '｛':
			return '{'
		case '｝':
			return '}'
		}
		return r
	}, raw)
	path = strings.TrimSpace(path)
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.ReplaceAll(path, "\\", "/")
	// An encoded backslash is the same separator spelling.
	path = strings.ReplaceAll(strings.ReplaceAll(path, "%5C", "/"), "%5c", "/")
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
	return "/" + strings.Join(parts, "/"), true
}

// stripAuthority drops scheme and authority from an
// absolute URL (https://user:pass@host/users is /users)
// and from a scheme-relative URL whose authority carries
// userinfo (//user:pass@host/users). A plain double slash
// with no userinfo stays a path spelling, as before.
func stripAuthority(path string) string {
	if i := strings.Index(path, "://"); i >= 0 {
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

// sanitizeParamSegment keeps a parameter template's shape
// ({id}.json stays) without letting it smuggle a secret:
// a template whose name is not a plain identifier (it
// carries '=', a credential, or a token-shaped value)
// becomes {id}, and a token-shaped or name=value suffix
// glued outside the braces folds the whole segment.
func sanitizeParamSegment(seg string) string {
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
		models.FoldPathSegment(suffix) != suffix {
		return "{id}"
	}
	return out.String()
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
// characters (%75sers is /users); other escapes, such as
// %7B for a parameter brace or %2F, stay encoded.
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
					c == '_' || c == '~' {
					b.WriteByte(c)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(seg[i])
	}
	return b.String()
}

// foldIDSegment folds a concrete identifier segment to
// {id}; route words and short numbers are untouched.
func foldIDSegment(seg string) string {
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
	return models.FoldPathSegment(seg)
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
)

// normalizedPath replaces parameter names with {} so the
// same resource spelled {id} in one operation and
// {userId} (or %7Bid%7D) in another groups and dedupes
// together; the reported path keeps its original names.
func normalizedPath(path string) string {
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
			better := *best == nil ||
				strength(op.State) > strength((*best).State) ||
				(strength(op.State) == strength((*best).State) &&
					(*best).State == "global" && op.State == "secured")
			if better {
				op := op
				*best = &op
			}
		}
		if read == nil {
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
