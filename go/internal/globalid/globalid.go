// Package globalid recognises Relay-style GraphQL global
// IDs: base64("Type:local-id") values handed to node(id:)
// and nodes(ids:) root fields, and to ordinary id variables
// whose variable name may give nothing away (cursor, ref,
// key). The 2026-12-16 audit, following arXiv:2605.25865,
// found these treated as opaque strings everywhere in
// B0LA-HUNT3R: never decoded, type prefix never extracted,
// so a cross-identity global ID in a badly named variable
// was invisible and mutate-plan could not re-encode a swap.
//
// It also recognises the URI dialect, gid://service/Type/
// local-id (Shopify, GitLab, Rails GlobalID), added
// 2026-12-25 after a probe showed such IDs invisible to
// scanning, inventory and swap planning: a gid in a
// cursor/ref variable harvested nothing and GenerateSwaps
// returned no candidates. The two dialects are never
// equated: gid://svc/Document/1, base64("Document:1") and
// the raw local "1" may name the same object on a server
// that accepts all three, but nothing in the value proves
// that, so their Keys differ and any cross-dialect
// candidate is flagged like a type confusion. The service
// is part of a gid's identity for the same reason:
// gid://a/Document/1 is not gid://b/Document/1. Signed
// sgid:// values are never recognised — the signature
// binds purpose/expiry, and a swapped local ID under one
// is not a probe this package will mint.
//
// Recognition is deliberately strict, because base64 is
// everywhere (cursors, hashes, tokens) and a loose decoder
// would manufacture signals: canonical encoding only
// (re-encoding the decoded bytes must reproduce the
// candidate byte for byte, which rejects non-canonical
// trailing bits and stray padding), one alphabet only
// (standard or URL, never mixed), bounded length, decoded
// text must be printable ASCII of the exact shape
// Type:local where Type is a GraphQL-name-like token and
// the local part is a plausible object ID (numeric, UUID,
// or a short opaque token). A double-encoded value decodes
// to base64 text with no colon and is rejected, never
// silently unwrapped; a local part that is itself a global
// ID is flagged Nested rather than trusted.
//
// This package is pure and offline: no network, no traffic,
// inputs never mutated, deterministic output order. Swap
// candidates are plans for the replay/oracle pipeline,
// never findings. Type-confusion candidates (same local ID
// under a different type) are always flagged separately
// with AutoConfirm false: serving one proves at most that
// the resolver resolves across types, and confirmation
// stays with the canary oracle.
package globalid

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bounds: a global ID longer than this is not an object
// reference this package will reason about. The cap also
// keeps adversarial megabyte strings out of the decoder.
const (
	MaxCandidateLen = 512
	MaxTypeLen      = 64
	MaxLocalLen     = 128
)

// Alphabets a recognised global ID may use.
const (
	AlphabetStd = "std"
	AlphabetURL = "url"
)

// Global ID dialects. Format is part of identity (see
// Key): the same type/local pair in two dialects is two
// keys, never silently one object.
const (
	FormatBase64 = "base64"
	FormatGID    = "gid"
)

// Local ID shapes inside the Type:local pair.
const (
	LocalNumeric = "numeric"
	LocalUUID    = "uuid"
	LocalOpaque  = "opaque"
)

// GlobalID is one decoded Relay-style global ID.
type GlobalID struct {
	Raw string // candidate exactly as observed
	// Format is FormatBase64 or FormatGID.
	Format string
	// Service is the gid:// authority ("shopify",
	// "gitlab"); empty for the base64 dialect.
	Service string
	Type    string // type prefix / gid type segment
	LocalID string // local object ID
	Kind    string // LocalNumeric | LocalUUID | LocalOpaque
	// Alphabet is the alphabet the candidate evidences:
	// '-'/'_' prove URL, '+'/'/' prove std, and a value
	// using neither is reported std (re-encoding it in
	// std can only differ from a URL spelling when the
	// replacement itself introduces '+' or '/'). Empty
	// for the gid dialect.
	Alphabet string
	Padded   bool // candidate carried '=' padding
	// Nested is true when LocalID itself decodes as a
	// global ID. Flagged, never unwrapped: re-encoding a
	// swap must preserve the outer shape the server sent.
	Nested bool
}

// Key is the canonical identity of the object a global ID
// names, independent of alphabet and padding: the same
// object encoded two ways has one key. UUID local IDs are
// case-insensitive; numeric and opaque ones are not
// normalised ("042" and "42" may be different objects).
// Dialect and service are part of the key: a gid, a
// base64 value and another service's gid naming the same
// type/local pair are three keys, because equating them
// would be a guess about one server's resolver.
func (g GlobalID) Key() string {
	local := g.LocalID
	if g.Kind == LocalUUID {
		local = strings.ToLower(local)
	}
	return g.Format + "\x00" + g.Service + "\x00" +
		g.Type + "\x00" + local
}

// Encode builds a global ID for typeName/localID in the
// requested alphabet and padding. It reports false for a
// type or local ID Decode would not recognise, so callers
// can never mint a value their own inventory would miss.
func Encode(typeName, localID, alphabet string, padded bool) (string, bool) {
	if !validType(typeName) || !validLocal(localID) {
		return "", false
	}
	enc, ok := encodingFor(alphabet, padded)
	if !ok {
		return "", false
	}
	return enc.EncodeToString([]byte(typeName + ":" + localID)), true
}

// EncodeGID builds a gid://service/Type/local-id value.
// Like Encode it reports false for any part Decode would
// not recognise.
func EncodeGID(service, typeName, localID string) (string, bool) {
	if !validService(service) || !validGIDType(typeName) ||
		!validLocal(localID) || strings.Contains(localID, "/") {
		return "", false
	}
	return "gid://" + service + "/" + typeName + "/" + localID, true
}

// WithLocal re-encodes g naming a different local object
// of the same type, preserving dialect (and, for base64,
// alphabet and padding; for gid, the service): the
// cross-identity swap value for a victim object.
func (g GlobalID) WithLocal(localID string) (string, bool) {
	return g.WithTypeLocal(g.Type, localID)
}

// WithType re-encodes g under a different type, preserving
// dialect. This is the type-confusion shape; callers must
// flag it, never auto-confirm it.
func (g GlobalID) WithType(typeName string) (string, bool) {
	return g.WithTypeLocal(typeName, g.LocalID)
}

// WithTypeLocal re-encodes g naming typeName/localID in
// g's own dialect: a gid stays a gid under its own
// service, a base64 value keeps its alphabet and padding.
// Translating a victim identity observed in another
// dialect into this shape is the caller's decision to
// flag — the value alone does not prove the dialects
// name the same object.
func (g GlobalID) WithTypeLocal(typeName, localID string) (string, bool) {
	if g.Format == FormatGID {
		return EncodeGID(g.Service, typeName, localID)
	}
	return Encode(typeName, localID, g.Alphabet, g.Padded)
}

func encodingFor(alphabet string, padded bool) (*base64.Encoding, bool) {
	switch {
	case alphabet == AlphabetStd && padded:
		return base64.StdEncoding, true
	case alphabet == AlphabetStd:
		return base64.RawStdEncoding, true
	case alphabet == AlphabetURL && padded:
		return base64.URLEncoding, true
	case alphabet == AlphabetURL:
		return base64.RawURLEncoding, true
	}
	return nil, false
}

// Decode recognises one candidate string as a Relay-style
// global ID: canonical base64 of a strict Type:local
// shape, or a strict gid://service/Type/local value.
// Anything else reports false — including the raw local
// ID ("1"), the plain pair ("Document:1"), an uppercase
// GID:// scheme, percent-encoded gid segments, and signed
// sgid:// values. Those may still name an object on some
// server; they are not shapes this package will reason
// about, and treating them as distinct from every
// recognised form is the conservative direction.
func Decode(candidate string) (GlobalID, bool) {
	if len(candidate) < 4 || len(candidate) > MaxCandidateLen {
		return GlobalID{}, false
	}
	if strings.HasPrefix(candidate, "gid://") {
		return decodeGID(candidate)
	}
	alphabet, padded, ok := classify(candidate)
	if !ok {
		return GlobalID{}, false
	}
	enc, _ := encodingFor(alphabet, padded)
	decoded, err := enc.DecodeString(candidate)
	if err != nil || len(decoded) == 0 {
		return GlobalID{}, false
	}
	// Canonical check: re-encoding must reproduce the
	// candidate exactly. This rejects non-zero trailing
	// bits, surplus padding and other spellings a strict
	// server would not have produced.
	if enc.EncodeToString(decoded) != candidate {
		return GlobalID{}, false
	}
	if !utf8.Valid(decoded) {
		return GlobalID{}, false
	}
	plain := string(decoded)
	colon := strings.IndexByte(plain, ':')
	if colon < 0 {
		return GlobalID{}, false
	}
	// Split on the FIRST colon: the type is one token,
	// the local ID may itself contain colons
	// ("User:tenant:42" is type User, local tenant:42).
	typeName, localID := plain[:colon], plain[colon+1:]
	if !validType(typeName) || !validLocal(localID) {
		return GlobalID{}, false
	}
	g := GlobalID{
		Raw: candidate, Format: FormatBase64,
		Type: typeName, LocalID: localID,
		Kind: localKind(localID), Alphabet: alphabet, Padded: padded,
	}
	if _, nested := Decode(localID); nested {
		g.Nested = true
	}
	return g, true
}

// decodeGID recognises gid://service/Type/local-id with
// exactly three non-empty segments. Extra segments, a
// trailing slash, a query/fragment and percent-escapes
// are all rejected rather than normalised: each is a
// spelling a server might resolve differently, and the
// binder must not equate what it cannot prove equal.
func decodeGID(candidate string) (GlobalID, bool) {
	parts := strings.Split(candidate[len("gid://"):], "/")
	if len(parts) != 3 {
		return GlobalID{}, false
	}
	service, typeName, localID := parts[0], parts[1], parts[2]
	if !validService(service) || !validGIDType(typeName) ||
		!validLocal(localID) {
		return GlobalID{}, false
	}
	g := GlobalID{
		Raw: candidate, Format: FormatGID, Service: service,
		Type: typeName, LocalID: localID, Kind: localKind(localID),
	}
	if _, nested := Decode(localID); nested {
		g.Nested = true
	}
	return g, true
}

// validService: the gid authority as Shopify/GitLab/Rails
// emit it — a lowercase token starting with a letter,
// with single dot/dash/underscore separators. Case is
// identity here: "Shopify" is not recognised rather than
// folded into "shopify".
func validService(s string) bool {
	if s == "" || len(s) > MaxTypeLen {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	if last := s[len(s)-1]; last == '.' || last == '-' || last == '_' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z' || '0' <= c && c <= '9':
		case c == '.' || c == '-' || c == '_':
			if s[i-1] == '.' || s[i-1] == '-' || s[i-1] == '_' {
				return false // no doubled separators
			}
		default:
			return false
		}
	}
	return true
}

// validGIDType: a gid type segment, allowing Rails-style
// namespaced model names ("Admin::User", "Ci::Pipeline")
// that the base64 dialect cannot carry unambiguously.
// Each namespace segment is a validType on its own.
func validGIDType(s string) bool {
	if s == "" || len(s) > MaxTypeLen {
		return false
	}
	for _, segment := range strings.Split(s, "::") {
		if !validType(segment) {
			return false
		}
	}
	return true
}

// classify decides alphabet and padding from the charset,
// rejecting mixed alphabets, misplaced padding and any
// non-ASCII or whitespace byte before decoding.
func classify(candidate string) (alphabet string, padded bool, ok bool) {
	stdOnly, urlOnly := false, false
	pad := 0
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		switch {
		case c == '=':
			pad++
			if pad > 2 {
				return "", false, false
			}
		case pad > 0:
			return "", false, false // data after padding
		case c == '+' || c == '/':
			stdOnly = true
		case c == '-' || c == '_':
			urlOnly = true
		case isAlnum(c):
		default:
			return "", false, false
		}
	}
	if stdOnly && urlOnly {
		return "", false, false
	}
	alphabet = AlphabetStd
	if urlOnly {
		alphabet = AlphabetURL
	}
	if pad > 0 {
		// Padded base64 is always a multiple of 4.
		if len(candidate)%4 != 0 {
			return "", false, false
		}
		return alphabet, true, true
	}
	// Unpadded length % 4 == 1 can never be base64.
	if len(candidate)%4 == 1 {
		return "", false, false
	}
	return alphabet, false, true
}

func isAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// validType: a GraphQL-name-like token, optionally with
// dots/dashes some frameworks use in type names
// ("app.User"). Must start with a letter or underscore so
// "12:34"-shaped decodings (times, ratios) never match.
func validType(s string) bool {
	if s == "" || len(s) > MaxTypeLen {
		return false
	}
	if last := s[len(s)-1]; last == '.' || last == '-' {
		return false // "User." / "User-" are not type names
	}
	hasLetter := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
			hasLetter = true
		case c == '_':
		case i > 0 && ('0' <= c && c <= '9' || c == '.' || c == '-'):
			// No doubled separators: "Us..er", "Us.-er"
			// are not type names (lane N).
			if (c == '.' || c == '-') && (s[i-1] == '.' || s[i-1] == '-') {
				return false
			}
		default:
			return false
		}
	}
	// "_" alone names no type.
	return hasLetter
}

// validLocal: a plausible object ID — printable ASCII
// token characters only, no whitespace, quotes or braces
// that would mean the decoded text was prose or JSON.
func validLocal(s string) bool {
	if s == "" || len(s) > MaxLocalLen {
		return false
	}
	hasContent := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAlnum(c) || c == '_' || c == '~' {
			hasContent = true
			continue
		}
		switch c {
		case '-', '.', ':', '=':
		default:
			return false
		}
	}
	// A structural-separator-only local ("====", "::",
	// "..", "-") names no object (lane N). "~"/"_" opaque
	// locals stay valid (pinned alphabet fixture).
	return hasContent
}

var (
	numericRe = regexp.MustCompile(`^-?[0-9]+$`)
	uuidRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func localKind(localID string) string {
	switch {
	case numericRe.MatchString(localID):
		return LocalNumeric
	case uuidRe.MatchString(localID):
		return LocalUUID
	default:
		return LocalOpaque
	}
}

// --- swap candidates ---------------------------------------

// Swap candidate kinds.
const (
	SwapSameType      = "same_type_swap"
	SwapTypeConfusion = "type_confusion"
)

// SwapCandidate is one planned replacement value for an
// observed global ID. AutoConfirm is always false in this
// package: candidates are replay inputs, and only the
// canary oracle confirms a finding. TypeConfusion marks
// the cross-type shape so no consumer can mistake it for
// an ordinary same-type swap.
type SwapCandidate struct {
	Kind          string
	Original      string // observed global ID
	Value         string // replacement global ID to send
	Type          string // type the replacement names
	LocalID       string // local ID the replacement names
	TypeConfusion bool
	AutoConfirm   bool
	Note          string
}

// GenerateSwaps builds deterministic cross-identity swap
// candidates for one observed global ID:
//
//   - same-type swap: victimLocalID re-encoded under the
//     observed type in the observed dialect (base64
//     alphabet/padding, or the gid service). victimLocalID
//     may itself be a global ID; when it is, its local ID
//     is used and a differing type — or a differing
//     dialect or gid service, which is the same ambiguity
//     one level up — makes the candidate a flagged
//     type-confusion instead of a same-type swap.
//   - type-confusion variants: the observed local ID
//     re-encoded under each of confusionTypes (deduplicated,
//     sorted, the observed type excluded), always flagged.
//
// It returns nil when original is not a global ID, when
// the victim is the same object, or when nothing valid
// can be built. No candidate is ever auto-confirmable.
func GenerateSwaps(original, victimLocalID string, confusionTypes []string) []SwapCandidate {
	g, ok := Decode(original)
	if !ok {
		return nil
	}
	var out []SwapCandidate
	if victimLocalID != "" {
		victimType, victimLocal := g.Type, victimLocalID
		// crossDialect: the victim was observed as a
		// global ID in another dialect, or under another
		// gid service. Translating it into the observed
		// shape assumes the two name objects in one
		// namespace — exactly what Key refuses to assume
		// — so the candidate is flagged, and a victim
		// with the same type/local pair is not dismissed
		// as the same object.
		crossDialect := false
		sameObject := false
		if vg, isGlobal := Decode(victimLocalID); isGlobal {
			victimType, victimLocal = vg.Type, vg.LocalID
			crossDialect = vg.Format != g.Format ||
				vg.Service != g.Service
			sameObject = vg.Key() == g.Key()
		} else {
			sameObject = victimLocal == g.LocalID ||
				(g.Kind == LocalUUID && strings.EqualFold(victimLocal, g.LocalID))
		}
		if !sameObject {
			if value, ok := g.WithTypeLocal(victimType, victimLocal); ok {
				c := SwapCandidate{
					Original: original, Value: value,
					Type: victimType, LocalID: victimLocal,
				}
				switch {
				case victimType == g.Type && !crossDialect:
					c.Kind = SwapSameType
					c.Note = "same type, different local ID: replay as the other identity; oracle decides"
				case victimType == g.Type:
					c.Kind = SwapTypeConfusion
					c.TypeConfusion = true
					c.Note = "victim ID observed in a different global-ID dialect/service: cross-dialect probe, never auto-confirm"
				default:
					c.Kind = SwapTypeConfusion
					c.TypeConfusion = true
					c.Note = "victim ID names a different type: type-confusion probe, never auto-confirm"
				}
				out = append(out, c)
			}
		}
	}
	seen := map[string]bool{g.Type: true}
	types := []string{}
	for _, t := range confusionTypes {
		valid := validType(t)
		if g.Format == FormatGID {
			valid = validGIDType(t)
		}
		if !seen[t] && valid {
			seen[t] = true
			types = append(types, t)
		}
	}
	sort.Strings(types)
	// One candidate per value: a victim naming the same
	// local ID under a confusion type is the same probe
	// as that type's variant, not a second replay
	// (review 2026-12-30).
	emitted := map[string]bool{}
	for _, c := range out {
		emitted[c.Value] = true
	}
	for _, t := range types {
		value, ok := g.WithType(t)
		if !ok || emitted[value] {
			continue
		}
		emitted[value] = true
		out = append(out, SwapCandidate{
			Kind: SwapTypeConfusion, Original: original, Value: value,
			Type: t, LocalID: g.LocalID, TypeConfusion: true,
			Note: "same local ID under a different type: type-confusion probe, never auto-confirm",
		})
	}
	return out
}

// --- GraphQL reference scanning ----------------------------

// Reference is one object-ID reference found in a GraphQL
// query or JSON body: a node(id:)/nodes(ids:) argument, an
// id-named variable, or any variable/argument whose value
// decodes as a global ID whatever its name.
type Reference struct {
	Field       string // root/field name when known ("node", "nodes", ...)
	Argument    string // argument name when known ("id", "ids", ...)
	Variable    string // variable name when the value came via $variable
	Path        string // JSON path for body references, e.g. variables.input.ids[0]
	Value       string // literal value, empty for unresolved $variable refs
	Global      GlobalID
	IsGlobal    bool
	IsNodeField bool // node/nodes root-field shape
}

// idNameRe mirrors the graphql inventory's boundary rule:
// "valid"/"grid" are not ID names.
var idNameRe = regexp.MustCompile(`(^id$|^Id$|^ID$|_id$|[a-z0-9]Id$|_ID$|[a-z]ID$|^uuid$|_uuid$|[a-z]Uuid$|UUID$|^guid$|_guid$|[a-z]Guid$|GUID$|^ids$|^Ids$|^IDS$|_ids$|[a-z0-9]Ids$|_IDS$|[a-z]IDs$)`)

// IsIDName reports whether a variable/argument name is
// ID-shaped.
func IsIDName(name string) bool { return idNameRe.MatchString(name) }

var (
	argRe       = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\[[^\]]*\]|"(?:\\.|[^"\\])*"|\$[A-Za-z_][A-Za-z0-9_]*|-?[0-9]+)`)
	stringLitRe = regexp.MustCompile(`"((?:\\.|[^"\\])*)"`)
	varRefRe    = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_]*)$`)
	// $name: Type = "value" / = ["a", "b"] variable defaults.
	varDefaultRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[\[\]A-Za-z_][A-Za-z0-9_\[\]!]*\s*=\s*(\[[^\]]*\]|"(?:\\.|[^"\\])*"|-?[0-9]+)`)
)

// fieldCall is one field(argument-list) shape in query text.
type fieldCall struct{ field, args string }

// scanFields finds field(argument-list) shapes in
// comment-stripped query text, string-aware: a parenthesis
// or bracket inside a string argument is data, not query
// structure, and must not hide the field beside it
// (review 2026-12-28). Argument values never carry a bare
// parenthesis outside a string in GraphQL, so the first
// string-external ')' closes the list; field regions are
// disjoint and the scan is linear in the capped input.
func scanFields(clean string) []fieldCall {
	var out []fieldCall
	isName := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_'
	}
	skipString := func(i int) int {
		for i++; i < len(clean); i++ {
			if clean[i] == '\\' {
				i++
				continue
			}
			if clean[i] == '"' {
				return i + 1
			}
		}
		return len(clean)
	}
	for i := 0; i < len(clean); {
		switch {
		case clean[i] == '"':
			i = skipString(i)
		case clean[i] >= 'a' && clean[i] <= 'z' ||
			clean[i] >= 'A' && clean[i] <= 'Z' || clean[i] == '_':
			j := i + 1
			for j < len(clean) && isName(clean[j]) {
				j++
			}
			k := j
			for k < len(clean) && (clean[k] == ' ' || clean[k] == '\t' ||
				clean[k] == '\n' || clean[k] == '\r') {
				k++
			}
			if k >= len(clean) || clean[k] != '(' {
				i = j
				continue
			}
			end := -1
			for m := k + 1; m < len(clean); {
				if clean[m] == '"' {
					m = skipString(m)
					continue
				}
				if clean[m] == ')' {
					end = m
					break
				}
				m++
			}
			if end < 0 {
				return out // unbalanced: the rest is not a document
			}
			out = append(out, fieldCall{clean[i:j], clean[k+1 : end]})
			i = end + 1
		default:
			i++
		}
	}
	return out
}

// extendList returns the end (exclusive) of the list
// literal starting at s[start] == '[', string- and
// nesting-aware: a ']' inside a string element does not
// close the list.
func extendList(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '"':
			for i++; i < len(s); i++ {
				if s[i] == '\\' {
					i++
					continue
				}
				if s[i] == '"' {
					break
				}
			}
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// numericTailOK reports whether a numeric literal match
// ending at end in s is a whole integer token: id: 1.5,
// 1e3 and 123abc are not the integer IDs 1 and 123
// (review 2026-12-28; listLiterals already guards this).
func numericTailOK(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	c := s[end]
	return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c == '.' || c == '_')
}

// ScanQuery extracts ID references from GraphQL query
// text: node(id:)/nodes(ids:) arguments (literal or
// $variable), other id-named inline arguments, and any
// inline string literal that decodes as a global ID under
// whatever argument name. Comments are stripped outside
// string literals first; order is document order.
func ScanQuery(query string) []Reference {
	if len(query) > 1<<20 {
		query = query[:1<<20]
	}
	clean := stripComments(query)
	// String literal contents are data, not query text: a
	// node(id:) shape inside a search string must not
	// inventory (wave 38).
	spans := stringSpans(clean)
	// Binary search, not a linear span scan per match:
	// a capped-size query of small string-argument fields
	// made the scan quadratic (12.8s at 540KB, review
	// 2026-12-28).
	insideString := func(pos int) bool {
		i := sort.Search(len(spans), func(i int) bool {
			return spans[i][0] >= pos
		}) - 1
		return i >= 0 && pos > spans[i][0] && pos < spans[i][1]
	}
	var out []Reference
	seen := map[string]bool{}
	add := func(r Reference) {
		key := r.Field + "\x00" + r.Argument + "\x00" + r.Variable + "\x00" + r.Value
		if seen[key] {
			return
		}
		seen[key] = true
		if g, ok := Decode(r.Value); ok {
			r.Global, r.IsGlobal = g, true
		}
		out = append(out, r)
	}
	for _, call := range scanFields(clean) {
		field, args := call.field, call.args
		// A duplicated argument/input-field name is a
		// first-wins/last-wins differential (lane H
		// 2026-12-31): harvest neither spelling from
		// this field, matching the inventory's refusal
		// of the same document.
		if duplicateArgName(args) {
			continue
		}
		isNode := field == "node" || field == "nodes"
		for offset := 0; offset < len(args); {
			loc := argRe.FindStringSubmatchIndex(args[offset:])
			if loc == nil {
				break
			}
			name := args[offset+loc[2] : offset+loc[3]]
			rawStart, rawEnd := offset+loc[4], offset+loc[5]
			if rawStart < len(args) && args[rawStart] == '[' {
				rawEnd = extendList(args, rawStart)
			}
			raw := args[rawStart:rawEnd]
			offset = rawEnd
			if raw != "" && (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9') &&
				!numericTailOK(args, rawEnd) {
				continue
			}
			nodeArg := isNode && (name == "id" || name == "ids")
			switch {
			case strings.HasPrefix(raw, "["):
				for _, value := range listLiterals(raw) {
					if nodeArg || idNameRe.MatchString(name) {
						add(Reference{Field: field, Argument: name, Value: value, IsNodeField: isNode})
					} else if _, ok := Decode(value); ok {
						add(Reference{Field: field, Argument: name, Value: value, IsNodeField: isNode})
					}
				}
				if vm := varRefRe.FindStringSubmatch(strings.TrimSpace(raw)); vm != nil && nodeArg {
					add(Reference{Field: field, Argument: name, Variable: vm[1], IsNodeField: true})
				}
			case strings.HasPrefix(raw, "$"):
				if nodeArg || idNameRe.MatchString(name) {
					add(Reference{Field: field, Argument: name, Variable: raw[1:], IsNodeField: isNode})
				}
			case strings.HasPrefix(raw, `"`):
				value := unquote(raw[1 : len(raw)-1])
				if nodeArg || idNameRe.MatchString(name) {
					add(Reference{Field: field, Argument: name, Value: value, IsNodeField: isNode})
				} else if _, ok := Decode(value); ok {
					add(Reference{Field: field, Argument: name, Value: value, IsNodeField: isNode})
				}
			default: // numeric literal
				if nodeArg || idNameRe.MatchString(name) {
					add(Reference{Field: field, Argument: name, Value: raw, IsNodeField: isNode})
				}
			}
		}
	}
	// Variable default values: query($id: ID = "...") carries
	// the ID in the document even when variables omit it.
	// A duplicated variable definition is a differential
	// (lane H 2026-12-31): neither default is harvested.
	dupVarDefault := map[string]bool{}
	{
		seen := map[string]bool{}
		for _, m := range varDefaultRe.FindAllStringSubmatchIndex(clean, -1) {
			if insideString(m[0]) {
				continue
			}
			name := clean[m[2]:m[3]]
			if seen[name] {
				dupVarDefault[name] = true
			}
			seen[name] = true
		}
	}
	for offset := 0; offset < len(clean); {
		loc := varDefaultRe.FindStringSubmatchIndex(clean[offset:])
		if loc == nil {
			break
		}
		name := clean[offset+loc[2] : offset+loc[3]]
		rawStart, rawEnd := offset+loc[4], offset+loc[5]
		if rawStart < len(clean) && clean[rawStart] == '[' {
			rawEnd = extendList(clean, rawStart)
		}
		raw := clean[rawStart:rawEnd]
		start := offset + loc[0]
		offset = rawEnd
		if insideString(start) || dupVarDefault[name] {
			continue
		}
		if raw != "" && (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9') &&
			!numericTailOK(clean, rawEnd) {
			continue
		}
		if strings.HasPrefix(raw, "[") {
			for _, value := range listLiterals(raw) {
				if idNameRe.MatchString(name) {
					add(Reference{Variable: name, Value: value})
				} else if _, ok := Decode(value); ok {
					add(Reference{Variable: name, Value: value})
				}
			}
			continue
		}
		value := raw
		if strings.HasPrefix(raw, `"`) {
			value = unquote(raw[1 : len(raw)-1])
		}
		if idNameRe.MatchString(name) {
			add(Reference{Variable: name, Value: value})
		} else if _, ok := Decode(value); ok {
			add(Reference{Variable: name, Value: value})
		}
	}
	return out
}

// listLiterals returns a GraphQL list literal's string and
// numeric values in document order. Numeric IDs in a list
// (nodes(ids: [1, 2])) are references exactly like string
// ones; numbers inside string literals are string content,
// never separate values (review 2026-12-26).
func listLiterals(raw string) []string {
	var out []string
	for i := 0; i < len(raw); i++ {
		switch {
		case raw[i] == '"':
			j := i + 1
			for j < len(raw) {
				if raw[j] == '\\' {
					j += 2
					continue
				}
				if raw[j] == '"' {
					break
				}
				j++
			}
			if j < len(raw) {
				out = append(out, unquote(raw[i+1:j]))
				i = j
			}
		case raw[i] >= '0' && raw[i] <= '9' ||
			raw[i] == '-' && i+1 < len(raw) &&
				raw[i+1] >= '0' && raw[i+1] <= '9':
			j := i
			if raw[j] == '-' {
				j++
			}
			for j < len(raw) && raw[j] >= '0' && raw[j] <= '9' {
				j++
			}
			// A float/exponent/junk tail means this is
			// not an integer ID literal, and the tail
			// digits are not a second ID either:
			// [1.5, 1e3, 123abc] harvested the phantom
			// IDs 5, 3 and 123 (review 2026-12-29).
			// Skip the whole token, exponent sign
			// included (1e+3).
			if j < len(raw) && (raw[j] == '.' || raw[j] == '_' ||
				raw[j] >= 'a' && raw[j] <= 'z' ||
				raw[j] >= 'A' && raw[j] <= 'Z') {
				for j < len(raw) {
					c := raw[j]
					if c == 'e' || c == 'E' {
						j++
						if j < len(raw) && (raw[j] == '+' || raw[j] == '-') {
							j++
						}
						continue
					}
					if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
						c >= 'A' && c <= 'Z' || c == '.' || c == '_') {
						break
					}
					j++
				}
				i = j - 1
				continue
			}
			out = append(out, raw[i:j])
			i = j - 1
		}
	}
	return out
}

func unquote(inner string) string {
	var s string
	if err := json.Unmarshal([]byte(`"`+inner+`"`), &s); err == nil {
		return s
	}
	return inner
}

// stripComments removes # comments outside string
// literals, preserving string contents.
func stripComments(query string) string {
	var b strings.Builder
	inString := false
	for i := 0; i < len(query); i++ {
		c := query[i]
		if inString {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(query) {
				i++
				b.WriteByte(query[i])
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' && i+2 < len(query) && query[i+1] == '"' && query[i+2] == '"' {
			// Block string: a string value wherever a
			// string is expected (node(id: """...""")
			// executes), and description text elsewhere.
			// Rewrite it as the equivalent plain string
			// literal with dedent semantics applied, so
			// an argument value inventories like its
			// quoted spelling while a description stays
			// one string literal the field scan skips —
			// a node(id:) shape inside it is data, and a
			// # inside it cannot start a comment
			// (review 2026-12-28 second pass; blanking
			// every block string hid argument values).
			j := i + 3
			for j+2 < len(query) {
				if query[j] == '\\' && j+3 < len(query) &&
					query[j+1] == '"' && query[j+2] == '"' && query[j+3] == '"' {
					j += 4 // escaped triple quote
					continue
				}
				if query[j] == '"' && query[j+1] == '"' && query[j+2] == '"' {
					break
				}
				j++
			}
			if j+2 < len(query) {
				quoted, err := json.Marshal(blockStringValue(query[i+3 : j]))
				if err != nil {
					quoted = []byte(`""`)
				}
				b.Write(quoted)
				i = j + 2
			} else {
				i = len(query)
				b.WriteString(`""`)
			}
			continue
		}
		if c == '"' {
			inString = true
			b.WriteByte(c)
			continue
		}
		if c == '#' {
			for i < len(query) && query[i] != '\n' {
				i++
			}
			if i < len(query) {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// blockStringValue applies GraphQL block-string
// semantics: common indentation removed, leading and
// trailing blank lines dropped, \""" unescaped.
func blockStringValue(inner string) string {
	inner = strings.ReplaceAll(inner, `\"""`, `"""`)
	inner = strings.ReplaceAll(inner, "\r\n", "\n")
	lines := strings.Split(strings.ReplaceAll(inner, "\r", "\n"), "\n")
	common := -1
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if common < 0 || indent < common {
			common = indent
		}
	}
	if common > 0 {
		for i := 1; i < len(lines); i++ {
			if len(lines[i]) >= common {
				lines[i] = lines[i][common:]
			} else {
				lines[i] = strings.TrimLeft(lines[i], " \t")
			}
		}
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

// stringSpans returns [start,end) spans of string literals
// in comment-stripped query text (block strings have already
// been rewritten as plain literals by stripComments).
func stringSpans(query string) [][2]int {
	var spans [][2]int
	for i := 0; i < len(query); i++ {
		if query[i] != '"' {
			continue
		}
		start := i
		i++
		for i < len(query) {
			if query[i] == '\\' {
				i += 2
				continue
			}
			if query[i] == '"' {
				break
			}
			i++
		}
		end := i + 1
		if end > len(query) {
			end = len(query)
		}
		spans = append(spans, [2]int{start, end})
		i = end - 1
	}
	return spans
}

// CollectFromVariables harvests ID references from a
// decoded GraphQL variables object: id-named variables
// (nested, lists) and — the audit gap — any string value
// that decodes as a global ID under any name (cursor,
// ref, key). Paths are deterministic (sorted keys).
func CollectFromVariables(vars map[string]any) []Reference {
	var out []Reference
	budget := maxCollectNodes
	collectValue(vars, "variables", "", 0, &out, &budget)
	return out
}

// maxCollectNodes bounds total visited nodes: a hand-built
// shared/cyclic structure (the same map referenced from many
// parents) is a DAG whose naive walk is exponential, and
// depth alone does not bound it (wave 38: 40 levels of
// two-way sharing exhausted memory).
const maxCollectNodes = 100000

// maxCollectDepth bounds recursion: a hand-built cyclic or
// pathologically nested variables value must terminate
// instead of exhausting the stack/memory. Real GraphQL
// variables nest a handful of levels.
const maxCollectDepth = 256

func collectValue(v any, path, name string, depth int, out *[]Reference, budget *int) {
	if depth > maxCollectDepth || *budget <= 0 {
		return
	}
	*budget--
	switch t := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(t))
		for k := range t {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			collectValue(t[k], path+"."+k, k, depth+1, out, budget)
		}
	case []any:
		for i, item := range t {
			collectValue(item, path+"["+itoa(i)+"]", name, depth+1, out, budget)
		}
	case string:
		if t == "" {
			return
		}
		if g, ok := Decode(t); ok {
			*out = append(*out, Reference{
				Variable: name, Path: path, Value: t,
				Global: g, IsGlobal: true,
			})
		} else if idNameRe.MatchString(name) {
			*out = append(*out, Reference{Variable: name, Path: path, Value: t})
		}
	case json.Number:
		if idNameRe.MatchString(name) {
			*out = append(*out, Reference{Variable: name, Path: path, Value: t.String()})
		}
	case float64:
		if idNameRe.MatchString(name) {
			raw, err := json.Marshal(t)
			if err == nil {
				*out = append(*out, Reference{Variable: name, Path: path, Value: string(raw)})
			}
		}
	case int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, float32:
		// Hand-built variables (not JSON-decoded) carry Go
		// integer types; an id-named one is still an ID ref.
		if idNameRe.MatchString(name) {
			*out = append(*out, Reference{Variable: name, Path: path,
				Value: formatNumber(t)})
		}
	}
}

func formatNumber(v any) string {
	switch n := v.(type) {
	case int:
		return strconv.FormatInt(int64(n), 10)
	case int8:
		return strconv.FormatInt(int64(n), 10)
	case int16:
		return strconv.FormatInt(int64(n), 10)
	case int32:
		return strconv.FormatInt(int64(n), 10)
	case int64:
		return strconv.FormatInt(n, 10)
	case uint:
		return strconv.FormatUint(uint64(n), 10)
	case uint8:
		return strconv.FormatUint(uint64(n), 10)
	case uint16:
		return strconv.FormatUint(uint64(n), 10)
	case uint32:
		return strconv.FormatUint(uint64(n), 10)
	case uint64:
		return strconv.FormatUint(n, 10)
	case float32:
		raw, err := json.Marshal(float64(n))
		if err == nil {
			return string(raw)
		}
	}
	return ""
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := []byte{}
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

type envelope struct {
	Query         string `json:"query"`
	OperationName string `json:"operationName"`
	// Variables stays raw so a non-object variables value
	// cannot blind the query scan; it is decoded separately.
	Variables json.RawMessage `json:"variables"`
}

// variablesObject decodes the raw variables value; a
// non-object (or null/absent) value yields nil.
func (e envelope) variablesObject() map[string]any {
	if len(e.Variables) == 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(e.Variables)))
	dec.UseNumber()
	var vars map[string]any
	if err := dec.Decode(&vars); err != nil {
		return nil
	}
	return vars
}

// ScanBody extracts ID references from a GraphQL JSON
// request body (single envelope or batched array): query
// references with $variables resolved against the
// variables object, plus every id-named or global-valued
// variable. Non-GraphQL JSON yields nil. Deterministic:
// envelope order, then query order, then sorted variable
// paths; duplicates by path/value are dropped.
func ScanBody(body string) []Reference {
	if len(body) > 4<<20 {
		return nil
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	// A duplicated key inside variables is a
	// first-wins/last-wins differential (lane H
	// 2026-12-31): encoding/json would silently keep
	// the last spelling, so harvest neither. (A
	// duplicated envelope "query" key keeps the wave-38
	// last-wins pin.)
	if duplicateVariablesKey(body) {
		return nil
	}
	decode := func(data string, v any) error {
		dec := json.NewDecoder(strings.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(v); err != nil {
			return err
		}
		// Trailing garbage / a second value means this is not
		// one GraphQL envelope; do not half-trust it.
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	// Envelope keys are case-sensitive (wave 38):
	// encoding/json struct decoding matches "Query" to
	// Query, scanning a body no GraphQL server would
	// treat as an envelope; a non-string query likewise
	// hid harvestable variables behind a decode error.
	parseEnvelope := func(raw json.RawMessage) (envelope, bool) {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			return envelope{}, false
		}
		env := envelope{Variables: fields["variables"]}
		if rawQuery, ok := fields["query"]; ok {
			_ = json.Unmarshal(rawQuery, &env.Query)
		}
		if rawName, ok := fields["operationName"]; ok {
			_ = json.Unmarshal(rawName, &env.OperationName)
		}
		return env, true
	}
	var envelopes []envelope
	if strings.HasPrefix(trimmed, "[") {
		var entries []json.RawMessage
		if err := decode(body, &entries); err != nil {
			return nil
		}
		for _, entry := range entries {
			env, ok := parseEnvelope(entry)
			if !ok {
				// A batch with a non-object element is
				// not a GraphQL batch to guess at
				// (pinned behaviour): the server would
				// not execute any of it.
				return nil
			}
			envelopes = append(envelopes, env)
		}
	} else {
		var raw json.RawMessage
		if err := decode(body, &raw); err != nil {
			return nil
		}
		env, ok := parseEnvelope(raw)
		if !ok {
			return nil
		}
		envelopes = []envelope{env}
	}
	var out []Reference
	seen := map[string]bool{}
	add := func(r Reference) {
		key := r.Path + "\x00" + r.Field + "\x00" + r.Argument + "\x00" + r.Variable + "\x00" + r.Value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, r)
	}
	for i, env := range envelopes {
		vars := env.variablesObject()
		if env.Query == "" && vars == nil {
			continue
		}
		prefix := ""
		if len(envelopes) > 1 {
			prefix = "[" + itoa(i) + "]."
		}
		varRefs := CollectFromVariables(vars)
		byVariable := map[string][]Reference{}
		for _, r := range varRefs {
			// Only top-level variables resolve $name refs
			// (a top-level list resolves element by element).
			if r.Path == "variables."+r.Variable ||
				strings.HasPrefix(r.Path, "variables."+r.Variable+"[") {
				byVariable[r.Variable] = append(byVariable[r.Variable], r)
			}
		}
		consumed := map[string]bool{}
		for _, r := range ScanQuery(effectiveQuery(env.Query, env.OperationName)) {
			if r.Variable != "" && r.Value == "" {
				resolved := byVariable[r.Variable]
				if len(resolved) == 0 {
					r.Path = prefix + "variables." + r.Variable
					add(r)
					continue
				}
				for _, v := range resolved {
					consumed[v.Path+"\x00"+v.Value] = true
					merged := r
					merged.Value = v.Value
					merged.Global, merged.IsGlobal = v.Global, v.IsGlobal
					merged.Path = prefix + v.Path
					add(merged)
				}
				continue
			}
			add(r)
		}
		for _, r := range varRefs {
			// A variable already counted through its resolved
			// query reference is one reference, not two
			// (review 2026-12-26).
			if consumed[r.Path+"\x00"+r.Value] {
				continue
			}
			r.Path = prefix + r.Path
			add(r)
		}
	}
	return out
}

var (
	opDefScanRe   = regexp.MustCompile(`\b(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?`)
	fragDefScanRe = regexp.MustCompile(`\bfragment\s+([A-Za-z_][A-Za-z0-9_]*)\s+on\s+[A-Za-z_][A-Za-z0-9_]*`)
	spreadScanRe  = regexp.MustCompile(`\.\.\.\s*([A-Za-z_][A-Za-z0-9_]*)`)
)

// effectiveQuery reduces a document to the operation that
// actually executes — the operationName-selected (or sole)
// operation, header included so variable defaults survive,
// plus the fragments it transitively spreads. References
// in an unselected operation or unspread fragment never
// reach the server and must not inventory (lane N). An
// operationName matching nothing executes nothing. A
// document with no operation definition is returned
// unchanged for ScanQuery to judge.
func effectiveQuery(query, opName string) string {
	masked := maskForScan(query)
	// Depth prefixes, brace positions and matching closes
	// in one pass: rescanning the prefix (or the header)
	// per definition match made a document of repeated
	// operation keywords quadratic (review 2026-12-28).
	braceDepthAt := make([]int32, len(masked)+1)
	parenDepthAt := make([]int32, len(masked)+1)
	var bracePositions []int
	matchClose := map[int]int{}
	var stack []int
	for i := 0; i < len(masked); i++ {
		braceDepthAt[i+1], parenDepthAt[i+1] = braceDepthAt[i], parenDepthAt[i]
		switch masked[i] {
		case '{':
			braceDepthAt[i+1]++
			bracePositions = append(bracePositions, i)
			stack = append(stack, i)
		case '}':
			braceDepthAt[i+1]--
			if len(stack) > 0 {
				matchClose[stack[len(stack)-1]] = i
				stack = stack[:len(stack)-1]
			}
		case '(':
			parenDepthAt[i+1]++
		case ')':
			parenDepthAt[i+1]--
		}
	}
	spanEnd := func(open int) int {
		if close, ok := matchClose[open]; ok {
			return close + 1
		}
		return len(masked)
	}
	// selectionBrace returns the first '{' at or after from
	// at the same parenthesis depth (a default-object brace
	// inside the variable definitions is deeper).
	selectionBrace := func(from int) int {
		i := sort.Search(len(bracePositions), func(i int) bool {
			return bracePositions[i] >= from
		})
		for ; i < len(bracePositions); i++ {
			if parenDepthAt[bracePositions[i]] == parenDepthAt[from] {
				return bracePositions[i]
			}
		}
		return -1
	}
	type def struct {
		name       string
		start, end int
	}
	var defs []def
	for _, m := range opDefScanRe.FindAllStringSubmatchIndex(masked, -1) {
		if braceDepthAt[m[0]] != 0 {
			continue
		}
		open := selectionBrace(m[1])
		if open < 0 {
			continue
		}
		name := ""
		if m[4] >= 0 {
			name = masked[m[4]:m[5]]
		}
		defs = append(defs, def{name, m[0], spanEnd(open)})
	}
	if len(defs) == 0 {
		if opName != "" {
			return ""
		}
		return query
	}
	chosen := defs[0]
	if opName != "" {
		found := false
		for _, d := range defs {
			if d.name == opName {
				chosen, found = d, true
				break
			}
		}
		if !found {
			return ""
		}
	}
	frags := map[string]def{}
	for _, m := range fragDefScanRe.FindAllStringSubmatchIndex(masked, -1) {
		if braceDepthAt[m[0]] != 0 {
			continue
		}
		open := selectionBrace(m[1])
		if open < 0 {
			continue
		}
		start := open
		frags[masked[m[2]:m[3]]] = def{masked[m[2]:m[3]], start, spanEnd(start)}
	}
	parts := []string{query[chosen.start:chosen.end]}
	seen := map[string]bool{}
	queue := []string{masked[chosen.start:chosen.end]}
	for len(queue) > 0 {
		text := queue[0]
		queue = queue[1:]
		for _, m := range spreadScanRe.FindAllStringSubmatch(text, -1) {
			name := m[1]
			if name == "on" || seen[name] {
				continue
			}
			seen[name] = true
			if fd, ok := frags[name]; ok {
				parts = append(parts, query[fd.start:fd.end])
				queue = append(queue, masked[fd.start:fd.end])
			}
		}
	}
	return strings.Join(parts, "\n")
}

// maskForScan blanks string, block-string and comment
// contents to spaces, preserving length and newlines.
func maskForScan(query string) string {
	b := []byte(query)
	blank := func(i int) {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			for i < len(b) && b[i] != '\n' {
				blank(i)
				i++
			}
			i--
		case b[i] == '"' && i+2 < len(b) && b[i+1] == '"' && b[i+2] == '"':
			j := i + 3
			for j+2 < len(b) {
				if b[j] == '\\' && j+3 < len(b) &&
					b[j+1] == '"' && b[j+2] == '"' && b[j+3] == '"' {
					j += 4
					continue
				}
				if b[j] == '"' && b[j+1] == '"' && b[j+2] == '"' {
					break
				}
				j++
			}
			end := j + 3
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				blank(k)
			}
			i = end - 1
		case b[i] == '"':
			j := i + 1
			for j < len(b) {
				if b[j] == '\\' {
					j += 2
					continue
				}
				if b[j] == '"' {
					break
				}
				j++
			}
			end := j + 1
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				blank(k)
			}
			i = end - 1
		}
	}
	return string(b)
}

// duplicateArgName reports whether an argument list
// names the same argument or input field twice.
func duplicateArgName(args string) bool {
	seen := map[string]bool{}
	for _, m := range argRe.FindAllStringSubmatch(args, -1) {
		if seen[m[1]] {
			return true
		}
		seen[m[1]] = true
	}
	return false
}

// duplicateVariablesKey reports whether the variables
// object (at any depth inside it, batch envelopes
// included) repeats a key. Invalid JSON reports false;
// the caller's decode rejects it on its own terms. The
// walk propagates token errors: dec.More() stays true
// on malformed input, so a walk that swallowed the
// error looped forever on "[\x00" (lane H fuzz,
// 2026-12-31).
func duplicateVariablesKey(body string) bool {
	dec := json.NewDecoder(strings.NewReader(body))
	// walk returns (duplicate, ok): ok false on any
	// token error, which stops every enclosing loop.
	var walk func(inVariables bool) (bool, bool)
	walk = func(inVariables bool) (bool, bool) {
		tok, err := dec.Token()
		if err != nil {
			return false, false
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return false, true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return false, false
				}
				key, _ := keyTok.(string)
				if inVariables {
					if seen[key] {
						return true, true
					}
					seen[key] = true
				}
				if dup, ok := walk(inVariables || key == "variables"); dup || !ok {
					return dup, ok
				}
			}
			if _, err := dec.Token(); err != nil {
				return false, false
			}
		case '[':
			for dec.More() {
				if dup, ok := walk(inVariables); dup || !ok {
					return dup, ok
				}
			}
			if _, err := dec.Token(); err != nil {
				return false, false
			}
		}
		return false, true
	}
	dup, _ := walk(false)
	return dup
}
