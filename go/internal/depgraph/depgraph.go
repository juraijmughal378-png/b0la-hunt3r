// Package depgraph is the resource dependency graph from an
// OpenAPI spec (the apiguard axis) (Go port).
//
// apiguard-cli builds a directed acyclic graph of producers ->
// consumers from the spec (POST /projects creates {id} -> GET
// /projects/{id}/export consumes it) and propagates ownership
// along the edges, reaching nested routes where isolated scanners
// score 0%. Our coverage knows the operation inventory but not
// the edges — so this module infers them, deterministically and
// offline, from the spec alone.
//
// Rules (both must hold for an edge):
//
// 1. Producer: an operation whose 2xx response schema (201
// Created included — the canonical create answer) declares at
// least one id-like field at the object root, in list items, or
// under a data/result envelope — a field whose normalised name
// is `id`/`uuid`/`guid` or ends in `id`/`uuid` (order_id,
// postId, vehicleId, postUuid), never a word that merely ends in
// the letters "id" (valid, paid, grid) and never a nested
// relation's id (author.id is the author's, not the object's).
// A GET
// list operation counts too: its items are identifiers the caller
// can then consume (GET /vehicles -> GET /vehicle/{vehicleId}/
// location).
// 2. Consumer: an operation whose path template has a `{param}`
// segment, and the producer's path starts (segment-wise) with the
// consumer's path up to its first parameter — the shared
// collection prefix (POST /community/posts and GET
// /community/posts/{postId} share /community/posts; a parameter
// may sit inside a segment, {postId}.json). The parameter must
// match the producer's id field: same normalised name, an
// id-like parameter against a bare `id`/`uuid`/`guid` field, or
// a bare `{id}`/`{uuid}` parameter against any id-like field.
//
// Unresolved consumers are the parameterised operations no
// producer feeds — the places the replay engine (Week 3) cannot
// drive identifiers from the spec alone and must learn them from
// recorded traffic instead. Nothing here does network I/O.
//
// Mirrors b0la_hunt3r/depgraph.py.
package depgraph

import (
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/exposure"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var paramRe = regexp.MustCompile(`\{([^{}]+)\}`)

// homoglyphs folds lookalike letters (Cyrillic/Greek letters
// that render as Latin ones) to the letter they imitate, so a
// field or parameter name cannot hide behind a swapped code
// point (2026-12-19).
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
}

// foldLookalikes maps fullwidth ASCII and homoglyph letters to
// plain ASCII and drops format characters (zero-width, bidi,
// soft hyphen), which never carry route/name meaning here.
func foldLookalikes(s string) string {
	s = foldExtraLetters(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if folded, ok := homoglyphs[r]; ok {
			r = folded
		}
		b.WriteRune(r)
	}
	return b.String()
}

// normalise lowercases a name and drops `_`/`-`/space/dot
// separators: `vehicleId` -> `vehicleid`, `order_id` ->
// `orderid`, `post id`/`post.id` -> `postid` (wave 20:
// without this, "va lid" manufactured an id field and
// "post id" never matched {postId}). Lookalike spellings
// fold first, a trailing version digit is dropped
// (`noteId2` -> `noteid`), and an `identifier` suffix
// canonicalises to `id` (`postIdentifier` -> `postid`).
func normalise(name string) string {
	// Padding around a spec name ("{ noteId }", " noteId ")
	// is the same name, not a different one (wave 38).
	name = foldLookalikes(strings.TrimSpace(name))
	name = strings.NewReplacer("_", "", "-", "", " ", "", ".", "",
		"\t", "", "\r", "", "\n", "").Replace(strings.ToLower(name))
	name = strings.TrimRight(name, "0123456789")
	if strings.HasSuffix(name, "identifier") {
		name = strings.TrimSuffix(name, "identifier") + "id"
	}
	return name
}

// nonIDWords end in the letters "id" without naming an
// identifier; they must not manufacture producers.
var nonIDWords = map[string]bool{
	"valid": true, "invalid": true, "paid": true, "prepaid": true,
	"overpaid": true, "grid": true, "android": true, "hybrid": true,
	"rapid": true, "fluid": true, "liquid": true, "solid": true,
	"candid": true, "florid": true, "placid": true, "limpid": true,
	"turbid": true, "morbid": true, "sordid": true,
	// Wave 38: plausible field names ending in "id" that
	// name no identifier — a bare {id} consumer must not
	// be fed by a covid/stupid/pyramid field.
	"covid": true, "stupid": true, "pyramid": true,
	"plasmid": true, "orchid": true, "squalid": true,
	"intrepid": true, "lipid": true,
	// 2026-12-19: more -id/-guid words naming no identifier.
	"asteroid": true, "squid": true, "languid": true,
	"void": true, "avoid": true, "humanoid": true,
	"paranoid": true, "steroid": true, "tabloid": true,
	"celluloid": true, "rhomboid": true, "solenoid": true,
	"alkaloid": true, "flavonoid": true, "carotenoid": true,
	"astrid": true, "ingrid": true, "madrid": true,
	"druid": true, "oid": true,
}

// isIDLike reports whether a field or parameter name is id-like:
// its normalised name is `id`, `uuid` or `guid`, or ends in `id`
// or `uuid` (userid, postUuid) — minus the nonIDWords.
func isIDLike(fieldName string) bool {
	normalised := normalise(fieldName)
	if nonIDWords[normalised] {
		return false
	}
	// Prefixed forms name no identifier either: isValid,
	// amountPaid, rockSolid end in a non-id word, not in
	// an id suffix (2026-12-29). validId/gridId end in
	// "id" itself and stay id-like; the 3-letter "oid"
	// is exact-only, so postOid stays id-like.
	for word := range nonIDWords {
		if len(word) >= 4 && strings.HasSuffix(normalised, word) {
			return false
		}
	}
	return normalised == "id" || normalised == "uuid" || normalised == "guid" ||
		strings.HasSuffix(normalised, "id") || strings.HasSuffix(normalised, "uuid")
}

// paramSpans returns the [start, end) spans of the `{param}`
// expressions embedded in one path segment (a whole-segment
// parameter, or {postId}.json / file-{id}). A doubled brace
// ({{postId}}, {postId}}) is not a parameter expression —
// coverage treats it as a literal segment, and the graph must
// agree or it invents a consumer no recording can ever match.
func paramSpans(segment string) [][2]int {
	out := [][2]int{}
	for _, match := range paramRe.FindAllStringIndex(segment, -1) {
		if match[0] > 0 && segment[match[0]-1] == '{' {
			continue
		}
		if match[1] < len(segment) && segment[match[1]] == '}' {
			continue
		}
		out = append(out, [2]int{match[0], match[1]})
	}
	return out
}

// segmentParams returns the `{param}` names embedded in one
// path segment.
func segmentParams(segment string) []string {
	out := []string{}
	for _, span := range paramSpans(segment) {
		out = append(out, segment[span[0]+1:span[1]-1])
	}
	return out
}

func segments(path string) []string {
	out := []string{}
	for _, segment := range strings.Split(path, "/") {
		if segment != "" {
			out = append(out, segment)
		}
	}
	return out
}

// consumerPrefix returns the path segments before the first
// `{param}` of a parameterised operation, or nil when it has no
// parameter.
func consumerPrefix(operation models.Operation) []string {
	segs := segments(operation.Path)
	for i, segment := range segs {
		if len(segmentParams(segment)) > 0 {
			return segs[:i]
		}
	}
	return nil
}

// paramMatches reports whether a path parameter is fed by an id
// field: same normalised name, or a `*id` parameter against an
// `id`/`uuid` field.
func paramMatches(param, idField string) bool {
	paramNorm := normalise(param)
	fieldNorm := normalise(idField)
	if paramNorm == fieldNorm {
		return isIDLike(param)
	}
	bare := func(norm string) bool {
		return norm == "id" || norm == "uuid" || norm == "guid"
	}
	// {postId} is fed by a bare id field; a bare {id}/{uuid} is
	// fed by any id-like field (postId, docUuid).
	return (isIDLike(param) && bare(fieldNorm)) ||
		(bare(paramNorm) && isIDLike(idField))
}

// envelopeSegments are response wrapper names whose contents
// are the produced object itself ({"data": {"id": …}}), unlike a
// nested relation ({"author": {"id": …}}).
var envelopeSegments = map[string]bool{
	"data": true, "result": true, "results": true, "item": true,
	"items": true, "record": true, "records": true, "resource": true,
	"payload": true,
	// Spring-style page envelope: content[*].id (2026-12-19).
	"content": true,
}

// producerPathOK reports whether a declared field's containing
// path is the produced object: the root, list items, or one
// envelope segment (optionally a list under it).
func producerPathOK(path string) bool {
	if path == "" || path == "[*]" {
		return true
	}
	// An envelope chain (data.items[*].id, result.data.id)
	// is still the produced object; any non-envelope
	// segment (data.author.id) is a nested relation.
	for _, segment := range strings.Split(path, ".") {
		// Strip every list marker: [*].data.id (list of
		// envelopes), data[*][*].id and [*][*].id (nested
		// lists, wave 20) are still the produced object;
		// author[*][*].id keeps its non-envelope name.
		name := strings.TrimSpace(segment)
		for strings.HasSuffix(name, "[*]") {
			name = strings.TrimSpace(strings.TrimSuffix(name, "[*]"))
		}
		if name == "" {
			continue
		}
		if !envelopeSegments[strings.ToLower(foldLookalikes(name))] {
			return false
		}
	}
	return true
}

// secretPrefixes are credential shapes that must never ride
// into a returned graph or field set (the CLI prints both
// verbatim). Matched as substrings, case-insensitively.
var secretPrefixes = []string{
	// Plain sk- / sk_live / rk_live included 2026-12-25:
	// a sk-… path segment printed verbatim in edges and
	// Via before, though shadow/exposure fold it.
	"sk-", "sk_live", "rk_live",
	"sk-live-", "sk-proj-", "sk-ant-", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
	"xoxa-", "xoxs-", "hf_", "akia", "asia", "aiza",
}

// percentDecoded decodes percent-encoding for judging
// only (bounded, like canonicalSegment): a credential
// spelled %73%6b-proj-… or password%3D… is the same
// secret as its plain spelling and must redact the
// same way, while an ordinary encoded segment keeps
// its written spelling in the output (2026-12-30).
func percentDecoded(s string) string {
	for range 3 {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	return s
}

// secretShaped reports whether a spec string carries credential
// material: a known provider prefix glued anywhere, or a
// token-shaped value, in its raw or percent-decoded
// spelling.
func secretShaped(s string) bool {
	for _, form := range []string{s, percentDecoded(s)} {
		if reviewSecretShaped(form) {
			return true
		}
		lower := strings.ToLower(foldLookalikes(form))
		for _, prefix := range secretPrefixes {
			if strings.Contains(lower, prefix) {
				return true
			}
		}
		if models.IsTokenPathSegment(form) {
			return true
		}
	}
	return false
}

// displayName redacts a secret-shaped field/operation
// name and strips control/format/separator characters:
// returned names are printed verbatim by the CLI, so a
// field named "evil\nFAKE LOG postId" must not forge log
// lines (wave 20).
func displayName(s string) string {
	strip := func(v string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
				r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, v)
	}
	// An email-shaped segment and a credential
	// name=value segment are values, not route
	// structure (review 2026-12-26), in the raw or
	// percent-decoded spelling alike (2026-12-30:
	// password%3D… printed verbatim).
	for _, form := range []string{s, percentDecoded(s)} {
		if strings.Contains(form, "@") {
			return "{redacted}"
		}
		if reviewCredentialPair(form) {
			// name=value and name:value spellings alike
			// (2026-12-29: the colon form printed verbatim).
			for i := 0; i < len(form); i++ {
				if form[i] == '=' || form[i] == ':' {
					return strip(form[:i+1]) + "{redacted}"
				}
			}
		}
	}
	if secretShaped(s) {
		return "{redacted}"
	}
	return strip(s)
}

// displayOperation returns the operation with secret-shaped
// path segments (and parameter names / operationId) redacted;
// ordinary route structure is unchanged.
func displayOperation(operation models.Operation) models.Operation {
	segs := strings.Split(operation.Path, "/")
	for i, segment := range segs {
		if strings.Contains(segment, "{") {
			// Literal text around each parameter gets
			// the same redaction as a whole segment: a
			// secret-shaped literal glued to a
			// parameter (sk-…-{postId}) printed
			// verbatim when only control stripping
			// applied here (2026-12-29). Judging the
			// chunks separately keeps an ordinary
			// parameter name from redacting its
			// literal neighbours, and vice versa.
			var b strings.Builder
			last := 0
			for _, span := range paramSpans(segment) {
				b.WriteString(displayName(segment[last:span[0]]))
				inner := segment[span[0]+1 : span[1]-1]
				if secretShaped(inner) {
					b.WriteString("{redacted}")
				} else {
					b.WriteString("{" + displayName(inner) + "}")
				}
				last = span[1]
			}
			b.WriteString(displayName(segment[last:]))
			segs[i] = b.String()
			continue
		}
		segs[i] = displayName(segment)
	}
	operation.Path = strings.Join(segs, "/")
	operation.OperationID = displayName(operation.OperationID)
	return operation
}

// ProducerIDFields returns the id-like field names an operation's
// 2xx responses declare at the produced object's root (leaf
// names only — `posts[*].id` and `data.id` count as `id`; a
// nested relation's `author.id` does not). Every declared 2xx
// status is read, so a 201-only create is a producer.
// Secret-shaped field names render as {redacted}.
func ProducerIDFields(spec map[string]any, operation models.Operation) map[string]bool {
	fields := map[string]bool{}
	for field := range producerIDFields(spec, operation) {
		fields[displayName(field)] = true
	}
	return fields
}

func producerIDFields(spec map[string]any, operation models.Operation) map[string]bool {
	components := map[string]any{}
	// Swagger 2.0 reusable schemas live under
	// definitions; OpenAPI 3 components win a clash.
	if definitions, ok := spec["definitions"].(map[string]any); ok {
		for name, schema := range definitions {
			if schemaMap, ok := schema.(map[string]any); ok {
				schema = rewriteSwaggerRefs(schemaMap, 0)
			}
			components[name] = schema
		}
	}
	if comps, ok := spec["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok {
			for name, schema := range schemas {
				if schemaMap, ok := schema.(map[string]any); ok {
					schema = rewriteSwaggerRefs(schemaMap, 0)
				}
				components[name] = schema
			}
		}
	}
	fields := make(map[string]bool)
	schemas := responseSchemas(spec, operation)
	for _, schema := range schemas {
		for pair := range exposure.DeclaredFieldPairs(
			rewriteSwaggerRefs(schema, 0), components) {
			if producerPathOK(pair.Path) && isIDLike(pair.Name) {
				fields[pair.Name] = true
			}
		}
	}
	// A declared id field that cannot carry an identifier
	// manufactures a false-covered consumer (2026-12-25):
	// type boolean/object/array/null, or writeOnly (never
	// returned). DeclaredFieldPairs carries names only, so
	// re-walk the schemas judging type/writeOnly at
	// producer paths; a field also declared scalar/untyped
	// somewhere (union representations) stays a producer.
	qualified := map[string]bool{}
	disqualified := map[string]bool{}
	steps := 0
	var walk func(node map[string]any, path string, depth int)
	walk = func(node map[string]any, path string, depth int) {
		if node == nil || depth > 128 || steps >= 100000 {
			return
		}
		steps++
		if ref, ok := node["$ref"].(string); ok {
			if target := resolveLocalRef(spec, ref); target != nil {
				walk(target, path, depth+1)
			}
		}
		for _, key := range []string{"allOf", "oneOf", "anyOf"} {
			if branches, ok := node[key].([]any); ok {
				for _, branch := range branches {
					if branchMap, ok := branch.(map[string]any); ok {
						walk(branchMap, path, depth+1)
					}
				}
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			child := "[*]"
			if path != "" {
				child = path + "[*]"
			}
			walk(items, child, depth+1)
		}
		properties, _ := node["properties"].(map[string]any)
		names := make([]string, 0, len(properties))
		for name := range properties {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			sub, _ := properties[name].(map[string]any)
			if producerPathOK(path) && isIDLike(name) {
				judged := sub
				if ref, ok := sub["$ref"].(string); ok {
					if target := resolveLocalRef(spec, ref); target != nil {
						// Sibling keywords beside $ref
						// win over the target's.
						merged := make(map[string]any, len(target)+len(sub))
						for k, v := range target {
							merged[k] = v
						}
						for k, v := range sub {
							if k != "$ref" {
								merged[k] = v
							}
						}
						judged = merged
					}
				}
				if writeOnly, _ := judged["writeOnly"].(bool); writeOnly {
					disqualified[name] = true
				} else if scalarIDType(judged["type"]) {
					qualified[name] = true
				} else {
					disqualified[name] = true
				}
			}
			child := name
			if path != "" {
				child = path + "." + name
			}
			walk(sub, child, depth+1)
		}
	}
	for _, schema := range schemas {
		walk(schema, "", 0)
	}
	for name := range disqualified {
		if !qualified[name] {
			delete(fields, name)
		}
	}
	return fields
}

// rewriteSwaggerRefs copies a schema with Swagger 2.0
// #/definitions/ refs respelled as #/components/schemas/
// refs, the only local-ref shape DeclaredFieldPairs
// expands (2026-12-28). Depth-bounded; the original
// schema is untouched for the type/writeOnly walk,
// whose resolver reads either spelling.
func rewriteSwaggerRefs(node map[string]any, depth int) map[string]any {
	if node == nil || depth > 128 {
		return node
	}
	out := make(map[string]any, len(node))
	for key, value := range node {
		switch v := value.(type) {
		case string:
			if key == "$ref" && strings.HasPrefix(v, "#/definitions/") {
				v = "#/components/schemas/" +
					strings.TrimPrefix(v, "#/definitions/")
			}
			out[key] = v
		case map[string]any:
			out[key] = rewriteSwaggerRefs(v, depth+1)
		case []any:
			items := make([]any, len(v))
			for i, item := range v {
				if itemMap, ok := item.(map[string]any); ok {
					items[i] = rewriteSwaggerRefs(itemMap, depth+1)
				} else {
					items[i] = item
				}
			}
			out[key] = items
		default:
			out[key] = value
		}
	}
	return out
}

// scalarIDType reports whether a schema type can carry an
// identifier: string/integer/number, an untyped schema, or
// a 3.1 type list containing one of those. Boolean, object,
// array and null cannot.
func scalarIDType(raw any) bool {
	switch t := raw.(type) {
	case nil:
		return true
	case string:
		return t == "string" || t == "integer" || t == "number"
	case []any:
		for _, entry := range t {
			if s, ok := entry.(string); ok &&
				(s == "string" || s == "integer" || s == "number") {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// operationDetails finds an operation's spec node, tolerating
// path-key padding (coverage trims the path it reports) and
// method case/padding. Duplicate spellings resolve
// deterministically: the exact path key and the canonical
// lowercase method key win (2026-12-19; map iteration order
// previously decided).
func operationDetails(spec map[string]any, operation models.Operation) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	keys := make([]string, 0, len(paths))
	for key := range paths {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var item map[string]any
	for _, key := range keys {
		if key == operation.Path {
			item, _ = paths[key].(map[string]any)
			break
		}
	}
	if item == nil {
		for _, key := range keys {
			if strings.TrimSpace(key) == operation.Path {
				item, _ = paths[key].(map[string]any)
				break
			}
		}
	}
	if item == nil {
		// coverage prepends the servers/basePath prefix
		// to the operation path; the paths keys do not
		// carry it. The longest key that is a suffix of
		// the operation path is its path item
		// (2026-12-28) — exact matches above win, so a
		// spec declaring both /posts and /api/posts
		// still resolves each to its own item.
		best := ""
		for _, key := range keys {
			trimmed := strings.TrimSpace(key)
			if trimmed != "" && trimmed != operation.Path &&
				strings.HasSuffix(operation.Path, trimmed) &&
				len(trimmed) > len(best) {
				best = trimmed
				item, _ = paths[key].(map[string]any)
			}
		}
	}
	// A path item (or operation) declared by local $ref
	// inventories the referenced declaration, as
	// coverage already resolves it.
	item = resolveRefNode(spec, item)
	want := strings.ToLower(strings.TrimSpace(operation.Method))
	methodKeys := make([]string, 0, len(item))
	for key := range item {
		methodKeys = append(methodKeys, key)
	}
	sort.Strings(methodKeys)
	for _, key := range methodKeys {
		if key == want {
			details, _ := item[key].(map[string]any)
			return resolveRefNode(spec, details)
		}
	}
	for _, key := range methodKeys {
		if strings.ToLower(strings.TrimSpace(key)) == want {
			details, _ := item[key].(map[string]any)
			return resolveRefNode(spec, details)
		}
	}
	return nil
}

// resolveRefNode follows a local $ref chain (bounded),
// sibling keywords winning over the target's.
func resolveRefNode(spec, node map[string]any) map[string]any {
	for depth := 0; node != nil && depth < 8; depth++ {
		ref, ok := node["$ref"].(string)
		if !ok {
			return node
		}
		target := resolveLocalRef(spec, ref)
		if target == nil {
			return node
		}
		merged := make(map[string]any, len(target)+len(node))
		for k, v := range target {
			merged[k] = v
		}
		for k, v := range node {
			if k != "$ref" {
				merged[k] = v
			}
		}
		node = merged
	}
	return node
}

// responseSchemas returns every JSON schema an operation's 2xx
// responses declare, across spec spellings: a "2XX" response
// key (valid OpenAPI), padded status keys, vendor +json and
// wildcard media types, charset parameters, response $refs
// into components/responses, and every JSON representation of
// one status (union — representations describe the same
// resource). The "default" response is used only when no 2xx
// key exists at all, so a default error shape never
// manufactures a producer beside a real 2xx response —
// including a bodyless 204 (2026-12-19).
func responseSchemas(spec map[string]any, operation models.Operation) []map[string]any {
	details := operationDetails(spec, operation)
	responses, _ := details["responses"].(map[string]any)
	keys := make([]string, 0, len(responses))
	for key := range responses {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var schemas []map[string]any
	has2xx := false
	for _, key := range keys {
		trimmed := strings.TrimSpace(key)
		code, err := strconv.Atoi(trimmed)
		is2xx := strings.EqualFold(trimmed, "2xx") ||
			(err == nil && code >= 200 && code < 300)
		if !is2xx {
			continue
		}
		has2xx = true
		schemas = append(schemas, jsonContentSchemas(spec, responses[key])...)
	}
	if !has2xx {
		for _, key := range keys {
			if strings.EqualFold(strings.TrimSpace(key), "default") {
				schemas = append(schemas, jsonContentSchemas(spec, responses[key])...)
			}
		}
	}
	return schemas
}

// jsonContentSchemas picks every JSON schema from a response
// node (OpenAPI 3 content, or the Swagger 2.0 schema
// declared directly under the status, 2026-12-28),
// resolving local response $refs first — including a
// chain (response -> response -> content, wave 20),
// bounded and cycle-safe so a self-referencing pair
// terminates with no schemas instead of hanging.
func jsonContentSchemas(spec map[string]any, response any) []map[string]any {
	entry, _ := response.(map[string]any)
	seen := map[string]bool{}
	for range 8 {
		ref, ok := entry["$ref"].(string)
		if !ok || seen[ref] {
			break
		}
		seen[ref] = true
		resolved := resolveLocalRef(spec, ref)
		if resolved == nil {
			break
		}
		entry = resolved
	}
	content, _ := entry["content"].(map[string]any)
	keys := make([]string, 0, len(content))
	for key := range content {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var schemas []map[string]any
	for _, key := range keys {
		media := strings.ToLower(strings.TrimSpace(strings.Split(key, ";")[0]))
		if media != "application/json" && media != "*/*" &&
			media != "application/*" && !strings.HasSuffix(media, "+json") {
			continue
		}
		mediaMap, _ := content[key].(map[string]any)
		if schema, _ := mediaMap["schema"].(map[string]any); schema != nil {
			schemas = append(schemas, schema)
		}
	}
	if schema, _ := entry["schema"].(map[string]any); schema != nil {
		schemas = append(schemas, schema)
	}
	return schemas
}

// resolveLocalRef resolves a "#/components/..." JSON pointer
// against the spec, or nil for anything else.
func resolveLocalRef(spec map[string]any, ref string) map[string]any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	node := any(spec)
	for _, part := range strings.Split(ref[2:], "/") {
		// URI-fragment pointers percent-encode part
		// characters ("Doc%20Created", wave 20); decode
		// each part after splitting so %2F stays inside
		// one key name.
		if decoded, err := url.PathUnescape(part); err == nil {
			part = decoded
		}
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		node = m[part]
	}
	resolved, _ := node.(map[string]any)
	return resolved
}

// DependencyGraph is the inferred producer -> consumer edges of a
// spec, and the parameterised operations no producer feeds.
type DependencyGraph struct {
	Edges      []models.DependencyEdge
	Unresolved []models.Operation
}

// canonicalSegment is the comparison form of one path segment:
// percent-decoded (bounded) and lookalike-folded, case kept —
// /api/%70osts and /api/posts are one collection, /api/Posts
// is a different route.
func canonicalSegment(segment string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == segment {
			break
		}
		segment = decoded
	}
	return foldLookalikes(segment)
}

func canonicalPrefix(segs []string) string {
	// Quote each segment: a decoded slash inside one
	// segment (/api%2Fposts, or a fullwidth ／ folded to
	// /) must not collide with a real two-segment prefix
	// (/api/posts) — they are different collections
	// (wave 20).
	parts := make([]string, len(segs))
	for i, segment := range segs {
		parts[i] = strconv.Quote(canonicalSegment(segment))
	}
	return strings.Join(parts, "/")
}

// templateSignature erases parameter names, for same-template
// comparison between a producer and a consumer. Segments
// are quoted for the same encoded-slash reason as
// canonicalPrefix.
func templateSignature(path string) string {
	segs := segments(path)
	for i, segment := range segs {
		segment = canonicalSegment(segment)
		var erased strings.Builder
		last := 0
		for _, span := range paramSpans(segment) {
			erased.WriteString(segment[last:span[0]])
			erased.WriteString("{}")
			last = span[1]
		}
		erased.WriteString(segment[last:])
		segs[i] = strconv.Quote(erased.String())
	}
	return strings.Join(segs, "/")
}

// producerCanFeed reports whether a producer may feed one
// consumer parameter. A producer that itself requires that
// identifier (POST /posts/{postId}/comments returning a
// comment id) is not its origin and must not feed the parent
// consumer — unless producer and consumer share the template
// (PUT /orders/{order_id} returning the object feeds the GET
// of the same route, the documented design).
func producerCanFeed(producerOp, consumer models.Operation, param string) bool {
	if templateSignature(producerOp.Path) == templateSignature(consumer.Path) {
		return true
	}
	bare := func(norm string) bool {
		return norm == "id" || norm == "uuid" || norm == "guid"
	}
	paramNorm := normalise(param)
	// collectionBefore is the literal segment preceding
	// a parameter occurrence: the collection whose
	// object the parameter identifies.
	collectionBefore := func(path, wantNorm string) (string, bool) {
		segs := segments(path)
		for i, segment := range segs {
			for _, p := range segmentParams(segment) {
				if normalise(p) == wantNorm {
					if i == 0 {
						return "", true
					}
					return canonicalSegment(segs[i-1]), true
				}
			}
		}
		return "", false
	}
	consumerCollection, _ := collectionBefore(consumer.Path, paramNorm)
	producerSegs := segments(producerOp.Path)
	for i, segment := range producerSegs {
		for _, required := range segmentParams(segment) {
			requiredNorm := normalise(required)
			if requiredNorm == paramNorm {
				return false
			}
			// A bare {id} consumer and a named required
			// parameter (or the reverse) name the same
			// object identifier — but only within the
			// same collection: a bare parent {id} under
			// /posts is not the commentId a nested
			// create produces under /comments, and
			// blocking it killed that edge while the
			// {postId} spelling produced it
			// (2026-12-28).
			if isIDLike(required) && isIDLike(param) &&
				(bare(requiredNorm) || bare(paramNorm)) {
				requiredCollection := ""
				if i > 0 {
					requiredCollection = canonicalSegment(producerSegs[i-1])
				}
				if requiredCollection == consumerCollection {
					return false
				}
			}
		}
	}
	return true
}

// nestedBareIDMismatch reports whether a bare id field
// from a producer nested under a parent parameter is
// being claimed for a different collection's parameter:
// POST /posts/{postId}/comments returning {id} produces
// a comment id, not a tag id, so it must not feed
// /posts/{postId}/tags/{tagId} merely because both sit
// under the shared /posts prefix (2026-12-28). A
// non-nested producer's bare id (POST /posts) and a
// named field are judged by paramMatches alone, and a
// same-template producer still feeds its own route.
func nestedBareIDMismatch(producerOp, consumer models.Operation, param, field string) bool {
	bare := func(norm string) bool {
		return norm == "id" || norm == "uuid" || norm == "guid"
	}
	if !bare(normalise(field)) || bare(normalise(param)) ||
		templateSignature(producerOp.Path) == templateSignature(consumer.Path) {
		return false
	}
	producerSegs := segments(producerOp.Path)
	lastParam := -1
	for i, segment := range producerSegs {
		if len(segmentParams(segment)) > 0 {
			lastParam = i
		}
	}
	if lastParam < 0 {
		return false
	}
	// The nested collection is the first literal after
	// the last required parameter, or — when the
	// producer ends at the parameter itself
	// (GET /posts/{postId}) — the collection that
	// parameter identifies.
	producerCollection := ""
	switch {
	case lastParam+1 < len(producerSegs):
		producerCollection = producerSegs[lastParam+1]
	case lastParam > 0:
		producerCollection = producerSegs[lastParam-1]
	}
	consumerCollection := ""
	consumerSegs := segments(consumer.Path)
	for i, segment := range consumerSegs {
		for _, p := range segmentParams(segment) {
			if normalise(p) == normalise(param) && i > 0 {
				consumerCollection = consumerSegs[i-1]
			}
		}
	}
	if producerCollection == "" || consumerCollection == "" ||
		len(segmentParams(producerCollection)) > 0 ||
		len(segmentParams(consumerCollection)) > 0 {
		return false
	}
	// Singular/plural spellings are one collection
	// (vehicles/vehicle, categories/category).
	collectionStem := func(segment string) string {
		stem := strings.ToLower(canonicalSegment(segment))
		if strings.HasSuffix(stem, "ies") {
			return strings.TrimSuffix(stem, "ies") + "y"
		}
		return strings.TrimSuffix(stem, "s")
	}
	return collectionStem(producerCollection) !=
		collectionStem(consumerCollection)
}

// BuildDependencyGraph returns the producer -> consumer edges of
// a spec, plus the parameterised operations no producer feeds.
// A multi-parameter consumer is unresolved while any of its
// parameters is unfed, even when another parameter has an
// edge; a root-parameter consumer with no collection prefix
// is unresolved rather than fed by any producer in the spec.
func BuildDependencyGraph(spec map[string]any) DependencyGraph {
	operations := coverage.SpecOperations(spec)
	type producer struct {
		operation models.Operation
		fields    map[string]bool
	}
	// Index producers by every segment prefix of their path, so a
	// consumer looks up its collection prefix directly instead of
	// scanning every producer (quadratic on a huge spec).
	byPrefix := map[string][]producer{}
	for _, operation := range operations {
		fields := producerIDFields(spec, operation)
		if len(fields) == 0 {
			continue
		}
		p := producer{operation, fields}
		segs := segments(operation.Path)
		for i := 0; i <= len(segs); i++ {
			key := canonicalPrefix(segs[:i])
			byPrefix[key] = append(byPrefix[key], p)
		}
	}

	edges := []models.DependencyEdge{}
	unresolved := []models.Operation{}
	for _, consumer := range operations {
		prefix := consumerPrefix(consumer)
		if prefix == nil {
			continue
		}
		params := []string{}
		seenParam := map[string]bool{}
		for _, segment := range segments(consumer.Path) {
			for _, param := range segmentParams(segment) {
				if norm := normalise(param); !seenParam[norm] {
					seenParam[norm] = true
					params = append(params, param)
				}
			}
		}
		fed := map[string]bool{}
		var found []models.DependencyEdge
		if len(prefix) > 0 {
			for _, p := range byPrefix[canonicalPrefix(prefix)] {
				if p.operation == consumer {
					continue
				}
				// One producer field feeds at most one
				// consumer parameter: a bare `id` from
				// POST /posts is the post's identifier,
				// not also the comment's, so it must not
				// resolve /posts/{postId}/comments/
				// {commentId} on its own. Assignment is
				// a bipartite matching (not greedy), so
				// fields {id, postId} still feed params
				// {postId, commentId} via postId<-postId
				// and commentId<-id.
				candidates := make(map[string][]string, len(params))
				for _, param := range params {
					if !producerCanFeed(p.operation, consumer, param) {
						continue
					}
					for field := range p.fields {
						if paramMatches(param, field) &&
							!nestedBareIDMismatch(p.operation, consumer, param, field) {
							candidates[param] = append(candidates[param], field)
						}
					}
					sort.Strings(candidates[param])
				}
				assignedField := map[string]string{} // param -> field
				assignedParam := map[string]string{} // field -> param
				var assign func(param string, seen map[string]bool) bool
				assign = func(param string, seen map[string]bool) bool {
					for _, field := range candidates[param] {
						if seen[field] {
							continue
						}
						seen[field] = true
						if holder, taken := assignedParam[field]; !taken ||
							assign(holder, seen) {
							assignedField[param] = field
							assignedParam[field] = param
							return true
						}
					}
					return false
				}
				edgeField := ""
				for _, param := range params {
					if assign(param, map[string]bool{}) {
						fed[normalise(param)] = true
						if edgeField == "" {
							edgeField = assignedField[param]
						}
					}
				}
				if edgeField != "" {
					viaSegs := make([]string, len(prefix))
					for i, segment := range prefix {
						viaSegs[i] = displayName(segment)
					}
					found = append(found, models.DependencyEdge{
						Producer: displayOperation(p.operation),
						Consumer: displayOperation(consumer),
						Via:      strings.Join(viaSegs, "/"),
						IDField:  displayName(edgeField),
					})
				}
			}
		}
		edges = append(edges, found...)
		if len(fed) < len(params) {
			unresolved = append(unresolved, displayOperation(consumer))
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Consumer.Path != edges[j].Consumer.Path {
			return edges[i].Consumer.Path < edges[j].Consumer.Path
		}
		if edges[i].Consumer.Method != edges[j].Consumer.Method {
			return edges[i].Consumer.Method < edges[j].Consumer.Method
		}
		if edges[i].Producer.Path != edges[j].Producer.Path {
			return edges[i].Producer.Path < edges[j].Producer.Path
		}
		if edges[i].Producer.Method != edges[j].Producer.Method {
			return edges[i].Producer.Method < edges[j].Producer.Method
		}
		return edges[i].IDField < edges[j].IDField
	})
	// Redaction can make distinct producers/consumers
	// display identically (differing only in a
	// secret-shaped segment); the returned graph must
	// not list the same displayed edge or unresolved
	// consumer twice (wave 20).
	dedupedEdges := edges[:0]
	seenEdge := map[models.DependencyEdge]bool{}
	for _, edge := range edges {
		if !seenEdge[edge] {
			seenEdge[edge] = true
			dedupedEdges = append(dedupedEdges, edge)
		}
	}
	dedupedUnresolved := unresolved[:0]
	seenUnresolved := map[models.Operation]bool{}
	for _, operation := range unresolved {
		if !seenUnresolved[operation] {
			seenUnresolved[operation] = true
			dedupedUnresolved = append(dedupedUnresolved, operation)
		}
	}
	return DependencyGraph{Edges: dedupedEdges, Unresolved: dedupedUnresolved}
}
