// Package coverage is OpenAPI-spec-driven coverage (the AuthProbe
// axis) (Go port).
//
// A crawler only ever sees the endpoints the UI happens to touch —
// that crawl-bounded coverage is one of Autorize's holes. An
// OpenAPI specification is the app's own inventory of operations:
// diffing it against what each identity actually recorded turns
// "we tested what we found" into "we know exactly which operations
// no identity, or only one identity, ever exercised" — and the
// single-identity rows are precisely where cross-identity replay
// (Week 3) has ground truth to work with.
//
// This module is the inventory half of that axis, and it is pure:
// it parses a spec (JSON, or YAML) into Operations, matches
// recorded Exchanges onto path templates, and reports per-operation
// coverage by identity. Fetching specs and driving traffic stay
// with the labs and the Recorder; nothing here does network I/O.
//
// Matching rules (deterministic): an exchange matches an operation
// when the method is equal (case-insensitive, surrounding padding
// ignored) and the URL's path matches the template
// segment-for-segment, a `{param}` segment accepting any single
// non-empty segment and a partial template segment
// (`{id}.json`, `v{version}`) accepting a segment whose literal
// parts match around non-empty captures. The inventoried path
// carries the effective server/basePath prefix (operation
// `servers` over path-item `servers` over top-level `servers`,
// else Swagger `basePath`), and a path item or operation declared
// by a local `$ref` inventories the referenced declaration, so
// neither trick can hide an operation or make bare-path traffic
// read as covering a prefixed route. Segments are compared after one round of
// percent-decoding per segment, so an encoded literal spelling
// matches but an encoded slash (%2F) stays inside its segment and
// never fabricates a segment boundary; dot segments, malformed or
// empty URLs, and empty methods match nothing. When several
// templates match, the winner is the one with the fewest
// parameters, then the one whose first differing segment is
// literal rather than a parameter, then the longest path —
// literal routes beat parameterised ones — with remaining ties
// broken lexicographically so input order never changes the
// verdict.
//
// Identity labels are aggregated after padding/control-byte
// normalisation (single-line, length-bounded), and an empty label
// is unknown rather than an identity named "": its hit counts, but
// no label is invented for it.
//
// Mirrors b0la_hunt3r/coverage.py, with the hardening above.
package coverage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Methods are the HTTP methods a spec operation may use, in the
// order the Python module checks them.
var Methods = []string{"get", "post", "put", "patch", "delete", "head", "options"}

var paramRe = regexp.MustCompile(`^\{[^/{}]+\}$`)

// placeholderRe finds one `{param}` placeholder inside a
// partial template segment (`{id}.json`, `{name}.{ext}`).
var placeholderRe = regexp.MustCompile(`\{[^/{}]+\}`)

const (
	// maxSpecBytes bounds LoadSpec so an untrusted spec file
	// cannot be read unbounded into memory.
	maxSpecBytes = 32 << 20
	// maxLabelRunes bounds identity labels and operationIds
	// copied into reports.
	maxLabelRunes = 256
	// maxPathBytes bounds a spec path key copied into reports;
	// no real route template comes close.
	maxPathBytes = 8192
	// maxURLBytes bounds a recorded URL scanned for matching.
	maxURLBytes = 64 << 10
	// maxLabelScanRunes bounds runes scanned while sanitising
	// a label, including dropped format characters.
	maxLabelScanRunes = 4096
)

// specMethods is Methods as a set of normalised (upper-case)
// names, for recognising spec method keys under any spelling.
var specMethods = func() map[string]bool {
	set := make(map[string]bool, len(Methods))
	for _, method := range Methods {
		set[strings.ToUpper(method)] = true
	}
	return set
}()

// LoadSpec reads an OpenAPI specification file (JSON or YAML).
//
// It returns an error when the file does not parse to a mapping
// with a `paths` object — the only part of a spec this module
// consumes. Errors never echo file contents.
func LoadSpec(path string) (map[string]any, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, maxSpecBytes+1))
	if err != nil {
		return nil, err
	}
	if len(text) > maxSpecBytes {
		return nil, fmt.Errorf("%s exceeds the %d-byte spec size limit.", path, maxSpecBytes)
	}
	var spec map[string]any
	if err := json.Unmarshal(text, &spec); err == nil && hasDuplicateJSONKeys(text) {
		// encoding/json silently keeps the last of duplicate
		// object keys, so a spec declaring "/users" (or
		// "security") twice would inventory only one
		// declaration and hide the other. The YAML path
		// already rejects duplicates; JSON must too, or
		// which operation was declared is ambiguous.
		return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
	} else if err != nil {
		// Not JSON — try YAML (JSON is valid YAML, so the JSON
		// attempt runs first, as in the Python module). The
		// parser's own error is not returned: it can quote the
		// offending content, and a spec may carry secrets.
		// Exactly one document is accepted: yaml.Unmarshal
		// silently ignores trailing garbage and appended
		// second documents, which would make which spec was
		// loaded ambiguous.
		decoder := yaml.NewDecoder(bytes.NewReader(text))
		var node yaml.Node
		if yamlErr := decoder.Decode(&node); yamlErr != nil {
			return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
		}
		if yamlDuplicateKeys(&node, 0) {
			// The parser rejects a plain repeated key,
			// but a key anchored once and repeated by
			// alias (? &k paths / ? *k) decodes
			// last-wins and hides the first
			// declaration from the inventory.
			return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
		}
		var yamlSpec map[string]any
		if yamlErr := node.Decode(&yamlSpec); yamlErr != nil {
			return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
		}
		var extra any
		if yamlErr := decoder.Decode(&extra); yamlErr != io.EOF {
			return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
		}
		// YAML mappings with non-string keys decode as
		// map[any]any — canonically the unquoted response
		// status codes (201:) every YAML spec writes.
		// Consumers read nested spec maps as
		// map[string]any, as JSON always yields, so an
		// unquoted status silently hid its response (and
		// its producer) from the inventory. Normalise
		// keys to strings; a collision after
		// stringification (201 beside "201") is the same
		// ambiguity duplicate keys are rejected for.
		normalised, ok := normalizeYAMLValue(yamlSpec, 0)
		if !ok {
			return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
		}
		spec, _ = normalised.(map[string]any)
	}
	if spec == nil {
		return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
	}
	if _, ok := spec["paths"].(map[string]any); !ok {
		return nil, fmt.Errorf("%s is not an OpenAPI spec with a paths object.", path)
	}
	return spec, nil
}

// normalizeYAMLValue rewrites decoded YAML maps to
// map[string]any throughout, stringifying scalar keys
// (201 -> "201"). ok is false on a key collision after
// stringification or absurd nesting.
func normalizeYAMLValue(value any, depth int) (any, bool) {
	if depth > 10000 {
		return nil, false
	}
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			normalised, ok := normalizeYAMLValue(item, depth+1)
			if !ok {
				return nil, false
			}
			out[key] = normalised
		}
		return out, true
	case map[any]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			name := yamlKeyString(key)
			if _, seen := out[name]; seen {
				return nil, false
			}
			normalised, ok := normalizeYAMLValue(item, depth+1)
			if !ok {
				return nil, false
			}
			out[name] = normalised
		}
		return out, true
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			normalised, ok := normalizeYAMLValue(item, depth+1)
			if !ok {
				return nil, false
			}
			out[i] = normalised
		}
		return out, true
	default:
		return value, true
	}
}

// yamlKeyString is the string form of a decoded YAML
// mapping key, matching how the key would be spelled in
// the JSON form of the same spec.
func yamlKeyString(key any) string {
	switch k := key.(type) {
	case string:
		return k
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(k)
	case time.Time:
		return k.Format(time.RFC3339Nano)
	case []byte:
		return string(k)
	default:
		return fmt.Sprintf("%v", k)
	}
}

// yamlDuplicateKeys reports whether any YAML mapping in
// node repeats a key once alias keys are resolved to the
// scalar they anchor. Alias VALUES are not followed: the
// anchored mapping is walked at its definition, and
// following aliases could expand a small anchored spec
// exponentially. Merge keys (<<) are exempt — repeated
// merges and explicit overrides of merged keys are
// defined YAML semantics, not ambiguity.
func yamlDuplicateKeys(node *yaml.Node, depth int) bool {
	if node == nil || depth > 10000 {
		return node != nil
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := yamlKeyIdentity(node.Content[i])
			if !yamlIsMergeKey(node.Content[i]) {
				if seen[key] {
					return true
				}
				seen[key] = true
			}
			if yamlDuplicateKeys(node.Content[i+1], depth+1) {
				return true
			}
		}
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if yamlDuplicateKeys(child, depth+1) {
				return true
			}
		}
	}
	return false
}

// yamlKeyIdentity is the decoded identity of a mapping
// key: an alias key resolves to its anchored scalar, and
// scalars compare by decoded value so spellings that
// collapse to one map key (yes/true, 0x10/16) collide.
func yamlKeyIdentity(key *yaml.Node) string {
	if key.Kind == yaml.AliasNode && key.Alias != nil {
		key = key.Alias
	}
	var decoded any
	if err := key.Decode(&decoded); err == nil {
		if s, ok := decoded.(string); ok {
			return s
		}
		return fmt.Sprintf("%#v", decoded)
	}
	return key.Tag + "\x00" + key.Value
}

// yamlIsMergeKey reports whether key is the YAML merge
// key (<<), as opposed to a quoted "<<" string key.
func yamlIsMergeKey(key *yaml.Node) bool {
	if key.Kind == yaml.AliasNode && key.Alias != nil {
		key = key.Alias
	}
	return key.Tag == "!!merge" && key.Value == "<<"
}

// hasDuplicateJSONKeys reports whether any JSON object in text
// repeats a key (compared after unescaping, so "/users" and
// "\u002fusers" collide). text is already known to parse.
func hasDuplicateJSONKeys(text []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(text))
	var scan func(depth int) bool
	scan = func(depth int) bool {
		if depth > 10000 {
			return true
		}
		token, err := decoder.Token()
		if err != nil {
			return true
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return false
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return true
				}
				key, _ := keyToken.(string)
				if seen[key] {
					return true
				}
				seen[key] = true
				if scan(depth + 1) {
					return true
				}
			}
			_, err := decoder.Token() // closing '}'
			return err != nil
		case '[':
			for decoder.More() {
				if scan(depth + 1) {
					return true
				}
			}
			_, err := decoder.Token() // closing ']'
			return err != nil
		}
		return false
	}
	return scan(0)
}

// SpecOperations returns every operation declared in a parsed
// spec, sorted by (path, method) so inventories are stable and
// diffable. Path keys are trimmed of surrounding padding; a path
// that is empty, oversized, or carries control bytes, a raw
// query/fragment, or report-spoofing format characters is not a
// route and is skipped rather than copied into a report (a query
// could carry a credential). Method keys are recognised under
// any case/padding spelling, so a hand-written spec cannot hide
// operations from the inventory by capitalising them. Duplicate
// rows for one route — padding, trailing/doubled-slash,
// percent-encoded, or renamed-parameter spellings — collapse to
// one, keeping the shortest (canonical) spelling, chosen
// deterministically so input order never changes the inventory.
func SpecOperations(spec map[string]any) []models.Operation {
	operations := []models.Operation{}
	paths, _ := spec["paths"].(map[string]any)
	for rawPath, item := range paths {
		path := strings.TrimSpace(rawPath)
		if len(path) > maxPathBytes || !validRoutePath(path) ||
			strings.HasPrefix(path, "x-") {
			// An x- key in the paths object is a
			// specification extension, not a path item:
			// its value may carry a "get" key, but it
			// declares no operation (review 2026-12-26).
			continue
		}
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		// A path item declared by local $ref inventories the
		// referenced operations (specsecurity already did;
		// coverage silently dropped them, so a $ref-only
		// route was neither covered nor reported uncovered).
		itemMap = resolveRefMap(spec, itemMap)
		for key, rawDetails := range itemMap {
			method := normalizeMethod(key)
			if !specMethods[method] {
				continue
			}
			details, ok := rawDetails.(map[string]any)
			if rawDetails == nil {
				// An operation declared with an empty
				// value (YAML `get:` with no body, JSON
				// `"get": null`) declares the operation
				// with no fields; skipping it shrank the
				// coverage denominator (review
				// 2026-12-28c). A non-map non-null value
				// still declares nothing recognisable.
				details, ok = map[string]any{}, true
			}
			if !ok {
				continue
			}
			details = resolveRefMap(spec, details)
			for _, prefix := range SpecPathPrefixes(spec, itemMap, details) {
				fullPath := joinPathPrefix(prefix, path)
				if len(fullPath) > maxPathBytes || !validRoutePath(fullPath) {
					continue
				}
				operations = append(operations, models.Operation{
					Method:      method,
					Path:        fullPath,
					OperationID: sanitizeLabel(pythonStr(details["operationId"], "")),
				})
			}
		}
	}
	sortOperations(operations)
	deduped := []models.Operation{}
	indexByRoute := make(map[string]int, len(operations))
	for _, operation := range operations {
		route := operation.Method + "\x00" + routeSignature(operation.Path)
		if index, seen := indexByRoute[route]; seen {
			if preferredSpelling(operation, deduped[index]) {
				deduped[index] = operation
			}
			continue
		}
		indexByRoute[route] = len(deduped)
		deduped = append(deduped, operation)
	}
	sortOperations(deduped)
	return deduped
}

// maxRefDepth bounds local $ref chasing: a reference cycle or
// an absurd chain resolves no further and the local declaration
// is judged as written.
const maxRefDepth = 8

// localRefTarget resolves a local JSON-pointer $ref to the map
// it names. External references are never fetched, and a
// pointer naming a non-map resolves to nothing.
func localRefTarget(spec map[string]any, ref string) (map[string]any, bool) {
	if ref == "#" {
		return spec, true
	}
	fragment, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil, false
	}
	if decoded, err := url.PathUnescape(fragment); err == nil {
		fragment = decoded
	} else {
		return nil, false
	}
	current := any(spec)
	for _, token := range strings.Split(fragment, "/") {
		token = strings.NewReplacer("~1", "/", "~0", "~").Replace(token)
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = m[token]
		if !ok {
			return nil, false
		}
	}
	target, ok := current.(map[string]any)
	return target, ok
}

// resolveRefMap returns a declaration map with a local $ref
// followed (path item or operation): local sibling keys win
// over referenced ones; cycles and external/broken references
// fall back to the local declaration.
func resolveRefMap(spec, item map[string]any) map[string]any {
	layers := []map[string]any{item}
	seen := map[string]bool{}
	current := item
	for depth := 0; depth < maxRefDepth; depth++ {
		ref, ok := current["$ref"].(string)
		if !ok || seen[ref] {
			break
		}
		seen[ref] = true
		target, ok := localRefTarget(spec, ref)
		if !ok {
			break
		}
		layers = append(layers, target)
		current = target
	}
	if len(layers) == 1 {
		return item
	}
	merged := make(map[string]any)
	for i := len(layers) - 1; i >= 0; i-- {
		for key, value := range layers[i] {
			if key != "$ref" {
				merged[key] = value
			}
		}
	}
	return merged
}

// SpecPathPrefixes returns the effective route prefixes for one
// operation: the distinct path prefixes of its `servers` list
// (operation-level over path-item over top-level), else the
// Swagger 2.0 `basePath`, else a single empty prefix. Host,
// scheme, userinfo, query and fragment parts of a server URL
// are not route structure and never ride into the prefix; a
// server variable with a declared default is substituted, one
// without stays a `{param}` template segment. Distinct server
// prefixes each yield a prefix: the operation is reachable
// under every one, and traffic to the bare path covers none.
func SpecPathPrefixes(spec, item, details map[string]any) []string {
	for _, holder := range []map[string]any{details, item, spec} {
		if holder == nil {
			continue
		}
		rawServers, present := holder["servers"]
		if !present {
			continue
		}
		// A servers declaration overrides the levels below
		// it. One that is present but unusable (empty, not
		// a list, no usable URL) must not silently inherit
		// the global prefix — traffic to that prefix would
		// read as covering an operation that never
		// declared it. The bare path is inventoried
		// instead, as for a malformed basePath (review
		// 2026-12-26).
		servers, ok := rawServers.([]any)
		if !ok || len(servers) == 0 {
			return []string{""}
		}
		prefixes := []string{}
		seen := map[string]bool{}
		for _, entry := range servers {
			server, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			rawURL, ok := server["url"].(string)
			if !ok {
				continue
			}
			prefix, ok := serverPathPrefix(rawURL, server)
			if !ok || seen[prefix] {
				continue
			}
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
		if len(prefixes) > 0 {
			return prefixes
		}
		return []string{""}
	}
	if basePath, ok := spec["basePath"].(string); ok {
		if prefix, ok := cleanPathPrefix(basePath); ok {
			return []string{prefix}
		}
	}
	return []string{""}
}

// serverPathPrefix extracts the path prefix of one server URL,
// substituting declared variable defaults into the path part.
func serverPathPrefix(rawURL string, server map[string]any) (string, bool) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return "", true
	}
	pathPart := raw
	if parsed, err := url.Parse(raw); err == nil {
		pathPart = parsed.EscapedPath()
		if parsed.Host == "" && parsed.Scheme == "" && pathPart == "" {
			// Query/fragment-only server URL: no prefix.
			return "", true
		}
	} else {
		// Unparseable (e.g. a templated host url.Parse
		// rejects): fall back to cutting authority, query
		// and fragment by hand.
		if i := strings.Index(raw, "://"); i > 0 {
			raw = raw[i+3:]
			if j := strings.IndexByte(raw, '/'); j >= 0 {
				raw = raw[j:]
			} else {
				raw = ""
			}
		} else if rest, ok := strings.CutPrefix(raw, "//"); ok {
			if j := strings.IndexByte(rest, '/'); j >= 0 {
				raw = rest[j:]
			} else {
				raw = ""
			}
		}
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		pathPart = raw
	}
	if variables, ok := server["variables"].(map[string]any); ok {
		pathPart = substituteServerVariables(pathPart, variables)
	}
	// An unsubstituted variable stays a template segment,
	// spelled with literal braces like a path template.
	pathPart = strings.NewReplacer(
		"%7B", "{", "%7b", "{", "%7D", "}", "%7d", "}",
	).Replace(pathPart)
	return cleanPathPrefix(pathPart)
}

// substituteServerVariables replaces each {variable}
// placeholder (literal or percent-encoded braces, as
// EscapedPath spells them) with its declared default, in
// one pass over the path. Inserted defaults are never
// re-scanned: a default spelling "{other}" stays a
// template segment, and the result never depends on map
// iteration order (review 2026-12-26). A placeholder with
// no declared string default is left as written.
func substituteServerVariables(pathPart string, variables map[string]any) string {
	var out strings.Builder
	for i := 0; i < len(pathPart); {
		name, width, ok := serverPlaceholderAt(pathPart[i:])
		if !ok {
			out.WriteByte(pathPart[i])
			i++
			continue
		}
		if variable, isMap := variables[name].(map[string]any); isMap {
			if def, isText := variable["default"].(string); isText {
				out.WriteString(def)
				i += width
				continue
			}
		}
		out.WriteString(pathPart[i : i+width])
		i += width
	}
	return out.String()
}

// serverPlaceholderAt reports the variable name and byte
// width of a placeholder at the start of s: "{name}",
// "%7Bname%7D" or the lower-case encoded spelling. A name
// carrying a slash or brace is not a variable.
func serverPlaceholderAt(s string) (string, int, bool) {
	for _, braces := range [][2]string{
		{"{", "}"}, {"%7B", "%7D"}, {"%7b", "%7d"},
	} {
		rest, ok := strings.CutPrefix(s, braces[0])
		if !ok {
			continue
		}
		end := strings.Index(rest, braces[1])
		if end <= 0 {
			return "", 0, false
		}
		name := rest[:end]
		if strings.ContainsAny(name, "/{}") {
			return "", 0, false
		}
		return name, len(braces[0]) + end + len(braces[1]), true
	}
	return "", 0, false
}

// cleanPathPrefix normalises a raw prefix to "" or
// "/seg/seg" (no trailing slash), resolving "." and ".."
// segments. Encoded spellings of a dot segment ("%2e",
// ".%2e", "%2e%2e") resolve the same way, as they do
// everywhere else in this package: left in place they made
// the joined path fail validRoutePath, so the operation
// vanished from the inventory instead of being inventoried
// under its normalised prefix (review 2026-12-28). Other
// segments keep their written spelling, so an encoded slash
// stays inside its segment. A prefix carrying a query,
// fragment, control or report-spoofing characters is
// rejected outright rather than copied into an inventoried
// route.
func cleanPathPrefix(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsAny(raw, "?#") ||
		strings.ContainsFunc(raw, unicode.IsControl) ||
		hasSpoofingFormat(raw) {
		return "", false
	}
	segments := []string{}
	for _, segment := range strings.Split(raw, "/") {
		decoded := segment
		if unescaped, err := url.PathUnescape(segment); err == nil {
			decoded = unescaped
		}
		switch decoded {
		case "", ".":
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			segments = append(segments, segment)
		}
	}
	if len(segments) == 0 {
		return "", true
	}
	return "/" + strings.Join(segments, "/"), true
}

// joinPathPrefix joins an effective prefix onto a spec path.
func joinPathPrefix(prefix, path string) string {
	if prefix == "" {
		return path
	}
	if strings.HasPrefix(path, "/") {
		return prefix + path
	}
	return prefix + "/" + path
}

// sortOperations orders an inventory by (path, method,
// operationId) so it is stable and diffable.
func sortOperations(operations []models.Operation) {
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path != operations[j].Path {
			return operations[i].Path < operations[j].Path
		}
		if operations[i].Method != operations[j].Method {
			return operations[i].Method < operations[j].Method
		}
		return operations[i].OperationID < operations[j].OperationID
	})
}

// validRoutePath reports whether a trimmed path can be a route
// template at all: non-empty, no control bytes, no raw query or
// fragment (encoded %3F/%23 stay usable literal segments), and
// no format characters that spoof line-oriented reports.
func validRoutePath(path string) bool {
	if path == "" || len(path) > maxPathBytes ||
		strings.ContainsFunc(path, unicode.IsControl) ||
		strings.ContainsAny(path, "?#") ||
		hasSpoofingFormat(path) {
		return false
	}
	// A dot segment (plain or percent-encoded) can never
	// match recorded traffic: servers normalise it away and
	// the concrete matcher rejects it. Inventorying such a
	// template would report a permanently uncovered route
	// that does not exist.
	for _, segment := range strings.Split(path, "/") {
		if decoded, err := url.PathUnescape(segment); err == nil {
			// The decoded form is what matching compares:
			// an encoded dot segment, control byte (%00)
			// or bidi override is the same non-route as
			// its raw spelling.
			if decoded == "." || decoded == ".." ||
				strings.ContainsFunc(decoded, unicode.IsControl) ||
				hasSpoofingFormat(decoded) {
				return false
			}
		}
	}
	return true
}

// hasSpoofingFormat reports whether s carries bidi controls, a
// byte-order mark, or tag characters — format bytes whose
// rendered form misrepresents the underlying route. (Zero-width
// joiners stay allowed: they are legitimate in some scripts.)
func hasSpoofingFormat(s string) bool {
	for _, r := range s {
		switch {
		case r >= 0x202a && r <= 0x202e, // bidi embeddings/overrides
			r >= 0x2066 && r <= 0x2069,   // bidi isolates
			r == 0xfeff,                  // byte-order mark
			r == 0xe0001,                 // language tag
			r >= 0xe0020 && r <= 0xe007f: // tag characters
			return true
		}
	}
	return false
}

// routeSignature identifies a route by its decoded segments,
// parameter names erased, so spelling variants of one route
// (trailing/doubled slash, encoded literals, renamed
// parameters) share a signature while distinct routes —
// including a literal segment containing a decoded slash —
// never collide.
func routeSignature(path string) string {
	var signature strings.Builder
	for _, segment := range templateSegments(path) {
		// Placeholder names are erased wherever they sit,
		// so {id}.json and {name}.json are one route while
		// {id}.json and {id}.xml stay distinct. The
		// sentinel cannot occur in a valid route segment
		// (control bytes are rejected), so a literal {}
		// segment never collides with a parameter
		// (review 2026-12-26).
		segment = placeholderRe.ReplaceAllString(segment, "\x00{}\x00")
		signature.WriteString(strconv.Itoa(len(segment)))
		signature.WriteByte(':')
		signature.WriteString(segment)
		signature.WriteByte(';')
	}
	return signature.String()
}

// preferredSpelling ranks duplicate rows for one route: the
// shortest path spelling is the canonical one, then
// lexicographic path and operationId tie-breaks.
func preferredSpelling(candidate, current models.Operation) bool {
	if len(candidate.Path) != len(current.Path) {
		return len(candidate.Path) < len(current.Path)
	}
	if candidate.Path != current.Path {
		return candidate.Path < current.Path
	}
	return candidate.OperationID < current.OperationID
}

// pythonStr renders a spec value the way Python's str() does for
// the scalar shapes a spec carries (operationId); missing means
// the default. Non-scalar values (maps, lists) render as the
// default rather than a %v dump of their contents, which could
// leak spec material into a report.
func pythonStr(value any, def string) string {
	if value == nil {
		// Missing key and explicit null both fall back: Python's
		// str(None) is "None", but an absent operationId is "".
		// The caller passes "" as the default for a missing key;
		// an explicit null is vanishingly rare in specs.
		return def
	}
	switch v := value.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "True"
		}
		return "False"
	case int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return fmt.Sprintf("%v", v)
	default:
		return def
	}
}

// sanitizeLabel normalises a label copied into a report: padding
// is trimmed, runs of whitespace/control bytes collapse to one
// space (so a label cannot inject extra lines or terminal
// escapes into a line-oriented report), format characters are
// dropped, and the result is bounded in length. Scanning stops
// once the bound is reached, so a huge label costs bounded work.
// A label cut by either bound carries a short hash of the
// full label, so distinct long identities sharing the kept
// prefix never merge into one CoveredBy label (2026-12-29).
func sanitizeLabel(s string) string {
	out := make([]rune, 0, maxLabelRunes)
	pendingSpace := false
	scanned := 0
	scanCapped := false
	for _, r := range s {
		scanned++
		if scanned > maxLabelScanRunes {
			scanCapped = true
			break
		}
		if unicode.Is(unicode.Cf, r) && !unicode.IsControl(r) {
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if len(out) > 0 {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			out = append(out, ' ')
			pendingSpace = false
			if len(out) >= maxLabelRunes {
				break
			}
		}
		out = append(out, r)
		if len(out) >= maxLabelRunes {
			break
		}
	}
	label := strings.TrimSpace(string(out))
	if label != "" && (len(out) >= maxLabelRunes || scanCapped) {
		sum := sha256.Sum256([]byte(s))
		suffix := "~" + hex.EncodeToString(sum[:4])
		runes := []rune(label)
		if keep := maxLabelRunes - len(suffix); len(runes) > keep {
			runes = runes[:keep]
		}
		label = strings.TrimSpace(string(runes)) + suffix
	}
	return label
}

// normalizeMethod canonicalises a method for comparison:
// surrounding whitespace, control and format characters are
// trimmed (so padding cannot hide an operation or a
// recording), and case is folded. Internal padding stays:
// "G ET" is not a method and matches nothing. An empty
// result matches nothing.
func normalizeMethod(method string) string {
	return strings.ToUpper(strings.TrimFunc(method, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r)
	}))
}

// templateSegments splits a path template into segments, decoding
// one round of percent-encoding per segment so an encoded literal
// (or encoded braces) describes the same route. A segment that is
// not valid percent-encoding is kept verbatim.
func templateSegments(path string) []string {
	out := []string{}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			continue
		}
		if decoded, err := url.PathUnescape(segment); err == nil {
			segment = decoded
		}
		out = append(out, segment)
	}
	return out
}

// concreteSegments parses a recorded URL into its path segments,
// or reports that it has no matchable path. Splitting happens on
// the escaped path and each segment is decoded afterwards, so
// %2F stays inside its segment. Malformed, empty, opaque, and
// query/fragment-only URLs match nothing — in particular they do
// not fall through to a zero-segment root operation — and neither
// do dot segments, which servers normalise away.
func concreteSegments(rawURL string) ([]string, bool) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" || len(raw) > maxURLBytes {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" {
		return nil, false
	}
	if parsed.Path == "" && parsed.Host == "" {
		// Query- or fragment-only reference: no path was hit.
		// (An absolute URL with a host and no path is a genuine
		// root request.)
		return nil, false
	}
	out := []string{}
	for _, segment := range strings.Split(parsed.EscapedPath(), "/") {
		if segment == "" {
			continue
		}
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." ||
			strings.ContainsFunc(decoded, unicode.IsControl) ||
			hasSpoofingFormat(decoded) {
			// A control byte (%00, %0a) or bidi override in
			// a segment is not an identifier a route was
			// exercised with; it must not satisfy a
			// {param} and mark the operation covered.
			return nil, false
		}
		out = append(out, decoded)
	}
	return out, true
}

// compiledOperation is an operation with its template pre-split,
// so a report over many exchanges does not re-split and re-scan
// every template for every exchange.
type compiledOperation struct {
	operation models.Operation
	method    string // normalised
	path      string // trimmed
	segments  []string
	params    []bool
	// ranks is per-segment specificity: 0 literal,
	// 1 partial template ({id}.json), 2 pure {param}.
	ranks      []int
	partials   []*regexp.Regexp
	paramCount int
	signature  string // routeSignature(path), valid only
	valid      bool
}

func compileOperations(operations []models.Operation) []compiledOperation {
	compiled := make([]compiledOperation, len(operations))
	for i, operation := range operations {
		path := strings.TrimSpace(operation.Path)
		entry := compiledOperation{
			operation: operation,
			method:    normalizeMethod(operation.Method),
			path:      path,
			valid:     validRoutePath(path),
		}
		if entry.valid {
			entry.signature = routeSignature(path)
			entry.segments = templateSegments(path)
			entry.params = make([]bool, len(entry.segments))
			entry.ranks = make([]int, len(entry.segments))
			entry.partials = make([]*regexp.Regexp, len(entry.segments))
			for j, segment := range entry.segments {
				switch {
				case paramRe.MatchString(segment):
					entry.params[j] = true
					entry.ranks[j] = 2
					entry.paramCount++
				case placeholderRe.MatchString(segment):
					entry.ranks[j] = 1
					entry.paramCount += len(placeholderRe.FindAllString(segment, -1))
					entry.partials[j] = partialSegmentRe(segment)
				}
			}
		}
		compiled[i] = entry
	}
	return compiled
}

// partialSegmentRe compiles a partial template segment to a
// matcher: literal parts must match exactly, each placeholder
// captures a non-empty run. Captures are checked by the caller
// against dot-segment spellings.
func partialSegmentRe(segment string) *regexp.Regexp {
	var pattern strings.Builder
	pattern.WriteString("^")
	last := 0
	for _, loc := range placeholderRe.FindAllStringIndex(segment, -1) {
		pattern.WriteString(regexp.QuoteMeta(segment[last:loc[0]]))
		pattern.WriteString("(.+)")
		last = loc[1]
	}
	pattern.WriteString(regexp.QuoteMeta(segment[last:]))
	pattern.WriteString("$")
	return regexp.MustCompile(pattern.String())
}

// matches reports whether the compiled template matches the
// concrete segments (method already checked by the caller).
func (c *compiledOperation) matches(concrete []string) bool {
	if !c.valid || len(c.segments) != len(concrete) {
		return false
	}
	for i, want := range c.segments {
		switch {
		case c.params[i]:
		case c.partials[i] != nil:
			captures := c.partials[i].FindStringSubmatch(concrete[i])
			if captures == nil {
				return false
			}
			for _, capture := range captures[1:] {
				if capture == "." || capture == ".." {
					return false
				}
			}
		case want != concrete[i]:
			return false
		}
	}
	return true
}

// betterThan ranks two matching templates: fewer parameters
// first, then a literal segment where the other template has a
// parameter at the first differing position (so /users/{id}
// beats /{resource}/me for /users/me however long the parameter
// name is — path length alone credited the generic template),
// then longer paths, then lexicographic tie-breaks so the
// winner never depends on input order.
func (c *compiledOperation) betterThan(other *compiledOperation) bool {
	if c.paramCount != other.paramCount {
		return c.paramCount < other.paramCount
	}
	for i := 0; i < len(c.ranks) && i < len(other.ranks); i++ {
		if c.ranks[i] != other.ranks[i] {
			// Literal beats partial template beats pure
			// parameter at the first differing segment.
			return c.ranks[i] < other.ranks[i]
		}
	}
	if len(c.path) != len(other.path) {
		return len(c.path) > len(other.path)
	}
	if c.path != other.path {
		return c.path < other.path
	}
	if c.method != other.method {
		return c.method < other.method
	}
	if c.operation.OperationID != other.operation.OperationID {
		return c.operation.OperationID < other.operation.OperationID
	}
	return c.operation.Method < other.operation.Method
}

// bestMatch returns the index of the winning operation for a
// method and concrete segments, or false when none matches.
// candidates, when non-nil, restricts the scan to operation
// indexes already grouped by (method, segment count).
func bestMatch(compiled []compiledOperation, candidates []int, method string, concrete []string) (int, bool) {
	if method == "" {
		return 0, false
	}
	best := -1
	consider := func(i int) {
		entry := &compiled[i]
		if entry.method != method || !entry.matches(concrete) {
			return
		}
		if best < 0 || entry.betterThan(&compiled[best]) {
			best = i
		}
	}
	if candidates != nil {
		for _, i := range candidates {
			consider(i)
		}
	} else {
		for i := range compiled {
			consider(i)
		}
	}
	if best < 0 {
		return 0, false
	}
	return best, true
}

// OperationForURL returns the spec operation a concrete request
// belongs to, or nil when no template matches — traffic the spec
// does not declare (or a spec that has drifted from the app).
// The result is a copy: mutating it cannot rewrite the caller's
// inventory slice.
func OperationForURL(operations []models.Operation, method, rawURL string) *models.Operation {
	concrete, ok := concreteSegments(rawURL)
	if !ok {
		return nil
	}
	index, ok := bestMatch(compileOperations(operations), nil, normalizeMethod(method), concrete)
	if !ok {
		return nil
	}
	operation := operations[index]
	return &operation
}

// CoverageReport returns per-operation coverage for a set of
// recordings: which identities exercised each operation and how
// many exchanges matched it, in spec (path, method) order.
// Operations nobody hit appear with empty CoveredBy and zero
// hits.
func CoverageReport(operations []models.Operation, exchanges []models.Exchange) []models.OperationCoverage {
	compiled := compileOperations(operations)
	// Group candidate operations by (method, segment count) so
	// each exchange only scans templates that could match it.
	groups := make(map[string][]int, len(compiled))
	// Rows describing the same route (renamed parameters,
	// trailing slash, encoded literals) share a signature;
	// traffic exercising that route covers every such row.
	routeGroups := make(map[string][]int, len(compiled))
	for i := range compiled {
		entry := &compiled[i]
		if !entry.valid || entry.method == "" {
			continue
		}
		key := entry.method + "\x00" + strconv.Itoa(len(entry.segments))
		groups[key] = append(groups[key], i)
		routeKey := entry.method + "\x00" + entry.signature
		routeGroups[routeKey] = append(routeGroups[routeKey], i)
	}
	hits := make([]int, len(operations))
	coveredBy := make([]map[string]bool, len(operations))
	for i := range coveredBy {
		coveredBy[i] = make(map[string]bool)
	}
	for _, exchange := range exchanges {
		concrete, ok := concreteSegments(exchange.URL)
		if !ok {
			continue
		}
		method := normalizeMethod(exchange.Method)
		key := method + "\x00" + strconv.Itoa(len(concrete))
		candidates, ok := groups[key]
		if !ok {
			continue
		}
		index, ok := bestMatch(compiled, candidates, method, concrete)
		if !ok {
			continue
		}
		// An empty (or padding/control-only) label is an unknown
		// identity: the hit counts, but no label is invented.
		label := sanitizeLabel(exchange.IdentityLabel)
		winner := &compiled[index]
		for _, i := range routeGroups[winner.method+"\x00"+winner.signature] {
			hits[i]++
			if label != "" {
				coveredBy[i][label] = true
			}
		}
	}
	report := make([]models.OperationCoverage, 0, len(operations))
	for i, operation := range operations {
		labels := make([]string, 0, len(coveredBy[i]))
		for label := range coveredBy[i] {
			labels = append(labels, label)
		}
		sort.Strings(labels)
		report = append(report, models.OperationCoverage{
			Operation: operation,
			CoveredBy: labels,
			Hits:      hits[i],
		})
	}
	return report
}

// UncoveredOperations returns the operations no recorded exchange
// matched — the coverage gaps a spec-driven run should drive next.
func UncoveredOperations(operations []models.Operation, exchanges []models.Exchange) []models.Operation {
	out := []models.Operation{}
	for _, entry := range CoverageReport(operations, exchanges) {
		if entry.Hits == 0 {
			out = append(out, entry.Operation)
		}
	}
	return out
}
