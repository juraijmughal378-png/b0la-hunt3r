package gqllab

// Root-field parsing for the controlled GraphQL lab
// (2026-12-20). The lab previously routed on the first
// root field only, which cannot model the paths real
// GraphQL BOLA hides in: aliases, nodes(ids:) bulk
// lists, literal versus variable IDs, fragment spreads
// (root and nested, with or without type conditions),
// directives, and variable defaults. This is a
// deliberately small GraphQL document reader: it
// tokenises names, strings (with \\uXXXX escapes),
// numbers and punctuation, skips comments, selects the
// operation (by operationName when several are
// present; every operation is validated), expands root
// fragment spreads, and returns root fields with their
// nested selection sets. Anything it cannot parse or
// validate is a BAD_REQUEST — never a guessed route.
// In particular a comment or string mentioning
// deleteDocument can never route to delete, because
// comments are dropped by the tokeniser and strings
// only ever appear as argument values.

import (
	"fmt"
	"reflect"
	"strings"
)

// rootField is one root selection: response key (alias
// when aliased, else the field name), field name, and
// its arguments with variables left as varRef markers
// until argString/argStrings resolve them.
type rootField struct {
	Key        string
	Name       string
	Args       map[string]any
	Directives []gqlDirective
	Selection  []selField
	SpreadName string // root fragment spread, expanded after parse
}

// selField is one nested selection: response key, field
// name, directives, children, or a fragment spread to
// resolve against the document's fragment definitions.
// Selection sets decide what the lab returns: a query
// that does not request body must not receive the
// canary marker in body (manufactured proof in serve
// mode, reviewer finding 2026-12-20).
type selField struct {
	Key        string
	Name       string
	Args       map[string]any
	Directives []gqlDirective
	Children   []selField
	Spread     string
	TypeCond   string // inline fragment type condition
}

// fragmentDef is one fragment definition with its type
// condition: a fragment on User spread inside a
// Document selection must not return Document fields.
type fragmentDef struct {
	TypeName  string
	Selection []selField
	// expandedRoot marks a root fragment already
	// inlined into an operation's fields, so the
	// amplification counters count it through those
	// fields and not again through its definition;
	// an unexpanded (unused) root fragment still
	// counts once as written.
	expandedRoot bool
}

// enumValue is an unquoted GraphQL enum literal. It is
// NOT a string: ownerId: bob must not coerce into the
// string "bob" (second-identifier shape).
type enumValue string

// numberValue is a numeric GraphQL literal. It is NOT
// a string either: body: 42 and query: 42 must refuse
// like their variable shapes (body: $b with 42), while
// id: 1 still coerces under GraphQL ID semantics and
// first: 10 is the Int literal (reviewer finding
// 2026-12-20 wave26).
type numberValue string

// validIntLiteral reports GraphQL Int literal syntax:
// -?(0|[1-9][0-9]*). Floats, exponents and leading
// zeros are not Int/ID-integer literals.
func validIntLiteral(s string) bool {
	if s == "" {
		return false
	}
	digits := strings.TrimPrefix(s, "-")
	if digits == "" || (len(digits) > 1 && digits[0] == '0') {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

// gqlDirective is one @name(if: ...) on a root field.
// Only @skip/@include affect execution; other
// directives are recorded and ignored by the lab
// (a validating server would reject unknown ones —
// the lab models execution, not schema validation).
type gqlDirective struct {
	Name string
	If   any // bool literal or varRef, nil when absent
}

// skipped reports whether @skip/@include suppress
// this field for the supplied variables. A field the
// client conditionally excludes must not execute —
// and must not be judged as defended or leaking.
func (f rootField) skipped(vars map[string]any) bool {
	for _, d := range f.Directives {
		cond, ok := directiveCondition(d, vars)
		if !ok {
			continue
		}
		if d.Name == "skip" && cond {
			return true
		}
		if d.Name == "include" && !cond {
			return true
		}
	}
	return false
}

func directiveCondition(d gqlDirective, vars map[string]any) (bool, bool) {
	v := d.If
	if ref, isRef := v.(varRef); isRef {
		v = vars[ref.name]
	}
	b, ok := v.(bool)
	return b, ok
}

type varRef struct{ name string }

// argString resolves a string argument supplied either
// as a literal or as a $variable.
func (f rootField) argString(name string, vars map[string]any) string {
	s, _ := f.argStringOK(name, vars)
	return s
}

// argStringOK is argString with presence: a $variable
// the envelope never supplied is a validation error on
// a real server, not a lookup of the empty ID — the
// two must not be conflated, or a missing-variable
// refusal could be misread as a defended object.
func (f rootField) argStringOK(name string, vars map[string]any) (string, bool) {
	v, ok := f.Args[name]
	if !ok {
		return "", false
	}
	if ref, isRef := v.(varRef); isRef {
		raw, present := vars[ref.name]
		if !present {
			return "", false
		}
		if s, isStr := raw.(string); isStr {
			return s, true
		}
		// GraphQL ID accepts integers: a JSON number
		// variable, or an Int literal carried through
		// a variable default, coerces to its text.
		if n, isNum := raw.(float64); isNum && n == float64(int64(n)) {
			return fmt.Sprintf("%d", int64(n)), true
		}
		if n, isNum := raw.(numberValue); isNum && validIntLiteral(string(n)) {
			return string(n), true
		}
		return "", false
	}
	if s, isStr := v.(string); isStr {
		return s, true
	}
	if n, isNum := v.(numberValue); isNum && validIntLiteral(string(n)) {
		return string(n), true
	}
	return "", false
}

// missingVariable reports whether any argument of the
// field references a $variable the envelope did not
// supply (directly or inside a literal list/object).
func (f rootField) missingVariable(vars map[string]any, required map[string]bool) bool {
	var walk func(v any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case varRef:
			// Only required (non-null, no default)
			// variables are missing when absent; an
			// omitted optional variable means the
			// argument was not provided. With no
			// variable definitions recorded (anonymous
			// shorthand), every reference is required.
			if required != nil && !required[t.name] {
				return false
			}
			_, present := vars[t.name]
			return !present
		case []any:
			for _, x := range t {
				if walk(x) {
					return true
				}
			}
		case map[string]any:
			for _, x := range t {
				if walk(x) {
					return true
				}
			}
		}
		return false
	}
	for _, v := range f.Args {
		if walk(v) {
			return true
		}
	}
	for _, d := range f.Directives {
		if walk(d.If) {
			return true
		}
	}
	return false
}

// MaxNodesIDs caps one nodes(ids:) call: batching is
// capped, bulk refetch must be too.
const MaxNodesIDs = 50

// argStringsStrict is argStrings with validation:
// non-string elements and oversized lists are errors,
// never silently dropped (dropping shifts positions
// and error-path indices). Numeric IDs coerce the
// same literal or variable (GraphQL ID accepts ints).
func (f rootField) argStringsStrict(name string, vars map[string]any) ([]string, string) {
	v, ok := f.Args[name]
	if !ok {
		return nil, "ids argument required"
	}
	if ref, isRef := v.(varRef); isRef {
		v = vars[ref.name]
	}
	var raw []any
	switch t := v.(type) {
	case []any:
		raw = t
	case []string:
		for _, x := range t {
			raw = append(raw, x)
		}
	case string:
		raw = []any{t}
	case numberValue:
		raw = []any{t}
	default:
		return nil, "ids must be a list"
	}
	if len(raw) > MaxNodesIDs {
		return nil, "too many ids"
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if ref, isRef := x.(varRef); isRef {
			x = vars[ref.name]
		}
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case float64:
			if t != float64(int64(t)) {
				return nil, "ids elements must be strings"
			}
			out = append(out, fmt.Sprintf("%d", int64(t)))
		case numberValue:
			if !validIntLiteral(string(t)) {
				return nil, "ids elements must be strings"
			}
			out = append(out, string(t))
		default:
			return nil, "ids elements must be strings"
		}
	}
	return out, ""
}

// argStrings resolves a list-of-strings argument
// supplied as a literal list, a $variable holding a
// list, or a single string (GraphQL coerces a lone
// value to a one-element list).
func (f rootField) argStrings(name string, vars map[string]any) []string {
	v, ok := f.Args[name]
	if !ok {
		return nil
	}
	if ref, isRef := v.(varRef); isRef {
		v = vars[ref.name]
	}
	switch t := v.(type) {
	case string:
		return []string{t}
	case numberValue:
		if validIntLiteral(string(t)) {
			return []string{string(t)}
		}
		return nil
	case []string:
		return append([]string(nil), t...)
	case []any:
		// Literal list: elements may be $variables —
		// gqlpaths renders nodes(ids: [$id]), and a real
		// server resolves the variable inside the list.
		// Dropping it would judge an empty bulk read as
		// defended.
		out := make([]string, 0, len(t))
		for _, x := range t {
			if ref, isRef := x.(varRef); isRef {
				x = vars[ref.name]
			}
			if s, ok := x.(string); ok {
				out = append(out, s)
			} else if n, ok := x.(numberValue); ok && validIntLiteral(string(n)) {
				out = append(out, string(n))
			}
		}
		return out
	}
	return nil
}

type gqlToken struct {
	kind string // name, string, number, punct, spread
	text string
}

func tokeniseGraphQL(doc string) ([]gqlToken, error) {
	var toks []gqlToken
	doc = strings.TrimPrefix(doc, "\ufeff") // BOM
	i := 0
	for i < len(doc) {
		c := doc[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(doc) && doc[i] != '\n' && doc[i] != '\r' {
				i++
			}
		case c == '"':
			if strings.HasPrefix(doc[i:], `"""`) {
				end := blockStringEnd(doc[i+3:])
				if end < 0 {
					return nil, fmt.Errorf("gqllab: unterminated block string")
				}
				// Block strings carry dedent semantics:
				// an indented block-string ID is the ID,
				// not whitespace around it (2026-12-26).
				toks = append(toks, gqlToken{"string",
					blockStringValue(doc[i+3 : i+3+end])})
				i += 3 + end + 3
				continue
			}
			j := i + 1
			var sb strings.Builder
			for j < len(doc) && doc[j] != '"' && doc[j] != '\n' {
				if doc[j] == '\\' && j+1 < len(doc) {
					j++
					switch doc[j] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					case 'b':
						sb.WriteByte('\b')
					case 'f':
						sb.WriteByte('\f')
					case '"', '\\', '/':
						sb.WriteByte(doc[j])
					case 'u':
						if j+4 >= len(doc) {
							return nil, fmt.Errorf("gqllab: bad unicode escape")
						}
						var code int
						for _, h := range doc[j+1 : j+5] {
							code <<= 4
							switch {
							case h >= '0' && h <= '9':
								code += int(h - '0')
							case h >= 'a' && h <= 'f':
								code += int(h-'a') + 10
							case h >= 'A' && h <= 'F':
								code += int(h-'A') + 10
							default:
								return nil, fmt.Errorf("gqllab: bad unicode escape")
							}
						}
						j += 4
						// Surrogate pair: \uD83D\uDE00
						if code >= 0xD800 && code <= 0xDBFF && j+6 < len(doc) && doc[j+1] == '\\' && doc[j+2] == 'u' {
							lo := 0
							valid := true
							for _, h := range doc[j+3 : j+7] {
								lo <<= 4
								switch {
								case h >= '0' && h <= '9':
									lo += int(h - '0')
								case h >= 'a' && h <= 'f':
									lo += int(h-'a') + 10
								case h >= 'A' && h <= 'F':
									lo += int(h-'A') + 10
								default:
									valid = false
								}
							}
							if valid && lo >= 0xDC00 && lo <= 0xDFFF {
								code = 0x10000 + (code-0xD800)<<10 + (lo - 0xDC00)
								j += 6
							}
						}
						sb.WriteRune(rune(code))
					default:
						return nil, fmt.Errorf("gqllab: invalid string escape")
					}
					j++
					continue
				}
				sb.WriteByte(doc[j])
				j++
			}
			if j >= len(doc) || doc[j] != '"' {
				return nil, fmt.Errorf("gqllab: unterminated string")
			}
			toks = append(toks, gqlToken{"string", sb.String()})
			i = j + 1
		case strings.HasPrefix(doc[i:], "..."):
			toks = append(toks, gqlToken{"spread", "..."})
			i += 3
		case isNameStart(c):
			j := i
			for j < len(doc) && isNameChar(doc[j]) {
				j++
			}
			toks = append(toks, gqlToken{"name", doc[i:j]})
			i = j
		case c == '-' || (c >= '0' && c <= '9'):
			j := i
			for j < len(doc) && (isNameChar(doc[j]) || doc[j] == '.' || doc[j] == '+' || doc[j] == '-') {
				j++
			}
			toks = append(toks, gqlToken{"number", doc[i:j]})
			i = j
		case strings.ContainsRune("{}()[]:$@!=|&", rune(c)):
			toks = append(toks, gqlToken{"punct", string(c)})
			i++
		default:
			return nil, fmt.Errorf("gqllab: unexpected character in document")
		}
	}
	return toks, nil
}

// MaxDocumentDepth caps recursive-descent nesting
// (selection sets, inline fragments, list/object
// values, list types) and fragment-spread chains.
// The 64 KiB body cap alone allows ~16k nested
// inline fragments or ~30k nested lists: recursion
// depth, directive-slice copying on root inline
// propagation (quadratic in depth) and seen-map
// copying on spread chains all scale with it, long
// before the node/directive caps are consulted.
// The lab schema's deepest legitimate selection is
// single digits; 64 is generous headroom, not a
// modelling constraint.
const MaxDocumentDepth = 64

type gqlParser struct {
	toks      []gqlToken
	pos       int
	depth     int
	fragments map[string]fragmentDef
}

// enter/leave bracket one recursive-descent level.
func (p *gqlParser) enter() error {
	p.depth++
	if p.depth > MaxDocumentDepth {
		return fmt.Errorf("gqllab: document too deep")
	}
	return nil
}

func (p *gqlParser) leave() { p.depth-- }

func (p *gqlParser) peek() (gqlToken, bool) {
	if p.pos < len(p.toks) {
		return p.toks[p.pos], true
	}
	return gqlToken{}, false
}

func (p *gqlParser) next() (gqlToken, bool) {
	t, ok := p.peek()
	if ok {
		p.pos++
	}
	return t, ok
}

func (p *gqlParser) expectPunct(s string) error {
	t, ok := p.next()
	if !ok || t.kind != "punct" || t.text != s {
		return fmt.Errorf("gqllab: expected %q in document", s)
	}
	return nil
}

// parseDirectives reads @name(args) sequences,
// keeping the if: argument of @skip/@include.
func (p *gqlParser) parseDirectives() ([]gqlDirective, error) {
	var out []gqlDirective
	for {
		t, ok := p.peek()
		if !ok || t.kind != "punct" || t.text != "@" {
			return out, nil
		}
		p.next()
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return nil, fmt.Errorf("gqllab: directive without a name")
		}
		d := gqlDirective{Name: name.text}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "(" {
			args, err := p.parseArgs()
			if err != nil {
				return nil, err
			}
			// @skip/@include take exactly if: — an
			// extra or renamed argument is a validation
			// error, not silently dropped.
			if name.text == "skip" || name.text == "include" {
				if len(args) != 1 {
					return nil, fmt.Errorf("gqllab: directive takes exactly the if argument")
				}
				if _, ok := args["if"]; !ok {
					return nil, fmt.Errorf("gqllab: directive takes exactly the if argument")
				}
			}
			d.If = args["if"]
		}
		out = append(out, d)
	}
}

func (p *gqlParser) skipDirectives() error {
	_, err := p.parseDirectives()
	return err
}

// parseValue parses one argument value: $variable,
// string, number, enum/bool/null name, list, or object.
func (p *gqlParser) parseValue() (any, error) {
	t, ok := p.next()
	if !ok {
		return nil, fmt.Errorf("gqllab: missing argument value")
	}
	switch {
	case t.kind == "punct" && t.text == "$":
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return nil, fmt.Errorf("gqllab: variable without a name")
		}
		return varRef{name.text}, nil
	case t.kind == "string":
		return t.text, nil
	case t.kind == "number":
		return numberValue(t.text), nil
	case t.kind == "name":
		switch t.text {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "null":
			return nil, nil
		}
		return enumValue(t.text), nil
	case t.kind == "punct" && t.text == "[":
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		var out []any
		for {
			if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.text == "]" {
				p.next()
				return out, nil
			}
			v, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
	case t.kind == "punct" && t.text == "{":
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		out := map[string]any{}
		for {
			if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.text == "}" {
				p.next()
				return out, nil
			}
			key, ok := p.next()
			if !ok || key.kind != "name" {
				return nil, fmt.Errorf("gqllab: object key must be a name")
			}
			if err := p.expectPunct(":"); err != nil {
				return nil, err
			}
			if _, dup := out[key.text]; dup {
				return nil, fmt.Errorf("gqllab: duplicate input object key")
			}
			v, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			out[key.text] = v
		}
	}
	return nil, fmt.Errorf("gqllab: unsupported argument value")
}

// parseArgs parses (name: value, ...) — the opener is
// the next token.
func (p *gqlParser) parseArgs() (map[string]any, error) {
	if err := p.expectPunct("("); err != nil {
		return nil, err
	}
	args := map[string]any{}
	for {
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == ")" {
			if len(args) == 0 {
				return nil, fmt.Errorf("gqllab: empty argument list")
			}
			p.next()
			return args, nil
		}
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return nil, fmt.Errorf("gqllab: argument name expected")
		}
		if err := p.expectPunct(":"); err != nil {
			return nil, err
		}
		if _, dup := args[name.text]; dup {
			return nil, fmt.Errorf("gqllab: duplicate argument")
		}
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		args[name.text] = v
	}
}

// blockStringEnd finds the closing triple quote,
// honouring the \""" escape.
func blockStringEnd(s string) int {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '\\' && strings.HasPrefix(s[i:], `\"""`) {
			i += 3
			continue
		}
		if strings.HasPrefix(s[i:], `"""`) {
			return i
		}
	}
	return -1
}

// blockStringValue applies GraphQL block-string
// semantics: common indentation removed, leading and
// trailing blank lines dropped, \""" unescaped.
func blockStringValue(inner string) string {
	inner = strings.ReplaceAll(inner, `\"""`, `"""`)
	lines := strings.Split(strings.ReplaceAll(inner, "\r\n", "\n"), "\n")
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

// mergeSelFields applies GraphQL field merging to one
// selection set: identical fields (same response key,
// field, arguments and directives) merge their child
// selections; conflicting duplicates stay, for
// validation to refuse whole (2026-12-26).
func mergeSelFields(in []selField) []selField {
	var out []selField
	for _, f := range in {
		merged := false
		if f.Spread == "" && f.TypeCond == "" && f.Name != "" {
			for i := range out {
				o := &out[i]
				if o.Key == f.Key && o.Name == f.Name &&
					o.Spread == "" && o.TypeCond == "" &&
					reflect.DeepEqual(o.Args, f.Args) &&
					reflect.DeepEqual(o.Directives, f.Directives) {
					o.Children = mergeSelFields(
						append(o.Children, f.Children...))
					merged = true
					break
				}
			}
		}
		if !merged {
			out = append(out, f)
		}
	}
	return out
}

// mergeRootFields is mergeSelFields at the root:
// node(id:) { id } node(id:) { body } is one field
// with the union selection on a real server.
func mergeRootFields(in []rootField) []rootField {
	var out []rootField
	for _, f := range in {
		merged := false
		if f.SpreadName == "" {
			for i := range out {
				o := &out[i]
				if o.Key == f.Key && o.Name == f.Name &&
					o.SpreadName == "" &&
					reflect.DeepEqual(o.Args, f.Args) &&
					reflect.DeepEqual(o.Directives, f.Directives) {
					o.Selection = mergeSelFields(
						append(o.Selection, f.Selection...))
					merged = true
					break
				}
			}
		}
		if !merged {
			out = append(out, f)
		}
	}
	return out
}

// parseNestedSelection parses a nested selection set
// into selFields (aliases, directives, fragment
// spreads and inline fragments recorded).
func (p *gqlParser) parseNestedSelection() ([]selField, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	if err := p.expectPunct("{"); err != nil {
		return nil, err
	}
	var out []selField
	for {
		t, ok := p.peek()
		if !ok {
			return nil, fmt.Errorf("gqllab: unterminated selection set")
		}
		if t.kind == "punct" && t.text == "}" {
			p.next()
			return mergeSelFields(out), nil
		}
		if t.kind == "spread" {
			p.next()
			// Inline fragment without a type
			// condition: ... { } or ... @dir { }.
			if nt, ok := p.peek(); ok && ((nt.kind == "punct" && nt.text == "{") || (nt.kind == "punct" && nt.text == "@")) {
				directives, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				inner, err := p.parseNestedSelection()
				if err != nil {
					return nil, err
				}
				out = append(out, selField{Directives: directives, Children: inner})
				continue
			}
			name, ok := p.next()
			if !ok || name.kind != "name" {
				return nil, fmt.Errorf("gqllab: fragment spread without a name")
			}
			if name.text == "on" {
				typ, ok := p.next()
				if !ok || typ.kind != "name" {
					return nil, fmt.Errorf("gqllab: inline fragment without a type")
				}
				directives, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				inner, err := p.parseNestedSelection()
				if err != nil {
					return nil, err
				}
				out = append(out, selField{TypeCond: typ.text,
					Directives: directives, Children: inner})
				continue
			}
			directives, err := p.parseDirectives()
			if err != nil {
				return nil, err
			}
			out = append(out, selField{Spread: name.text, Directives: directives})
			continue
		}
		first, ok := p.next()
		if !ok || first.kind != "name" {
			return nil, fmt.Errorf("gqllab: field name expected")
		}
		f := selField{Key: first.text, Name: first.text}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == ":" {
			p.next()
			second, ok := p.next()
			if !ok || second.kind != "name" {
				return nil, fmt.Errorf("gqllab: alias without a field name")
			}
			f.Name = second.text
		}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "(" {
			args, err := p.parseArgs()
			if err != nil {
				return nil, err
			}
			f.Args = args
		}
		directives, err := p.parseDirectives()
		if err != nil {
			return nil, err
		}
		f.Directives = directives
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "{" {
			children, err := p.parseNestedSelection()
			if err != nil {
				return nil, err
			}
			f.Children = children
		}
		out = append(out, f)
	}
}

// parseSelectionSet parses the root selection set; the
// opening brace is the next token. Fragment spreads at
// the root are refused (silently ignoring one could
// hide a field), inline fragments at the root are
// entered with their directives applied to the inner
// fields. opType is query|mutation for inline-fragment
// type-condition validation.
func (p *gqlParser) parseSelectionSet(opType string) ([]rootField, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	if err := p.expectPunct("{"); err != nil {
		return nil, err
	}
	var fields []rootField
	for {
		t, ok := p.peek()
		if !ok {
			return nil, fmt.Errorf("gqllab: unterminated selection set")
		}
		if t.kind == "punct" && t.text == "}" {
			p.next()
			return fields, nil
		}
		if t.kind == "spread" {
			p.next()
			// Inline fragment without a type
			// condition: ... { } or ... @dir { }.
			if nt, ok := p.peek(); ok && ((nt.kind == "punct" && nt.text == "{") || (nt.kind == "punct" && nt.text == "@")) {
				directives, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				inner, err := p.parseSelectionSet(opType)
				if err != nil {
					return nil, err
				}
				for i := range inner {
					inner[i].Directives = append(append([]gqlDirective(nil), directives...), inner[i].Directives...)
				}
				fields = append(fields, inner...)
				continue
			}
			name, ok := p.next()
			if !ok || name.kind != "name" {
				return nil, fmt.Errorf("gqllab: fragment spread without a name")
			}
			if name.text != "on" {
				// Root fragment spread: record and
				// expand after all definitions parse
				// (fragments usually follow the op).
				directives, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				fields = append(fields, rootField{SpreadName: name.text, Directives: directives})
				continue
			}
			typ, ok := p.next()
			if !ok || typ.kind != "name" {
				return nil, fmt.Errorf("gqllab: inline fragment without a type")
			}
			// Root inline fragment type must be the
			// operation root type; ... on Mutation
			// inside a query is a validation error,
			// not an execution path.
			want := "Query"
			if opType == "mutation" {
				want = "Mutation"
			}
			if typ.text != want {
				return nil, fmt.Errorf("gqllab: inline fragment type does not match operation root")
			}
			directives, err := p.parseDirectives()
			if err != nil {
				return nil, err
			}
			inner, err := p.parseSelectionSet(opType)
			if err != nil {
				return nil, err
			}
			for i := range inner {
				inner[i].Directives = append(append([]gqlDirective(nil), directives...), inner[i].Directives...)
			}
			fields = append(fields, inner...)
			continue
		}
		first, ok := p.next()
		if !ok || first.kind != "name" {
			return nil, fmt.Errorf("gqllab: field name expected")
		}
		f := rootField{Key: first.text, Name: first.text, Args: map[string]any{}}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == ":" {
			p.next()
			second, ok := p.next()
			if !ok || second.kind != "name" {
				return nil, fmt.Errorf("gqllab: alias without a field name")
			}
			f.Name = second.text
		}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "(" {
			args, err := p.parseArgs()
			if err != nil {
				return nil, err
			}
			f.Args = args
		}
		directives, err := p.parseDirectives()
		if err != nil {
			return nil, err
		}
		f.Directives = directives
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "{" {
			selection, err := p.parseNestedSelection()
			if err != nil {
				return nil, err
			}
			f.Selection = selection
		}
		fields = append(fields, f)
	}
}

type gqlOperation struct {
	name     string
	opType   string // query | mutation | subscription
	fields   []rootField
	defaults map[string]any
	required map[string]bool
	defined  map[string]bool
	// varTypes records each declared variable's base
	// type ("Boolean", "String", "[]Boolean" for a
	// list) so Boolean positions — @skip/@include
	// conditions, includeDeprecated — can refuse a
	// variable declared with another type even when
	// the envelope supplies a JSON boolean (wave15A).
	varTypes map[string]string
}

// parseVariableDefinitions reads ($id: ID! = "x",
// $ids: [ID!] = [...]) capturing default values: a
// variable with a default is not missing when the
// envelope omits it, and the default is the value a
// real server executes with.
func (p *gqlParser) parseVariableDefinitions() (map[string]any, map[string]bool, map[string]bool, map[string]string, error) {
	if err := p.expectPunct("("); err != nil {
		return nil, nil, nil, nil, err
	}
	defaults := map[string]any{}
	required := map[string]bool{}
	defined := map[string]bool{}
	varTypes := map[string]string{}
	for {
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == ")" {
			if len(defined) == 0 {
				return nil, nil, nil, nil, fmt.Errorf("gqllab: empty variable definitions")
			}
			p.next()
			return defaults, required, defined, varTypes, nil
		}
		if err := p.expectPunct("$"); err != nil {
			return nil, nil, nil, nil, err
		}
		name, ok := p.next()
		if !ok || name.kind != "name" {
			return nil, nil, nil, nil, fmt.Errorf("gqllab: variable name expected")
		}
		if defined[name.text] {
			return nil, nil, nil, nil, fmt.Errorf("gqllab: duplicate variable definition")
		}
		defined[name.text] = true
		if err := p.expectPunct(":"); err != nil {
			return nil, nil, nil, nil, err
		}
		base, isList, nonNull, err := p.skipType()
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if isList {
			varTypes[name.text] = "[]" + base
		} else {
			varTypes[name.text] = base
		}
		if nonNull {
			required[name.text] = true
		}
		if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "=" {
			p.next()
			v, err := p.parseValue()
			if err != nil {
				return nil, nil, nil, nil, err
			}
			// A Boolean variable with a non-boolean
			// (or non-constant) default is invalid
			// even when the envelope later supplies a
			// boolean; null stays valid for a nullable
			// Boolean and is judged at the use site.
			if varTypes[name.text] == "Boolean" && v != nil {
				if _, isBool := v.(bool); !isBool {
					return nil, nil, nil, nil, fmt.Errorf("gqllab: boolean variable type mismatch")
				}
			}
			defaults[name.text] = v
			delete(required, name.text)
		}
		if directives, err := p.parseDirectives(); err != nil {
			return nil, nil, nil, nil, err
		} else if len(directives) > 0 {
			return nil, nil, nil, nil, fmt.Errorf("gqllab: directives on variable definitions are not modelled")
		}
	}
}

// skipType skips a GraphQL type: Name, [Type], with
// optional ! at each level. Reports the base type
// name, whether it is a list, and whether the
// outermost type is non-null (required variable).
func (p *gqlParser) skipType() (string, bool, bool, error) {
	if err := p.enter(); err != nil {
		return "", false, false, err
	}
	defer p.leave()
	t, ok := p.next()
	if !ok {
		return "", false, false, fmt.Errorf("gqllab: type expected")
	}
	base, isList := "", false
	switch {
	case t.kind == "name":
		base = t.text
	case t.kind == "punct" && t.text == "[":
		inner, _, _, err := p.skipType()
		if err != nil {
			return "", false, false, err
		}
		if err := p.expectPunct("]"); err != nil {
			return "", false, false, err
		}
		base, isList = inner, true
	default:
		return "", false, false, fmt.Errorf("gqllab: type expected")
	}
	if t, ok := p.peek(); ok && t.kind == "punct" && t.text == "!" {
		p.next()
		return base, isList, true, nil
	}
	return base, isList, false, nil
}

// parseRootFields returns the root fields of the
// selected operation. Fragment definitions are skipped
// (their fields are below the root by construction in
// this lab). With several operations and no
// operationName the document is ambiguous and refused,
// matching GraphQL-over-HTTP behaviour.
func parseRootFields(doc, operationName string) (string, []rootField, map[string]any, map[string]bool, map[string]bool, map[string]fragmentDef, error) {
	toks, err := tokeniseGraphQL(doc)
	if err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	p := &gqlParser{toks: toks, fragments: map[string]fragmentDef{}}
	var ops []gqlOperation
	for p.pos < len(p.toks) {
		t, _ := p.peek()
		switch {
		case t.kind == "punct" && t.text == "{":
			fields, err := p.parseSelectionSet("query")
			if err != nil {
				return "", nil, nil, nil, nil, nil, err
			}
			ops = append(ops, gqlOperation{opType: "query", fields: fields})
		case t.kind == "name" && (t.text == "query" || t.text == "mutation" || t.text == "subscription"):
			p.next()
			op := gqlOperation{opType: t.text}
			if nt, ok := p.peek(); ok && nt.kind == "name" {
				op.name = nt.text
				p.next()
			}
			if nt, ok := p.peek(); ok && nt.kind == "punct" && nt.text == "(" {
				defaults, required, defined, varTypes, err := p.parseVariableDefinitions()
				if err != nil {
					return "", nil, nil, nil, nil, nil, err
				}
				op.defaults = defaults
				op.required = required
				op.defined = defined
				op.varTypes = varTypes
			}
			if directives, err := p.parseDirectives(); err != nil {
				return "", nil, nil, nil, nil, nil, err
			} else if len(directives) > 0 {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: directives on operations are not modelled")
			}
			fields, err := p.parseSelectionSet(op.opType)
			if err != nil {
				return "", nil, nil, nil, nil, nil, err
			}
			op.fields = fields
			ops = append(ops, op)
		case t.kind == "name" && t.text == "fragment":
			p.next()
			// fragment Name on Type @directives { ... }
			var fragName, fragType string
			for i := 0; i < 3; i++ {
				name, ok := p.next()
				if !ok || name.kind != "name" {
					return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: malformed fragment definition")
				}
				if i == 0 {
					fragName = name.text
				}
				if i == 1 && name.text != "on" {
					return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: malformed fragment definition")
				}
				if i == 2 {
					fragType = name.text
				}
			}
			if fragName == "on" {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: fragment name must not be on")
			}
			if directives, err := p.parseDirectives(); err != nil {
				return "", nil, nil, nil, nil, nil, err
			} else if len(directives) > 0 {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: directives on fragment definitions are not modelled")
			}
			selection, err := p.parseNestedSelection()
			if err != nil {
				return "", nil, nil, nil, nil, nil, err
			}
			if _, dup := p.fragments[fragName]; dup {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: duplicate fragment definition")
			}
			p.fragments[fragName] = fragmentDef{TypeName: fragType, Selection: selection}
		default:
			return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: unsupported definition in document")
		}
	}
	if len(ops) == 0 {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: no operation in document")
	}
	// Every operation is validated, not only the
	// selected one, and duplicate operation names are
	// refused: an unselected bogus operation must not
	// ride along with an executing delete.
	knownRoot := map[string]bool{
		"document": true, "node": true, "nodes": true,
		"viewer": true, "documentsConnection": true,
		"searchDocuments": true,
		"deleteDocument":  true, "updateDocument": true,
		"__typename": true, "__schema": true, "__type": true,
	}
	// Expand root fragment spreads now that every
	// definition is parsed. Fragment type must match
	// the operation root; cycles refused. The
	// expansion budget is shared across every
	// operation in the document: resetting it per
	// operation let thousands of unselected
	// operations each re-expand the same root
	// fragment, multiplying parser work far past
	// the cap from one 64 KiB document (lane C).
	expansionBudget := new(int)
	for i := range ops {
		expanded, err := expandRootSpreadsBudget(ops[i].fields, ops[i].opType, p.fragments, map[string]bool{}, expansionBudget)
		if err != nil {
			return "", nil, nil, nil, nil, nil, err
		}
		ops[i].fields = mergeRootFields(expanded)
	}
	// Fragment definitions are validated even when
	// unused: an unknown type condition, or a root
	// fragment naming a bogus/mismatched root field,
	// must not ride along unexamined.
	for _, def := range p.fragments {
		switch def.TypeName {
		case "Query", "Mutation":
			wantMutation := def.TypeName == "Mutation"
			var walkRoot func(sel []selField) error
			walkRoot = func(sel []selField) error {
				for _, sf := range sel {
					if sf.Spread != "" {
						continue // checked as its own definition
					}
					if sf.TypeCond != "" || sf.Name == "" {
						if err := walkRoot(sf.Children); err != nil {
							return err
						}
						continue
					}
					if !knownRoot[sf.Name] {
						return fmt.Errorf("%s", unknownFieldMessage(sf.Name, knownRoot))
					}
					isMutation := sf.Name == "deleteDocument" || sf.Name == "updateDocument"
					if sf.Name != "__typename" && isMutation != wantMutation {
						return fmt.Errorf("gqllab: root fragment field does not match fragment type")
					}
				}
				return nil
			}
			if err := walkRoot(def.Selection); err != nil {
				return "", nil, nil, nil, nil, nil, err
			}
		default:
			if _, known := typeFields[canonicalTypeName(def.TypeName)]; !known {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: unknown fragment type")
			}
		}
	}
	// Directives are validated document-wide, like
	// field names and operation types above: an
	// unknown directive or an ill-typed @skip/@include
	// condition in an unused root fragment or an
	// unselected operation must not ride along
	// unexamined while the selected operation runs.
	// (Variable conditions are shape-checked here;
	// their supplied boolean value is judged for the
	// selected operation at execution.)
	if err := validateDocumentDirectives(ops, p.fragments); err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	if err := validateBooleanVariableTypes(ops, p.fragments); err != nil {
		return "", nil, nil, nil, nil, nil, err
	}
	seenOps := map[string]bool{}
	for _, op := range ops {
		if op.name == "" && len(ops) > 1 {
			// Anonymous operations must be alone in
			// the document, operationName or not.
			return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: anonymous operation must be alone")
		}
		if op.name != "" {
			if seenOps[op.name] {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: duplicate operation name")
			}
			seenOps[op.name] = true
		}
		seenKeys := map[string]string{}
		for _, f := range op.fields {
			if !knownRoot[f.Name] {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("%s", unknownFieldMessage(f.Name, knownRoot))
			}
			// Identical fields merge, as in nested
			// selections: same response key, field and
			// arguments written twice under different
			// @skip/@include directives is one merged
			// field, not a duplicate (2026-12-28 second
			// pass). A conflicting reuse of the key
			// refuses whole.
			sig := f.Name + "\x00" + fmt.Sprintf("%#v", f.Args)
			if prev, dup := seenKeys[f.Key]; dup && prev != sig {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: duplicate response key")
			}
			seenKeys[f.Key] = sig
			// Operation type must match its fields in
			// EVERY operation: a delete inside an
			// unselected query/subscription, or a
			// query field inside an unselected
			// mutation, refuses the whole document.
			isMutation := f.Name == "deleteDocument" || f.Name == "updateDocument"
			if isMutation && op.opType != "mutation" {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: mutation field in non-mutation operation")
			}
			if !isMutation && f.Name != "__typename" && op.opType != "query" {
				return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: query field in non-query operation")
			}
		}
	}
	if operationName != "" {
		for _, op := range ops {
			if op.name == operationName {
				return op.opType, op.fields, op.defaults, op.required, op.defined, p.fragments, nil
			}
		}
		return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: operationName not found")
	}
	if len(ops) > 1 {
		return "", nil, nil, nil, nil, nil, fmt.Errorf("gqllab: operationName required with several operations")
	}
	return ops[0].opType, ops[0].fields, ops[0].defaults, ops[0].required, ops[0].defined, p.fragments, nil
}

// validateDocumentDirectives checks every directive
// written in the document — all operations (selected
// or not) and all fragment definitions (used or not,
// root fragments included): only @skip/@include, each
// with an if: condition that is a boolean literal or
// a $variable. Spreads are not followed here; the
// definition they name is checked once in the
// fragment pass, so the walk stays linear in the
// written document.
func validateDocumentDirectives(ops []gqlOperation, fragments map[string]fragmentDef) error {
	check := func(dirs []gqlDirective) error {
		for _, d := range dirs {
			if d.Name != "skip" && d.Name != "include" {
				return fmt.Errorf("gqllab: unknown directive")
			}
			switch d.If.(type) {
			case bool, varRef:
			default:
				return fmt.Errorf("gqllab: directive condition must be a boolean")
			}
		}
		return nil
	}
	var walkSel func(sel []selField) error
	walkSel = func(sel []selField) error {
		for _, f := range sel {
			if err := check(f.Directives); err != nil {
				return err
			}
			if err := walkSel(f.Children); err != nil {
				return err
			}
		}
		return nil
	}
	for _, op := range ops {
		for _, f := range op.fields {
			if err := check(f.Directives); err != nil {
				return err
			}
			if err := walkSel(f.Selection); err != nil {
				return err
			}
		}
	}
	for _, def := range fragments {
		if err := walkSel(def.Selection); err != nil {
			return err
		}
	}
	return nil
}

// validateBooleanVariableTypes refuses a variable
// used in a Boolean position — a @skip/@include
// condition or fields/enumValues(includeDeprecated:) —
// when the operation declares it with any other type
// (String, Int, [Boolean], ...), even if the envelope
// supplies a JSON boolean: a validating server checks
// the declaration, not just the supplied value
// (wave15A). Undeclared variables are left to the
// undefined-variable judgement for the selected
// operation; only fragments an operation actually
// spreads are judged against its declarations.
func validateBooleanVariableTypes(ops []gqlOperation, fragments map[string]fragmentDef) error {
	// One walk budget for the whole document, like
	// root-spread expansion: per-operation budgets
	// let many unselected operations each re-walk a
	// fragment diamond to the cap (lane C). Past the
	// budget the document is refused, never waved
	// through — an exhausted budget must not let a
	// later operation's ill-typed condition ride
	// along unexamined.
	budget := 0
	for _, op := range ops {
		check := func(v any) error {
			ref, isRef := v.(varRef)
			if !isRef {
				return nil
			}
			if declared, ok := op.varTypes[ref.name]; ok && declared != "Boolean" {
				return fmt.Errorf("gqllab: boolean variable type mismatch")
			}
			return nil
		}
		checkDirs := func(dirs []gqlDirective) error {
			for _, d := range dirs {
				if err := check(d.If); err != nil {
					return err
				}
			}
			return nil
		}
		var walkSel func(sel []selField, seen map[string]bool) error
		walkSel = func(sel []selField, seen map[string]bool) error {
			for _, f := range sel {
				budget++
				if budget > maxSelectionNodes {
					return fmt.Errorf("gqllab: selection too complex")
				}
				if err := checkDirs(f.Directives); err != nil {
					return err
				}
				if raw, ok := f.Args["includeDeprecated"]; ok {
					if err := check(raw); err != nil {
						return err
					}
				}
				if f.Spread != "" && !seen[f.Spread] && len(seen) < MaxDocumentDepth {
					next := map[string]bool{}
					for k := range seen {
						next[k] = true
					}
					next[f.Spread] = true
					if err := walkSel(fragments[f.Spread].Selection, next); err != nil {
						return err
					}
				}
				if err := walkSel(f.Children, seen); err != nil {
					return err
				}
			}
			return nil
		}
		for _, f := range op.fields {
			if err := checkDirs(f.Directives); err != nil {
				return err
			}
			if err := walkSel(f.Selection, map[string]bool{}); err != nil {
				return err
			}
		}
	}
	return nil
}

// expandRootSpreads inlines root fragment spreads
// (query { ...Q } fragment Q on Query { node {...} }).
func expandRootSpreadsBudget(fields []rootField, opType string, fragments map[string]fragmentDef, seen map[string]bool, budget *int) ([]rootField, error) {
	want := "Query"
	if opType == "mutation" {
		want = "Mutation"
	}
	var out []rootField
	for _, f := range fields {
		*budget++
		if *budget > 5000 {
			return nil, fmt.Errorf("gqllab: selection too complex")
		}
		if f.SpreadName == "" {
			out = append(out, f)
			continue
		}
		if seen[f.SpreadName] {
			return nil, fmt.Errorf("gqllab: fragment cycle at root")
		}
		if len(seen) >= MaxDocumentDepth {
			// Spread chains recurse and copy the
			// propagated directive slice per level;
			// the node budget alone permits a
			// ~1000-deep chain from one document.
			return nil, fmt.Errorf("gqllab: selection too complex")
		}
		def, ok := fragments[f.SpreadName]
		if !ok {
			return nil, fmt.Errorf("gqllab: unknown fragment spread")
		}
		if def.TypeName != want {
			return nil, fmt.Errorf("gqllab: root fragment type does not match operation root")
		}
		def.expandedRoot = true
		fragments[f.SpreadName] = def
		seen[f.SpreadName] = true
		inner, err := rootFragmentInner(def.Selection, want, f.Directives)
		if err != nil {
			return nil, err
		}
		expanded, err := expandRootSpreadsBudget(inner, opType, fragments, seen, budget)
		if err != nil {
			return nil, err
		}
		delete(seen, f.SpreadName)
		out = append(out, expanded...)
	}
	return out, nil
}

// rootFragmentInner flattens one root fragment's
// selection into root fields, recursing through
// inline fragments at any depth: ... { ... { node } }
// inside a root fragment is ordinary GraphQL, and
// flattening only one inline level refused it (or,
// worse, could have dropped the inner field and
// judged the read defended). Directives from every
// enclosing spread/inline level propagate, and an
// inline type condition must match the root at
// every level. Recursion depth is bounded by the
// parser's document-depth cap.
func rootFragmentInner(sel []selField, want string, parentDirs []gqlDirective) ([]rootField, error) {
	var out []rootField
	for _, sf := range sel {
		if sf.Spread != "" {
			out = append(out, rootField{SpreadName: sf.Spread,
				Directives: append(append([]gqlDirective(nil), parentDirs...), sf.Directives...)})
			continue
		}
		if sf.TypeCond != "" || sf.Name == "" {
			if sf.TypeCond != "" && sf.TypeCond != want {
				return nil, fmt.Errorf("gqllab: root inline fragment type does not match operation root")
			}
			inner, err := rootFragmentInner(sf.Children, want,
				append(append([]gqlDirective(nil), parentDirs...), sf.Directives...))
			if err != nil {
				return nil, err
			}
			out = append(out, inner...)
			continue
		}
		out = append(out, selToRoot(sf, parentDirs))
	}
	return out, nil
}

// coalesceRootFields merges duplicate root occurrences
// that differ only by directives (same response key,
// field and arguments — conflicting duplicates were
// refused in validation) once variable values are
// known: the field executes once, with the union of
// the selections of the occurrences that are not
// directive-skipped. A skipped occurrence contributes
// nothing, so its selection is never unioned in; when
// every occurrence is skipped the first stands and the
// execution loop suppresses it as before. Occurrences
// with identical directives already merged at parse
// time (mergeRootFields).
func coalesceRootFields(fields []rootField, vars map[string]any) []rootField {
	var out []rootField
	index := map[string]int{}
	for _, f := range fields {
		i, dup := index[f.Key]
		if !dup {
			index[f.Key] = len(out)
			out = append(out, f)
			continue
		}
		switch {
		case out[i].skipped(vars) && !f.skipped(vars):
			out[i] = f
		case !out[i].skipped(vars) && !f.skipped(vars):
			// Merge, not just append: identical child
			// fields union their selections, so a
			// conflict one level down (documents{x:id}
			// vs documents{x:body}) is one selection
			// set validation can refuse (2026-12-29).
			out[i].Selection = mergeSelFields(append(
				append([]selField(nil), out[i].Selection...),
				f.Selection...))
		}
	}
	return out
}

func selToRoot(sf selField, parentDirs []gqlDirective) rootField {
	args := sf.Args
	if args == nil {
		args = map[string]any{}
	}
	return rootField{
		Key: sf.Key, Name: sf.Name, Args: args,
		Directives: append(append([]gqlDirective(nil), parentDirs...), sf.Directives...),
		Selection:  sf.Children,
		SpreadName: sf.Spread,
	}
}
