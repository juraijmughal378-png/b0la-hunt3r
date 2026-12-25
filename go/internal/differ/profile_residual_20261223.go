package differ

// Week 5 FP-killer residual (2026-12-23; audit
// docs/week5-fp-audit.md section 4 items 4-6), profile path
// only. Nothing here feeds NormalizeBody/Diff (ProfileAuto)
// or soft200's identical-private-body proof normaliser: a
// profile equality stays triage evidence, never proof.
//
// Four residual classes:
//
//   - HTML entity-spelling variants (&amp; vs &, &lt; vs
//     &#60;, &copy; vs the literal character, ...) in text
//     nodes and attribute values;
//   - whitespace runs inside HTML text nodes, with
//     <pre>/<textarea>/<script> (and <style>/<title>)
//     content protected from collapsing;
//   - JSON A/B-test variant / feature-flag bucket fields and
//     server/pod hostname fields (error pages), classified
//     by whole field-name tokens so owner/private fields are
//     never masked;
//   - the legacy ';' separator in form bodies, split only
//     where what follows is plainly another key=value field.

import (
	"html"
	"strconv"
	"strings"
)

// Additional placeholders for the residual JSON classes. The
// class is kept in the placeholder, as with the base masks.
const (
	MaskExperiment = "<experiment>"
	MaskHost       = "<host>"
)

// --- JSON: experiment assignment and server/pod hostname -------

// jsonProfileMaskForKey is profileMaskForKey plus the two
// JSON-only residual classes. It is used only by
// profileMaskField (the JSON tree walk), so the form/XML/text
// profiles do not inherit experiment/host masking: a form
// field named hostname or ab_test_variant is submitted data,
// not response metadata, and stays content there.
func jsonProfileMaskForKey(key, parentKey string) string {
	if placeholder := profileMaskForKey(key); placeholder != "" {
		return placeholder
	}
	snake := snakeKey(key)
	parentSnake := snakeKey(parentKey)
	// GraphQL/Apollo extensions.tracing.duration
	// (2026-12-25): a bare duration is content, but a
	// duration child of a tracing/timing object measures
	// the fetch. Numeric-only via the timing guard.
	if snake == "duration" && hasAnyToken(
		keyTokens(parentSnake), "tracing", "timing") {
		return MaskElapsed
	}
	switch {
	case isExperimentAssignmentKey(snake, parentSnake):
		return MaskExperiment
	case isServerHostnameKey(snake, parentSnake):
		return MaskHost
	}
	return ""
}

func keyTokens(snake string) []string {
	if snake == "" {
		return nil
	}
	return strings.Split(snake, "_")
}

func hasToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

func hasTokenPair(tokens []string, first, second string) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == first && tokens[i+1] == second {
			return true
		}
	}
	return false
}

func hasAnyToken(tokens []string, wants ...string) bool {
	for _, want := range wants {
		if hasToken(tokens, want) {
			return true
		}
	}
	return false
}

// isExperimentAssignmentKey reports whether a JSON field name
// names an A/B-test / feature-flag assignment: an experiment
// context token sequence (ab_test, split_test, feature_flag,
// experiment, abtest, featureflag, multivariate, or a bare ab
// beside an assignment word) AND an assignment token
// (variant, bucket, group, arm, assignment, allocation,
// cohort), as whole tokens. traffic_bucket / hash_bucket /
// variant_bucket are the context-free assignment spellings.
//
// Whole tokens are the safety property: a bare variant (a
// product variant), bucket (a storage bucket), group, arm,
// cohort, flag_bucket, test_variant or experiment (a lab
// record) is content, and any owner/private token in the
// field or its parent object refuses the mask outright, so
// owner_variant, private_experiment_variant and
// ab_test_variant_notes (notes guard) stay signal. A parent
// object named for the experiment supplies the context for a
// bare assignment child ({"ab_test":{"variant":"control"}});
// the experiment's own name child is not an assignment word
// and stays.
func isExperimentAssignmentKey(snake, parentSnake string) bool {
	tokens := keyTokens(snake)
	parent := keyTokens(parentSnake)
	if hasAnyToken(tokens, "owner", "private", "email", "note", "notes", "description") ||
		hasAnyToken(parent, "owner", "private") {
		return false
	}
	assignment := hasAnyToken(tokens,
		"variant", "bucket", "group", "arm",
		"assignment", "allocation", "cohort")
	if !assignment {
		return false
	}
	if experimentContext(tokens) || experimentContext(parent) {
		return true
	}
	// Context-free assignment spellings.
	return hasTokenPair(tokens, "traffic", "bucket") ||
		hasTokenPair(tokens, "hash", "bucket") ||
		hasTokenPair(tokens, "variant", "bucket") ||
		hasTokenPair(tokens, "bucket", "variant") ||
		hasTokenPair(tokens, "assignment", "bucket")
}

func experimentContext(tokens []string) bool {
	return hasTokenPair(tokens, "ab", "test") ||
		hasTokenPair(tokens, "split", "test") ||
		hasTokenPair(tokens, "feature", "flag") ||
		hasTokenPair(tokens, "feature", "flags") ||
		hasAnyToken(tokens, "experiment", "experiments", "abtest", "featureflag", "multivariate", "ab")
}

// isServerHostnameKey reports whether a JSON field name names
// the serving machine: a hostname token, host_name, pod_name,
// server_host or pod_host, or a name/host/hostname child of a
// server/pod parent object ({"pod":{"name":"api-7f9c"}}).
//
// Refused on purpose: host alone (a meeting/event host is a
// person), server/pod/node/machine/container alone or with
// _name (node_name, container_name can be private resource
// identity), and every *_id form (host_id, pod_id,
// instance_id are ID-shaped signal, as elsewhere in this
// package). An owner/private/tenant/customer/user/account
// token in the field or its parent refuses the mask: that
// hostname is somebody's asset, not error-page metadata.
// Field-name based only; values are never shape-matched, so a
// hostname-shaped private string under another key stays.
func isServerHostnameKey(snake, parentSnake string) bool {
	tokens := keyTokens(snake)
	parent := keyTokens(parentSnake)
	guard := []string{"owner", "private", "tenant", "customer", "user", "account",
		// hostname_notes is prose about a machine, not the
		// rotating hostname itself (2026-12-25).
		"note", "notes", "description", "comment", "comments"}
	if hasAnyToken(tokens, guard...) || hasAnyToken(parent, guard...) {
		return false
	}
	if hasToken(tokens, "id") {
		return false
	}
	if hasToken(tokens, "hostname") ||
		hasTokenPair(tokens, "host", "name") ||
		hasTokenPair(tokens, "pod", "name") ||
		hasTokenPair(tokens, "server", "host") ||
		hasTokenPair(tokens, "pod", "host") {
		return true
	}
	if hasAnyToken(parent, "server", "pod") {
		switch snake {
		case "name", "host", "hostname", "host_name":
			return true
		}
	}
	return false
}

// --- HTML: entity spellings and text-node whitespace -----------

// canonicalizeHTMLResidual runs after sortHTMLAttrs in the
// HTML profile. It tokenises the document into tags,
// comments/declarations, protected-element content and text
// nodes, then:
//
//   - text nodes: entity spellings canonicalised (see
//     canonicalizeHTMLEntities), HTML whitespace runs
//     collapsed to one space, a whitespace-only node dropped
//     against a block tag/edge but kept between inline
//     elements, and a leading/
//     trailing space trimmed only against a block-level tag
//     or the document edge, where rendering drops it anyway.
//     A space between inline elements is kept: it renders.
//   - <pre> content: entity spellings canonicalised, tags
//     inside still markup, whitespace NEVER collapsed.
//   - <textarea>/<title> content (RCDATA): entity spellings
//     canonicalised, whitespace never collapsed (a textarea's
//     whitespace is its value).
//   - <script>/<style> content (raw text): verbatim. Entities
//     are not decoded there by an HTML parser, so &amp; and &
//     are different program text and must not merge.
//   - comments, CDATA and declarations: verbatim (entities
//     are not decoded in comments either).
//   - tag attribute values: entity spellings canonicalised;
//     attribute whitespace is not collapsed (a title's spaces
//     can be its content).
//
// Mask placeholders inserted earlier (<ad>, <elapsed>,
// <request-id>, <secret>, ...) tokenise as attribute-less
// tags and pass through unchanged.
func canonicalizeHTMLResidual(s string) string {
	return renderHTMLTokens(tokenizeHTML(s), false)
}

type htmlTokenKind int

const (
	htmlTokenText htmlTokenKind = iota
	htmlTokenTag
	htmlTokenVerbatim // comment, CDATA, doctype, PI
	htmlTokenProtected
)

type htmlToken struct {
	kind      htmlTokenKind
	raw       string
	tagName   string // lowercased, for tag tokens
	closing   bool
	protected string // element name, for protected content
}

// protectedElements maps an element whose content must not
// have its whitespace collapsed to how its content is
// treated: "raw" verbatim, "rcdata" entity-canonicalise
// only, "pre" entity-canonicalise with inner tags as markup.
var protectedElements = map[string]string{
	"script":   "raw",
	"style":    "raw",
	"textarea": "rcdata",
	"title":    "rcdata",
	"pre":      "pre",
}

func tokenizeHTML(s string) []htmlToken {
	var tokens []htmlToken
	for i := 0; i < len(s); {
		if s[i] != '<' {
			next := strings.IndexByte(s[i:], '<')
			if next < 0 {
				tokens = append(tokens, htmlToken{kind: htmlTokenText, raw: s[i:]})
				break
			}
			tokens = append(tokens, htmlToken{kind: htmlTokenText, raw: s[i : i+next]})
			i += next
			continue
		}
		rest := s[i:]
		if strings.HasPrefix(rest, "<!--") {
			end := scanCommentEnd(s, i)
			if end < 0 {
				tokens = append(tokens, htmlToken{kind: htmlTokenVerbatim, raw: rest})
				break
			}
			tokens = append(tokens, htmlToken{kind: htmlTokenVerbatim, raw: s[i:end]})
			i = end
			continue
		}
		if strings.HasPrefix(rest, "<![CDATA[") {
			if end := strings.Index(rest, "]]>"); end >= 0 {
				tokens = append(tokens, htmlToken{kind: htmlTokenVerbatim, raw: rest[:end+3]})
				i += end + 3
			} else {
				tokens = append(tokens, htmlToken{kind: htmlTokenVerbatim, raw: rest})
				break
			}
			continue
		}
		end := scanTagEnd(s, i)
		if end < 0 {
			// A '<' with no closing '>': the rest is text.
			tokens = append(tokens, htmlToken{kind: htmlTokenText, raw: rest})
			break
		}
		raw := s[i : end+1]
		name, closing, valid := parseTagName(raw)
		if !valid {
			if strings.HasPrefix(raw, "<!") || strings.HasPrefix(raw, "<?") {
				tokens = append(tokens, htmlToken{kind: htmlTokenVerbatim, raw: raw})
			} else {
				// "< 3 and 5 >" and friends: literal text,
				// canonicalised as a text node so it can
				// equal its &lt;...&gt; spelling.
				tokens = append(tokens, htmlToken{kind: htmlTokenText, raw: raw})
			}
			i = end + 1
			continue
		}
		tokens = append(tokens, htmlToken{
			kind: htmlTokenTag, raw: raw, tagName: name, closing: closing,
		})
		i = end + 1
		if closing || protectedElements[name] == "" || strings.HasSuffix(raw, "/>") {
			continue
		}
		// Protected content runs to the matching close tag;
		// an unclosed element protects the rest, as a parser
		// would treat it.
		closeAt := findCloseTag(s, i, name)
		if closeAt < 0 {
			if i < len(s) {
				tokens = append(tokens, htmlToken{
					kind: htmlTokenProtected, raw: s[i:], protected: name,
				})
			}
			break
		}
		if closeAt > i {
			tokens = append(tokens, htmlToken{
				kind: htmlTokenProtected, raw: s[i:closeAt], protected: name,
			})
		}
		i = closeAt
	}
	return tokens
}

// parseTagName extracts the lowercased name of a tag-shaped
// run. valid=false for declarations, processing instructions
// and '<' runs that are really text.
func parseTagName(raw string) (name string, closing, valid bool) {
	inner := raw[1 : len(raw)-1]
	if strings.HasPrefix(inner, "/") {
		closing = true
		inner = inner[1:]
	}
	if inner == "" || !isASCIILetter(inner[0]) {
		return "", closing, false
	}
	j := 0
	for j < len(inner) && (isASCIILetter(inner[j]) ||
		inner[j] >= '0' && inner[j] <= '9' || inner[j] == '-') {
		j++
	}
	return strings.ToLower(inner[:j]), closing, true
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// findCloseTag returns the index of "</name" at or after
// start, where the name is followed by whitespace, '/' or
// '>', or -1. Case-insensitive, as HTML tag names are.
func findCloseTag(s string, start int, name string) int {
	for i := start; i+2+len(name) <= len(s); i++ {
		if s[i] != '<' || s[i+1] != '/' {
			continue
		}
		if !strings.EqualFold(s[i+2:i+2+len(name)], name) {
			continue
		}
		after := i + 2 + len(name)
		if after >= len(s) || isHTMLSpace(s[after]) ||
			s[after] == '/' || s[after] == '>' {
			return i
		}
	}
	return -1
}

var blockLevelTags = map[string]bool{
	"html": true, "head": true, "body": true, "div": true,
	"p": true, "section": true, "article": true, "aside": true,
	"header": true, "footer": true, "nav": true, "main": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true,
	"h6": true, "ul": true, "ol": true, "li": true, "dl": true,
	"dt": true, "dd": true, "table": true, "thead": true,
	"tbody": true, "tfoot": true, "tr": true, "td": true,
	"th": true, "caption": true, "form": true, "fieldset": true,
	"legend": true, "blockquote": true, "pre": true, "hr": true,
	"figure": true, "figcaption": true, "address": true,
	"details": true, "summary": true, "dialog": true,
	"menu": true, "hgroup": true, "search": true,
}

// renderHTMLTokens renders tokens with entity/whitespace
// canonicalisation. preserveWhitespace is set for <pre>
// content: text nodes there keep every space.
func renderHTMLTokens(tokens []htmlToken, preserveWhitespace bool) string {
	// Nearest rendering-significant neighbour on each side,
	// precomputed so a document full of comments and
	// whitespace-only nodes stays linear.
	prevSignificant := make([]int, len(tokens))
	nextSignificant := make([]int, len(tokens))
	last := -1
	for i, token := range tokens {
		prevSignificant[i] = last
		if isSignificantToken(token) {
			last = i
		}
	}
	last = -1
	for i := len(tokens) - 1; i >= 0; i-- {
		nextSignificant[i] = last
		if isSignificantToken(tokens[i]) {
			last = i
		}
	}
	isBlockEdge := func(neighbour int) bool {
		return neighbour < 0 ||
			tokens[neighbour].kind == htmlTokenTag &&
				blockLevelTags[tokens[neighbour].tagName]
	}
	var out strings.Builder
	for idx, token := range tokens {
		switch token.kind {
		case htmlTokenVerbatim:
			out.WriteString(token.raw)
		case htmlTokenTag:
			out.WriteString(canonicalizeTagAttrEntities(token.raw))
		case htmlTokenProtected:
			switch protectedElements[token.protected] {
			case "raw":
				out.WriteString(token.raw)
			case "rcdata":
				out.WriteString(canonicalizeHTMLEntities(token.raw))
			case "pre":
				out.WriteString(renderHTMLTokens(tokenizeHTML(token.raw), true))
			default:
				out.WriteString(token.raw)
			}
		case htmlTokenText:
			text := canonicalizeHTMLEntities(token.raw)
			if preserveWhitespace {
				out.WriteString(text)
				continue
			}
			text = collapseHTMLWhitespace(text)
			if text == " " || text == "" {
				// Whitespace-only node: rendering drops it
				// against a block-level tag or document
				// edge (the old inter-tag rule, now also
				// covering entity-spelled spaces, &#32;),
				// but a space between inline elements
				// renders and is kept as one space.
				if isBlockEdge(prevSignificant[idx]) ||
					isBlockEdge(nextSignificant[idx]) {
					continue
				}
				out.WriteString(" ")
				continue
			}
			if strings.HasPrefix(text, " ") &&
				isBlockEdge(prevSignificant[idx]) {
				text = text[1:]
			}
			if strings.HasSuffix(text, " ") &&
				isBlockEdge(nextSignificant[idx]) {
				text = text[:len(text)-1]
			}
			out.WriteString(text)
		}
	}
	return out.String()
}

// isSignificantToken reports whether a token affects the
// block-edge judgement for neighbouring text: comments and
// whitespace-only text nodes do not.
func isSignificantToken(token htmlToken) bool {
	switch token.kind {
	case htmlTokenVerbatim:
		return false
	case htmlTokenText:
		collapsed := collapseHTMLWhitespace(
			canonicalizeHTMLEntities(token.raw))
		return collapsed != " " && collapsed != ""
	default:
		return true
	}
}

// collapseHTMLWhitespace folds runs of HTML whitespace
// (space, tab, LF, CR, FF) to one space. U+00A0 and the
// other Unicode spaces are NOT folded: &nbsp; renders as a
// non-breaking space, a different value from a plain space.
func collapseHTMLWhitespace(s string) string {
	if !strings.ContainsAny(s, " \t\r\n\f") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	inRun := false
	for i := 0; i < len(s); i++ {
		if isHTMLSpace(s[i]) {
			if !inRun {
				out.WriteByte(' ')
				inRun = true
			}
			continue
		}
		inRun = false
		out.WriteByte(s[i])
	}
	return out.String()
}

// canonicalizeTagAttrEntities canonicalises entity spellings
// inside a tag's attribute values (quoted or unquoted).
// Tag/attribute names and the quoting style are untouched;
// sortHTMLAttrs has already normalised both where it could.
func canonicalizeTagAttrEntities(tag string) string {
	if !strings.ContainsAny(tag, "&<>\"'=") {
		return tag
	}
	var out strings.Builder
	out.Grow(len(tag))
	for i := 0; i < len(tag); {
		c := tag[i]
		if c != '=' {
			out.WriteByte(c)
			i++
			continue
		}
		out.WriteByte(c)
		i++
		for i < len(tag) && isHTMLSpace(tag[i]) {
			out.WriteByte(tag[i])
			i++
		}
		if i >= len(tag) {
			break
		}
		if tag[i] == '"' || tag[i] == '\'' {
			quote := tag[i]
			closeAt := strings.IndexByte(tag[i+1:], quote)
			if closeAt < 0 {
				out.WriteString(tag[i:])
				break
			}
			out.WriteByte(quote)
			out.WriteString(canonicalizeHTMLEntities(tag[i+1 : i+1+closeAt]))
			out.WriteByte(quote)
			i += closeAt + 2
			continue
		}
		j := i
		for j < len(tag) && !isHTMLSpace(tag[j]) && tag[j] != '>' {
			j++
		}
		out.WriteString(canonicalizeHTMLEntities(tag[i:j]))
		i = j
	}
	return out.String()
}

// legacyEntityNames are the HTML named references a parser
// still decodes WITHOUT a trailing semicolon (the spec's
// historical list). A bare '&' starting one of these may
// already have been partly decoded by a browser, so it is
// left verbatim: a missed FP-kill, never a false equality.
// With a semicolon, html.UnescapeString applies the same
// longest-match rule a parser does (&notit; renders as the
// not-sign plus "it;"), so that rendering is canonical.
var legacyEntityNames = []string{
	"AElig", "AMP", "Aacute", "Acirc", "Agrave", "Aring",
	"Atilde", "Auml", "COPY", "Ccedil", "ETH", "Eacute",
	"Ecirc", "Egrave", "Euml", "GT", "Iacute", "Icirc",
	"Igrave", "Iuml", "LT", "Ntilde", "Oacute", "Ocirc",
	"Ograve", "Oslash", "Otilde", "Ouml", "QUOT", "REG",
	"THORN", "Uacute", "Ucirc", "Ugrave", "Uuml", "Yacute",
	"aacute", "acirc", "acute", "aelig", "agrave", "amp",
	"aring", "atilde", "auml", "brvbar", "ccedil", "cedil",
	"cent", "copy", "curren", "deg", "divide", "eacute",
	"ecirc", "egrave", "eth", "euml", "frac12", "frac14",
	"frac34", "gt", "iexcl", "igrave", "iquest", "iuml",
	"laquo", "lt", "macr", "micro", "middot", "nbsp", "not",
	"ntilde", "oacute", "ocirc", "ograve", "ordf", "ordm",
	"oslash", "otilde", "ouml", "para", "plusmn", "pound",
	"quot", "raquo", "reg", "sect", "shy", "sup1", "sup2",
	"sup3", "szlig", "thorn", "times", "uacute", "ucirc",
	"ugrave", "uml", "uuml", "yacute", "yen", "yuml",
}

func startsWithLegacyEntity(s string) bool {
	for _, name := range legacyEntityNames {
		if strings.HasPrefix(s, name) {
			return true
		}
	}
	return false
}

// canonicalizeHTMLEntities maps entity spellings and their
// literal characters to one canonical spelling, in a single
// left-to-right pass whose output is never rescanned, so
// "&amp;amp;" (the literal text &amp;) and "&amp;" (the
// character &) stay distinct.
//
// Reasoning about what cannot merge distinct private values:
// in HTML text and attribute values an entity reference IS
// its decoded character — a private value containing the
// literal characters "&copy;" is serialised "&amp;copy;" and
// canonicalises to "&amp;copy;", while "&copy;" and the
// literal character both canonicalise to that character.
// The exceptions are the structural characters, whose raw
// form has a different parse role: decoding &lt; to a raw '<'
// would merge the literal text "<b>alice" with bold markup,
// and decoding &quot; inside a quoted attribute would end
// the value. So &, <, >, " and ' canonicalise to their
// entity spellings (&amp; &lt; &gt; &quot; &#39;) from every
// spelling, raw included, and never to the raw character.
// &nbsp; decodes to U+00A0, kept distinct from a plain space.
//
// Refused (left verbatim, the safe direction): references
// without a semicolon, numeric references to NUL, C0/C1
// controls (a parser remaps C1 through windows-1252, so
// &#128; is not U+0080 in a browser), surrogates and
// out-of-range code points, and a bare '&' that starts a
// legacy semicolon-less name (see legacyEntityNames). An
// unknown "&name;" that no parser decodes canonicalises its
// '&' to &amp;, matching the literal spelling.
func canonicalizeHTMLEntities(s string) string {
	if !strings.ContainsAny(s, "&<>\"'") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		switch s[i] {
		case '<':
			out.WriteString("&lt;")
			i++
		case '>':
			out.WriteString("&gt;")
			i++
		case '"':
			out.WriteString("&quot;")
			i++
		case '\'':
			out.WriteString("&#39;")
			i++
		case '&':
			consumed, rendered := canonicalizeEntityAt(s[i:])
			out.WriteString(rendered)
			i += consumed
		default:
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String()
}

// canonicalizeEntityAt handles one '&' at the start of s and
// returns how many bytes it consumed and their canonical
// rendering.
func canonicalizeEntityAt(s string) (int, string) {
	// A reference is &name; / &#123; / &#x1F600; with the
	// semicolon close by; anything else is a bare '&'. The
	// search is bounded so a body full of bare '&' with no
	// semicolon stays linear.
	window := s
	if len(window) > 35 {
		window = window[:35]
	}
	semi := strings.IndexByte(window, ';')
	if semi > 1 && semi <= 34 {
		body := s[1:semi]
		if rendered, ok := decodeEntityBody(body); ok {
			return semi + 1, rendered
		}
		if isEntityBody(body) && startsWithLegacyEntity(body) {
			// Unknown name a parser may partly decode
			// via a legacy prefix (&notit;): verbatim.
			return 1, "&"
		}
	}
	rest := s[1:]
	if strings.HasPrefix(rest, "#") || startsWithLegacyEntity(rest) {
		// &#38 without ';', &ampx, &copy=1: a parser may
		// decode the prefix, so do not canonicalise the
		// '&' into a spelling that could merge.
		return 1, "&"
	}
	return 1, "&amp;"
}

func isEntityBody(body string) bool {
	if body == "" {
		return false
	}
	if body[0] == '#' {
		return len(body) > 1
	}
	for i := 0; i < len(body); i++ {
		if !isASCIILetter(body[i]) && !(body[i] >= '0' && body[i] <= '9') {
			return false
		}
	}
	return isASCIILetter(body[0])
}

// decodeEntityBody decodes one reference body (between '&'
// and ';') to its canonical rendering. ok=false leaves the
// reference to the caller's bare-'&' handling or verbatim
// refusal.
func decodeEntityBody(body string) (string, bool) {
	if strings.HasPrefix(body, "#") {
		return decodeNumericEntity(body[1:])
	}
	if !isEntityBody(body) {
		return "", false
	}
	decoded := html.UnescapeString("&" + body + ";")
	if decoded == "&"+body+";" {
		return "", false // unknown name: no parser decodes it
	}
	return canonicalDecoded(decoded)
}

func decodeNumericEntity(digits string) (string, bool) {
	var value int64
	var err error
	if strings.HasPrefix(digits, "x") || strings.HasPrefix(digits, "X") {
		if len(digits) == 1 {
			return "", false
		}
		value, err = strconv.ParseInt(digits[1:], 16, 32)
	} else {
		if digits == "" {
			return "", false
		}
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				return "", false
			}
		}
		value, err = strconv.ParseInt(digits, 10, 32)
	}
	if err != nil || value <= 0 || value > 0x10FFFF ||
		value >= 0xD800 && value <= 0xDFFF ||
		value >= 0x80 && value <= 0x9F ||
		value == 0x7F ||
		value < 0x20 && value != '\t' && value != '\n' && value != '\f' {
		// NUL, controls (CR included), C1 remaps, surrogates
		// and out-of-range points are refused verbatim:
		// what a parser renders for them is not the code
		// point written, so decoding could merge values.
		return "", false
	}
	return canonicalDecoded(string(rune(value)))
}

// canonicalDecoded renders a decoded entity value canonically:
// structural characters back to their entity spellings, any
// other control refused, everything else as the character
// itself. Multi-rune entities keep their whole sequence.
func canonicalDecoded(decoded string) (string, bool) {
	var out strings.Builder
	for _, r := range decoded {
		switch r {
		case '&':
			out.WriteString("&amp;")
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		case '"':
			out.WriteString("&quot;")
		case '\'':
			out.WriteString("&#39;")
		default:
			if r < 0x20 && r != '\t' && r != '\n' && r != '\f' || r == 0x7F {
				return "", false
			}
			out.WriteRune(r)
		}
	}
	return out.String(), true
}

// --- form: legacy ';' separator --------------------------------

// splitFormChunks splits a form body on '&' and on the
// legacy ';' separator. A ';' splits only where the segment
// after it (up to the next separator) is plainly a
// key=value field whose key starts with a letter or '_' and
// uses ordinary field-name characters: "note=alice;bob" is a
// private value containing a semicolon and stays one field,
// and an encoded %3B is never a separator. The remaining
// ambiguity is inherent — "note=alice;bob=carol" under a
// ';'-splitting server IS two fields, and under an
// '&'-only server is one value; no byte-level rule separates
// those, so the profile takes the separator reading only for
// the unambiguous key=value shape and keeps every other
// semicolon as value content.
func splitFormChunks(body string) []string {
	var chunks []string
	start := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '&':
			chunks = append(chunks, body[start:i])
			start = i + 1
		case ';':
			if looksLikeFormField(body[i+1:]) {
				chunks = append(chunks, body[start:i])
				start = i + 1
			}
		}
	}
	return append(chunks, body[start:])
}

func looksLikeFormField(rest string) bool {
	// Empty segments (;;, ;&) are skipped by the profile, so
	// look past them for the field that follows. A trailing
	// ';' with nothing after it is value content, not a
	// separator.
	segment := strings.TrimLeft(rest, "&;")
	if cut := strings.IndexAny(segment, "&;"); cut >= 0 {
		segment = segment[:cut]
	}
	key, _, hasEq := strings.Cut(segment, "=")
	if !hasEq || key == "" {
		return false
	}
	if !isASCIILetter(key[0]) && key[0] != '_' {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if isASCIILetter(c) || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '_', '-', '.', '~', '%', '[', ']':
		default:
			return false
		}
	}
	return true
}
