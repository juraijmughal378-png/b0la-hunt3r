package differ

// HTML inside JSON string values (2026-12-24, Lane T).
// The JSON profile treated a body_html string as plain
// content, so ad rotation, utm parameters, attribute order
// and entity spellings inside embedded HTML manufactured
// differences. This file applies the HTML profile's markup
// masks inside a JSON string, narrowly:
//
//   - only in ProfileJSON (the hook is profileMaskValue,
//     which only the JSON profile walks);
//   - only when the string is demonstrably HTML
//     (demonstrablyHTML: a matched pair of a known element,
//     or a void/self-closing known element with attributes,
//     judged on tokenizeHTML tokens so tags inside
//     comments and script/style/textarea/title/pre content
//     never count, and entity-escaped markup — which
//     renders as text — never qualifies);
//   - only under an ordinary content field: ID-shaped,
//     content-shape, session/secret/volatile and
//     owner/private-token fields refuse, as elsewhere in
//     this package;
//   - with the HTML masks' existing guards (ad-slot
//     private-shaped content stays, canaries preserved),
//     but without normalizeText's UUID/ISO/long-hex shape
//     masking — an object ID or timestamp embedded in
//     body_html is signal in a JSON body, as in the XML
//     profile (normalizeHTMLFragmentProfile).
//
// Residual false-equal: plain creative prose with no
// private marker inside an ad-slot element collapses, as
// in the HTML profile; relative-time/utm/request-ID
// rotation inside demonstrable HTML masks. Private text,
// emails, bare balances and canaries stay differences.
// Profile equality remains triage only, never proof.

import "strings"

// maskHTMLInJSONString returns the fragment-masked form of
// a JSON string value under field key (the enclosing field
// for array items, "" at the root), or the string unchanged
// when the field refuses or the value is not demonstrably
// HTML.
func maskHTMLInJSONString(key, value string) string {
	if !strings.Contains(value, "<") || htmlJSONFieldRefused(key, value) {
		return value
	}
	if !demonstrablyHTML(value) {
		return value
	}
	return normalizeHTMLFragmentProfile(value)
}

// htmlJSONFieldRefused reports whether the field name
// carries semantics stronger than "content that may embed
// HTML": an identifier/integrity value, a session/secret/
// volatile value the base normaliser owns, or an
// owner/private-token field (the refusal the cursor and
// experiment guards already use).
func htmlJSONFieldRefused(key, value string) bool {
	if key == "" {
		return false
	}
	snake := snakeKey(key)
	if hasAnyToken(keyTokens(snake), "owner", "private") {
		return true
	}
	return isIDSnake(snake) || isContentShapeSnake(snake) ||
		fieldClassMasks(key, value)
}

// knownHTMLElements are the standard element names that can
// demonstrate a string is HTML. Custom elements (my-widget)
// and unknown names never qualify: a fragment built only
// from them stays content, the safe direction. The
// protected elements (script, style, textarea, title, pre)
// are listed for completeness but excluded as qualifiers in
// demonstrablyHTML: their content is code/text, not
// rendered markup, so a script-only snippet stays content.
var knownHTMLElements = map[string]bool{
	"a": true, "abbr": true, "address": true, "area": true,
	"article": true, "aside": true, "audio": true, "b": true,
	"base": true, "bdi": true, "bdo": true, "blockquote": true,
	"body": true, "br": true, "button": true, "canvas": true,
	"caption": true, "cite": true, "code": true, "col": true,
	"colgroup": true, "data": true, "datalist": true,
	"dd": true, "del": true, "details": true, "dfn": true,
	"dialog": true, "div": true, "dl": true, "dt": true,
	"em": true, "embed": true, "fieldset": true,
	"figcaption": true, "figure": true, "footer": true,
	"form": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"header": true, "hgroup": true, "hr": true, "html": true,
	"i": true, "iframe": true, "img": true, "input": true,
	"ins": true, "kbd": true, "label": true, "legend": true,
	"li": true, "link": true, "main": true, "map": true,
	"mark": true, "menu": true, "meta": true, "meter": true,
	"nav": true, "noscript": true, "object": true, "ol": true,
	"optgroup": true, "option": true, "output": true,
	"p": true, "param": true, "picture": true, "pre": true,
	"progress": true, "q": true, "rp": true, "rt": true,
	"ruby": true, "s": true, "samp": true, "script": true,
	"search": true, "section": true, "select": true,
	"slot": true, "small": true, "source": true, "span": true,
	"strong": true, "style": true, "sub": true,
	"summary": true, "sup": true, "table": true,
	"tbody": true, "td": true, "template": true,
	"textarea": true, "tfoot": true, "th": true,
	"thead": true, "time": true, "title": true, "tr": true,
	"track": true, "u": true, "ul": true, "var": true,
	"video": true, "wbr": true,
}

// voidHTMLElements never have an end tag; one carrying
// attributes (img src, input name/value, meta name/content,
// link href) demonstrates markup on its own. A bare <br>
// in prose does not.
var voidHTMLElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true,
	"embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "param": true, "source": true,
	"track": true, "wbr": true,
}

// demonstrablyHTML reports whether s is tag-shaped HTML: a
// matched start/end pair of a known non-protected element,
// or a void/self-closing known element carrying attributes.
// Judged on tokenizeHTML tokens, so markup inside comments
// (verbatim tokens) and protected-element content (script,
// style, textarea, title, pre) never counts, and a '<' run
// that is really text ("a < b and c > d") is a text token.
func demonstrablyHTML(s string) bool {
	// Cheap necessary conditions before tokenising: a pair
	// needs "</", a self-closing element "/>", and a void
	// element with attributes "<name " (or "<name\t" etc.,
	// covered by the pair/self-closing checks only when
	// present — the fold checks below cover the rest).
	if !strings.Contains(s, "</") && !strings.Contains(s, "/>") &&
		!mayContainVoidWithAttrs(s) {
		return false
	}
	tokens := tokenizeHTML(s)
	open := map[string]bool{}
	for _, token := range tokens {
		if token.kind != htmlTokenTag || !knownHTMLElements[token.tagName] ||
			protectedElements[token.tagName] != "" {
			continue
		}
		if token.closing {
			if open[token.tagName] {
				return true
			}
			continue
		}
		if voidHTMLElements[token.tagName] ||
			strings.HasSuffix(token.raw, "/>") {
			if tagHasAttrs(token.raw, token.tagName) {
				return true
			}
			continue
		}
		open[token.tagName] = true
	}
	return false
}

// mayContainVoidWithAttrs gates the tokeniser for strings
// with no pair/self-closing shape: a void element with
// attributes starts "<name" followed by HTML whitespace.
// Single scan over '<' occurrences, so a long string that
// merely contains angle brackets stays linear.
func mayContainVoidWithAttrs(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '<' {
			continue
		}
		j := i + 1
		for j < len(s) && isASCIILetter(s[j]) {
			j++
		}
		if j == i+1 || j >= len(s) || !isHTMLSpace(s[j]) {
			continue
		}
		if voidHTMLElements[strings.ToLower(s[i+1:j])] {
			return true
		}
	}
	return false
}

// tagHasAttrs reports whether a raw tag carries anything
// after its name besides the closing bracket or slash:
// "<img src=…>" and "<div class=\"x\"/>" do, "<br>" and
// "<br/>" do not.
func tagHasAttrs(raw, name string) bool {
	rest := raw[1+len(name) : len(raw)-1]
	rest = strings.TrimSpace(rest)
	rest = strings.TrimSuffix(rest, "/")
	return strings.TrimSpace(rest) != ""
}
