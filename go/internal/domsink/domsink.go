// Package domsink inventories DOM XSS sink and source
// shapes in recorded HTML/JS response bodies.
//
// Why it matters: DOM XSS happens entirely in the
// browser — attacker-controlled data (a source such as
// location.hash or postMessage data) reaches a sink that
// interprets it as HTML or code (innerHTML, document.write,
// eval). Server-side scanners and header checks never see
// it; the recorded body is the only place the dangerous
// pairing is visible before a browser runs it. Sinks alone
// are everywhere in legitimate code, so a sink without a
// source in the same body is quiet inventory; a source and
// a sink sharing a body is the signal worth a human look,
// and code-execution sinks (eval family) are loud on their
// own because any data reaching them is code execution.
//
// Verdicts:
//   - domsink_source_and_sink (loud): at least one
//     attacker-controllable source and at least one sink
//     in the same served body.
//   - domsink_eval_family (loud): eval, new Function, or
//     a string-argument setTimeout/setInterval present,
//     regardless of source.
//   - domsink_javascript_uri (loud): href/src/action
//     attribute carrying a javascript: URI — script
//     execution on click/navigation (panel 2026-12-13).
//   - domsink_sink_only (quiet): HTML sinks present with
//     no known source in the same body — inventoried.
//
// Sink and source names are recorded; body excerpts are
// not. Signals, not findings: co-occurrence in one body
// does not prove data flows from source to sink, and
// sanitisation (e.g. DOMPurify) is not judged here.
package domsink

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictSourceAndSink = "domsink_source_and_sink"
	VerdictEvalFamily    = "domsink_eval_family"
	VerdictSinkOnly      = "domsink_sink_only"
	VerdictJavaScriptURI = "domsink_javascript_uri"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// globalReceivers may prefix a global name without
// changing what it resolves to.
var globalReceivers = map[string]bool{
	"window": true, "self": true, "globalThis": true, "top": true,
	// Frame receivers are windows too (wave14 AK):
	// parent.eval / opener.location.hash are real shapes.
	"parent": true, "opener": true, "frames": true,
}

// receiverOK reports whether the identifier match at
// start is the global name (bare, or window./self./
// globalThis./top. prefixed) rather than a member of
// some other object (foo.eval) or a lookalike ($eval).
func receiverOK(code string, start int) bool {
	if start == 0 {
		return true
	}
	c := code[start-1]
	// A private name (#eval) is a class member, never
	// the global (wave45).
	if c == '#' {
		return false
	}
	if c == '$' || c == '_' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80 {
		return false
	}
	// Whitespace/comments (lexed to spaces) between a dot
	// and the member name do not detach it: foo. eval is
	// still foo's eval, not the global (wave14 AK). An
	// identifier before the whitespace is a separate
	// statement (ASI), so only a dot binds.
	j := start - 1
	for j >= 0 && (code[j] == ' ' || code[j] == '\t' ||
		code[j] == '\n' || code[j] == '\r' ||
		code[j] == '\v' || code[j] == '\f') {
		j--
	}
	if j < 0 || code[j] != '.' {
		return true
	}
	// Member access: only global receivers count. Also
	// allow a further global prefix (window.top.eval).
	for j > 0 {
		k := j
		for k > 0 && (code[k-1] >= 'a' && code[k-1] <= 'z' ||
			code[k-1] >= 'A' && code[k-1] <= 'Z' ||
			code[k-1] >= '0' && code[k-1] <= '9' ||
			code[k-1] == '$' || code[k-1] == '_') {
			k--
		}
		if !globalReceivers[code[k:j]] {
			return false
		}
		// Skip whitespace before the receiver too, so
		// foo . window.eval stays foo's.
		m := k - 1
		for m >= 0 && (code[m] == ' ' || code[m] == '\t' ||
			code[m] == '\n' || code[m] == '\r' ||
			code[m] == '\v' || code[m] == '\f') {
			m--
		}
		if m < 0 || code[m] != '.' {
			return true
		}
		j = m
	}
	return true
}

var (
	innerHTMLRe = regexp.MustCompile(`\.innerHTML\s*(?:\+=|\?\?=|\|\|=|&&=|=([^=>]|$))`)
	outerHTMLRe = regexp.MustCompile(`\.outerHTML\s*(?:\+=|\?\?=|\|\|=|&&=|=([^=>]|$))`)
	insertAdjRe = regexp.MustCompile(`\.insertAdjacentHTML\s*\(`)
	// Assigning srcdoc replaces the frame document with
	// attacker markup; createContextualFragment parses
	// its argument as HTML (wave45).
	srcdocRe   = regexp.MustCompile(`\.srcdoc\s*(?:\+=|\?\?=|\|\|=|&&=|=([^=>]|$))`)
	fragmentRe = regexp.MustCompile(`\.createContextualFragment\s*\(`)
	// Review 2026-12-28b: jQuery .html(value) parses its
	// argument as HTML; the no-argument getter is safe,
	// so an argument must be present.
	jqueryHTMLRe = regexp.MustCompile(`\.html\s*\(\s*[^)\s]`)
	// Tagged-template calls (eval`...`) lex to the name
	// directly followed by a literal placeholder.
	// .call/.apply forms execute the same code
	// (lane BP 2026-12-30).
	evalRe     = regexp.MustCompile(`\beval\s*(?:\.\s*(?:call|apply)\s*)?(?:\(|\)\s*\(|\x01)`)
	functionRe = regexp.MustCompile(`\bFunction\s*(?:\.\s*(?:call|apply)\s*)?(?:\(|\x01)`)
	// A parenthesised string is still a string timer:
	// setTimeout(("tick()")) (wave45). The .call/.apply
	// spellings carry the string as the second argument
	// (or first array element).
	timerRe = regexp.MustCompile("\\b(setTimeout|setInterval)\\s*(?:\\(\\s*(?:\\(\\s*)*|\\.\\s*call\\s*\\(\\s*[^,()]+,\\s*(?:\\(\\s*)*|\\.\\s*apply\\s*\\(\\s*[^,()]+,\\s*\\[\\s*)?\x01")
	// Review 2026-12-28: a timer whose first argument
	// is a source expression executes that string.
	timerSourceRe = regexp.MustCompile(`\b(setTimeout|setInterval)\s*(?:\(\s*|\.\s*call\s*\(\s*[^,()]+,\s*|\.\s*apply\s*\(\s*[^,()]+,\s*\[\s*)(?:location\s*\.|document\s*\.|window\s*\.\s*name\b|localStorage\b|sessionStorage\b|(?:event|e|msg|evt)\s*\.\s*data\b)`)
	docWriteRe    = regexp.MustCompile(`\bdocument\s*\.\s*(write|writeln)\s*(?:\.\s*(?:call|apply)\s*)?\(`)
	locationRe    = regexp.MustCompile(`\blocation\s*\.\s*(hash|search|href|pathname)\b`)
	documentSrcRe = regexp.MustCompile(`\bdocument\s*\.\s*(URL|referrer|documentURI|cookie)\b`)
	windowNameRe  = regexp.MustCompile(`\bwindow\s*\.\s*name\b`)
	storageRe     = regexp.MustCompile(`\b(localStorage|sessionStorage)\b`)
	// msg/evt are the other conventional message-event
	// parameter names (wave45).
	eventDataRe = regexp.MustCompile(`\b(event|e|msg|evt)\s*\.\s*data\b`)
)

// findGlobal returns true if re matches at a position
// whose receiver is global (see receiverOK). group, when
// >0, is a capture group index whose start is checked
// instead of the whole match (for document.* shapes the
// document identifier itself is checked).
func findGlobal(code string, re *regexp.Regexp) bool {
	for _, loc := range re.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			return true
		}
	}
	return false
}

// detect scans lexed executable code for sinks/sources.
func detect(code string) (sinks, evalSinks, sources []string) {
	if innerHTMLRe.MatchString(code) {
		sinks = append(sinks, "innerHTML")
	}
	if outerHTMLRe.MatchString(code) {
		sinks = append(sinks, "outerHTML")
	}
	// document.write / writeln: document must be the
	// global document (or window.document), not foo.document.
	seenDoc := map[string]bool{}
	for _, loc := range docWriteRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			name := "document." + code[loc[2]:loc[3]]
			if !seenDoc[name] {
				seenDoc[name] = true
				sinks = append(sinks, name)
			}
		}
	}
	if insertAdjRe.MatchString(code) {
		sinks = append(sinks, "insertAdjacentHTML")
	}
	if srcdocRe.MatchString(code) {
		sinks = append(sinks, "srcdoc")
	}
	if fragmentRe.MatchString(code) {
		sinks = append(sinks, "createContextualFragment")
	}
	if jqueryHTMLRe.MatchString(code) {
		sinks = append(sinks, "jQuery.html")
	}
	if findGlobal(code, evalRe) {
		sinks = append(sinks, "eval")
		evalSinks = append(evalSinks, "eval")
	}
	if findGlobal(code, functionRe) {
		// new Function and Function(...) both compile code.
		sinks = append(sinks, "new Function")
		evalSinks = append(evalSinks, "new Function")
	}
	seenTimer := map[string]bool{}
	for _, loc := range timerRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			name := code[loc[2]:loc[3]] + "(string)"
			if !seenTimer[name] {
				seenTimer[name] = true
				sinks = append(sinks, name)
				evalSinks = append(evalSinks, name)
			}
		}
	}
	for _, loc := range timerSourceRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			name := code[loc[2]:loc[3]] + "(string)"
			if !seenTimer[name] {
				seenTimer[name] = true
				sinks = append(sinks, name)
				evalSinks = append(evalSinks, name)
			}
		}
	}
	seenSrc := map[string]bool{}
	addSrc := func(name string) {
		if !seenSrc[name] {
			seenSrc[name] = true
			sources = append(sources, name)
		}
	}
	for _, loc := range locationRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) || documentPrefixed(code, loc[0]) {
			addSrc("location." + code[loc[2]:loc[3]])
		}
	}
	for _, loc := range documentSrcRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			addSrc("document." + code[loc[2]:loc[3]])
		}
	}
	if findGlobal(code, windowNameRe) {
		addSrc("window.name")
	}
	for _, loc := range storageRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			addSrc(code[loc[2]:loc[3]])
		}
	}
	for _, loc := range eventDataRe.FindAllStringSubmatchIndex(code, -1) {
		if receiverOK(code, loc[0]) {
			addSrc("event.data")
		}
	}
	return sinks, evalSinks, sources
}

// documentPrefixed reports whether the match at start is
// document.<name> with a global document.
func documentPrefixed(code string, start int) bool {
	const prefix = "document."
	if start < len(prefix) || code[start-len(prefix):start] != prefix {
		return false
	}
	return receiverOK(code, start-len(prefix))
}

// isJavaScriptURI applies WHATWG URL cleanup (leading C0/
// space strip, tab/LF/CR removal; NBSP is not stripped)
// and reports a javascript: scheme.
func isJavaScriptURI(raw string) bool {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = wsStripReplacer.Replace(raw)
	return len(raw) >= len("javascript:") &&
		strings.EqualFold(raw[:len("javascript:")], "javascript:")
}

// executableCode extracts lexed JS from a body: script
// elements with a JS type and no src, plus inline event
// handlers; a non-HTML body is one script. It also
// reports a javascript: URI in a real href/src/action/
// formaction attribute.
func executableCode(body string) (code string, jsURI bool) {
	return executableCodeDepth(body, 0)
}

func executableCodeDepth(body string, depth int) (code string, jsURI bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if !strings.HasPrefix(trimmed, "<") {
		lexed, _ := lexJS(body)
		return lexed, false
	}
	var parts []string
	scanTags(body, func(tag htmlTag) {
		if tag.name == "template" {
			// Only the element's own handlers run; its
			// href/srcdoc attributes are inert (wave45).
			for attr, value := range tag.attrs {
				if eventHandlerAttrs[attr] {
					parts = append(parts, value)
				}
			}
			return
		}
		for _, attr := range []string{"href", "xlink:href", "src", "action", "formaction"} {
			if v, ok := tag.attrs[attr]; ok && isJavaScriptURI(v) {
				jsURI = true
			}
		}
		// <object data="javascript:..."> loads as a document.
		if tag.name == "object" {
			if v, ok := tag.attrs["data"]; ok && isJavaScriptURI(v) {
				jsURI = true
			}
		}
		if tag.name == "script" {
			if _, hasSrc := tag.attrs["src"]; !hasSrc &&
				executableScriptType(tag.attrs["type"]) {
				parts = append(parts, tag.content)
			}
			// A script element's own click handler is
			// live even though its content is code.
			for attr, value := range tag.attrs {
				if eventHandlerAttrs[attr] {
					parts = append(parts, value)
				}
			}
			return
		}
		for attr, value := range tag.attrs {
			if eventHandlerAttrs[attr] {
				parts = append(parts, value)
			}
		}
		// srcdoc is a nested document the browser runs,
		// but only on an iframe and only when a sandbox
		// (first duplicate attribute wins) still allows
		// scripts (2026-12-29c).
		if depth < 2 && tag.name == "iframe" && srcdocScriptsAllowed(tag.attrs) {
			if srcdoc, ok := tag.attrs["srcdoc"]; ok && srcdoc != "" {
				inner, innerURI := executableCodeDepth(srcdoc, depth+1)
				parts = append(parts, inner)
				if innerURI {
					jsURI = true
				}
			}
		}
	})
	lexed, _ := lexJS(strings.Join(parts, "\n;\n"))
	return lexed, jsURI
}

// srcdocScriptsAllowed reports whether an iframe's
// sandbox attribute (absent, or carrying allow-scripts)
// lets srcdoc scripts run.
func srcdocScriptsAllowed(attrs map[string]string) bool {
	sandbox, ok := attrs["sandbox"]
	if !ok {
		return true
	}
	for _, token := range strings.FieldsFunc(sandbox, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	}) {
		if strings.EqualFold(token, "allow-scripts") {
			return true
		}
	}
	return false
}

// Entry is one aggregated domsink signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Sinks      []string
	Sources    []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Scrub even hand-built entries: a secret-shaped
	// method, identity, template segment or sink/source
	// name must never print.
	method := normalizeMethod(e.Method)
	template := scrubTemplate(e.Template)
	seenID := map[string]bool{}
	var cleanIDs []string
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" && !seenID[label] {
			seenID[label] = true
			cleanIDs = append(cleanIDs, label)
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	sinks := strings.Join(scrubNames(e.Sinks), ", ")
	sources := strings.Join(scrubNames(e.Sources), ", ")
	hits := reviewClampHits(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictSourceAndSink:
		return fmt.Sprintf("%s %s serves a body with DOM source(s) %s and sink(s) %s — possible DOM XSS flow; %d hit(s), identities %s, statuses %v — signal only: co-occurrence does not prove data flow or absence of sanitisation; fix if confirmed: prefer textContent, sanitise with DOMPurify before any HTML sink, and validate source data",
			method, template, sources, sinks, hits, ids, statuses)
	case VerdictJavaScriptURI:
		return fmt.Sprintf("%s %s serves a javascript: URI in a link/frame attribute — script runs in page origin on activation; %d hit(s), identities %s, statuses %v — signal only: confirm the URI is first-party and deliberate; fix if not: remove javascript: URIs and bind click handlers in script under CSP",
			method, template, hits, ids, statuses)
	case VerdictEvalFamily:
		return fmt.Sprintf("%s %s serves a body with code-execution sink(s) %s — any data reaching them runs as code; %d hit(s), identities %s, statuses %v — signal only: confirm no untrusted data reaches them; fix if confirmed: remove eval/new Function/string timers, pass functions instead of strings, and enforce a CSP without unsafe-eval",
			method, template, sinks, hits, ids, statuses)
	case VerdictSinkOnly:
		return fmt.Sprintf("%s %s serves a body with DOM sink(s) %s and no known source in the same body; %d hit(s), identities %s, statuses %v",
			method, template, sinks, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s serves a body with DOM sink(s) %s; %d hit(s), identities %s, statuses %v — verdict not recognised, cannot be judged from the recording alone",
			method, template, sinks, hits, ids, statuses)
	}
}

// Analyze inventories DOM sink/source shapes in served
// bodies, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		sinks      map[string]bool
		sources    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, sinks, sources []string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, reviewOriginKey(ex.URL), template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				sinks:      map[string]bool{},
				sources:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		for _, s := range sinks {
			g.sinks[s] = true
		}
		for _, s := range sources {
			g.sources[s] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		code, jsURI := executableCode(body)
		sinks, evalSinks, sources := detect(code)
		if len(sinks) == 0 && !jsURI {
			continue
		}
		template := templateOf(ex.URL)
		if jsURI {
			add(ex, template, VerdictJavaScriptURI, true, []string{"javascript-uri"}, nil)
		}
		if len(sinks) == 0 {
			continue
		}
		if len(evalSinks) > 0 {
			add(ex, template, VerdictEvalFamily, true, evalSinks, sources)
		}
		if len(sources) > 0 {
			add(ex, template, VerdictSourceAndSink, true, sinks, sources)
		} else if len(evalSinks) < len(sinks) {
			// Quiet only for the non-eval sinks; a body
			// whose sinks are all eval-family is already
			// covered by the loud verdict above.
			evalSet := map[string]bool{}
			for _, s := range evalSinks {
				evalSet[s] = true
			}
			var htmlSinks []string
			for _, s := range sinks {
				if !evalSet[s] {
					htmlSinks = append(htmlSinks, s)
				}
			}
			add(ex, template, VerdictSinkOnly, false, htmlSinks, nil)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Sinks = sortedKeys(g.sinks)
		g.entry.Sources = sortedKeys(g.sources)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		parts = append(parts, displaySegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// normalizeLabel folds an identity label for aggregation
// and display: lookalike/format spellings aggregate with
// the plain form, secret/email-shaped labels render
// {redacted}~hash (distinct labels stay distinct), and
// long labels cap with a hash suffix. First field wins,
// so padding can never inject a detail line.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, label)
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || emailShaped(label) ||
		reviewLabelShaped(label) {
		return "{redacted}~" + hashSuffix(label)
	}
	if utf8.RuneCountInString(label) > 128 {
		return string([]rune(label)[:128]) + "~" + hashSuffix(label)
	}
	return label
}

// normalizeMethod canonicalises a recorded method:
// lookalike/format spellings aggregate with the plain
// form; secret-shaped, oversized or non-method-shaped
// values render {redacted} instead of printing.
func normalizeMethod(method string) string {
	folded := strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, method)
	folded = strings.ToUpper(folded)
	if folded == "" {
		return ""
	}
	if containsSecretShape(folded) || len(folded) > 32 {
		return "{redacted}"
	}
	for _, r := range folded {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return folded
}

// cleanSegment strips control/format characters from a
// path segment and folds lookalikes, so bidi/fullwidth
// spellings aggregate with the plain route.
func cleanSegment(seg string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, seg)
}

var credentialSegmentNames = map[string]bool{
	"user": true, "username": true, "password": true,
	"passwd": true, "pwd": true, "token": true,
	"secret": true, "auth": true, "session": true,
	"api-key": true, "apikey": true, "access-token": true,
}

// displaySegment renders one template segment: credential
// name=value/name:value pairs keep the name only, secret
// shapes and oversized segments redact, ID shapes fold.
func displaySegment(seg string) string {
	if i := strings.IndexAny(seg, "=:"); i > 0 &&
		credentialSegmentNames[strings.ToLower(seg[:i])] {
		return strings.ToLower(seg[:i]) + "={redacted}"
	}
	if containsSecretShape(seg) || utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if isIDShaped(seg) {
		return "{id}"
	}
	if folded, ok := reviewSegment(seg); ok {
		return folded
	}
	return models.FoldPathSegment(seg)
}

// scrubTemplate applies displaySegment to a stored
// template (hand-built entries included).
func scrubTemplate(template string) string {
	parts := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg = cleanSegment(seg); seg != "" {
			parts = append(parts, displaySegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// scrubNames drops secret/format material from sink and
// source names (fixed vocabulary from Analyze; hand-built
// entries are not trusted).
func scrubNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = cleanSegment(name)
		if containsSecretShape(name) || utf8.RuneCountInString(name) > 64 {
			name = "{redacted}"
		}
		out = append(out, name)
	}
	return reviewDedupeStrings(out)
}

func emailShaped(s string) bool {
	at := strings.Index(s, "@")
	return at > 0 && at < len(s)-1
}

func hashSuffix(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// isFormatRune reports Unicode format/bidi/variation
// characters that must never ride into a report or split
// an identity/route spelling.
func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad, r == 0x061c, r == 0x180e, r == 0xfeff:
		return true
	case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x206f,
		r >= 0xfe00 && r <= 0xfe0f:
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

func foldLookalike(r rune) rune {
	if folded := foldExtraLetter(r); folded != r {
		return folded
	}
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "glpat-",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		for i := strings.Index(lowered, prefix); i >= 0; {
			// Bare "sk-" inside a word (task-force) is
			// route vocabulary, not a credential.
			if prefix != "sk-" || i == 0 ||
				!(lowered[i-1] >= 'a' && lowered[i-1] <= 'z') {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isASCIIAlnum(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// eventHandlerAttrs is the standard HTML event-handler
// content attribute set; other on* attributes are inert.
var eventHandlerAttrs = map[string]bool{
	"onabort": true, "onafterprint": true,
	"onanimationcancel": true, "onanimationend": true,
	"onanimationiteration": true, "onanimationstart": true,
	"onauxclick": true, "onbeforeinput": true,
	"onbeforematch": true, "onbeforeprint": true,
	"onbeforetoggle": true, "onbeforeunload": true,
	"onblur": true, "oncancel": true, "oncanplay": true,
	"oncanplaythrough": true, "onchange": true,
	"onclick": true, "onclose": true,
	"oncontentvisibilityautostatechange": true,
	"oncontextlost":                      true, "oncontextmenu": true,
	"oncontextrestored": true, "oncopy": true,
	"oncuechange": true, "oncut": true, "ondblclick": true,
	"ondrag": true, "ondragend": true, "ondragenter": true,
	"ondragleave": true, "ondragover": true,
	"ondragstart": true, "ondrop": true,
	"ondurationchange": true, "onemptied": true,
	"onended": true, "onenterpictureinpicture": true,
	"onerror": true, "onfocus": true, "onfocusin": true,
	"onfocusout": true, "onformdata": true,
	"ongotpointercapture": true, "onhashchange": true,
	"oninput": true, "oninvalid": true, "onkeydown": true,
	"onkeypress": true, "onkeyup": true,
	"onlanguagechange": true, "onleavepictureinpicture": true,
	"onload": true, "onloadeddata": true,
	"onloadedmetadata": true, "onloadstart": true,
	"onlostpointercapture": true, "onmessage": true,
	"onmessageerror": true, "onmousedown": true,
	"onmouseenter": true, "onmouseleave": true,
	"onmousemove": true, "onmouseout": true,
	"onmouseover": true, "onmouseup": true,
	"onoffline": true, "ononline": true, "onpagehide": true,
	"onpageshow": true, "onpaste": true, "onpause": true,
	"onplay": true, "onplaying": true,
	"onpointercancel": true, "onpointerdown": true,
	"onpointerenter": true, "onpointerleave": true,
	"onpointermove": true, "onpointerout": true,
	"onpointerover": true, "onpointerrawupdate": true,
	"onpointerup": true, "onpopstate": true,
	"onprogress": true, "onratechange": true,
	"onreadystatechange": true, "onrejectionhandled": true,
	"onreset": true, "onresize": true, "onscroll": true,
	"onscrollend": true, "onsearch": true,
	"onsecuritypolicyviolation": true, "onseeked": true,
	"onseeking": true, "onselect": true, "onshow": true,
	"onslotchange": true, "onstalled": true,
	"onstorage": true, "onsubmit": true, "onsuspend": true,
	"ontimeupdate": true, "ontoggle": true,
	"ontouchcancel": true, "ontouchend": true,
	"ontouchmove": true, "ontouchstart": true,
	"ontransitioncancel": true, "ontransitionend": true,
	"ontransitionrun": true, "ontransitionstart": true,
	"onunhandledrejection": true, "onunload": true,
	"onvolumechange": true, "onwaiting": true,
	"onwheel": true,
}
