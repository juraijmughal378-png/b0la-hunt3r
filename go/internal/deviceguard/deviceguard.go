// Package deviceguard inventories powerful-device API
// shapes in recorded HTML/JS bodies: Web Bluetooth,
// WebUSB, Web Serial and WebHID device requests,
// geolocation position reads, and camera/microphone
// capture via getUserMedia.
//
// Why it matters: these APIs hand a page physical-world
// access — nearby Bluetooth/USB/serial/HID devices, the
// user's precise location, their camera and microphone.
// Browsers gate them behind secure contexts and user
// permission, so on an https page the shape is an
// inventory item a reviewer should consciously approve.
// The same call served over plain http is the loud
// shape: the code expects a powerful capability in a
// context where the page itself can be rewritten in
// transit, and any deployment that makes it work there
// (flags, wrappers, kiosk shells) inherits that risk.
//
// Verdicts:
//   - deviceguard_insecure_context_api (loud): a listed
//     API used by a page served over http:// (loopback
//     hosts excluded — browsers treat them as secure).
//   - deviceguard_powerful_api (quiet): a listed API
//     used by an https (or loopback) page.
//
// API category shapes are recorded; device names,
// positions and stream data never are (none are in the
// recorded body). Signals, not findings: the call may
// sit behind a user gesture and a permission prompt,
// exactly as designed — a human confirms the need.
package deviceguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictInsecureContextAPI = "deviceguard_insecure_context_api"
	VerdictPowerfulAPI        = "deviceguard_powerful_api"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated deviceguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// singleLine folds line-breaking and control characters
// to spaces so no field can inject a line into Detail.
func singleLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	e = review28cCleanEntry(e)
	ids := singleLine(strings.Join(e.Identities, ", "))
	shapes := singleLine(strings.Join(e.Shapes, ", "))
	method := singleLine(e.Method)
	template := singleLine(e.Template)
	switch e.Verdict {
	case VerdictInsecureContextAPI:
		return fmt.Sprintf("%s %s uses a powerful device API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run inherits that risk; signal only: browsers normally block these APIs outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses a powerful device API (%s) — physical-world access (devices, location, camera/microphone) a reviewer should consciously approve; signal only: permission prompts may gate it as designed; %d hit(s), identities %s, statuses %v",
			method, template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories powerful-device API shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		origin := review28cOriginKey(page)
		add := func(verdict string, loud bool, shape string) {
			method := review28cMethod(ex.Method)
			key := strings.Join([]string{origin, method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			if label := review28cLabel(ex.IdentityLabel); label != "" {
				g.identities[label] = true
			}
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		if a, b := strings.Join(out[i].Identities, "\x00"),
			strings.Join(out[j].Identities, "\x00"); a != b {
			return a < b
		}
		return out[i].Hits < out[j].Hits
	})
	return out
}

// apiPatterns maps each powerful-API call shape to its
// category shape. Serial's entry point is requestPort;
// the others request a device. Patterns require a real
// global reference (a window/globalThis/self/top/parent/
// frames/opener qualifier chain, a frame index, or
// document.defaultView; no identifier character or dot
// before it; a parenthesised qualifier, navigator or
// API object still counts); bracket access and optional
// chaining are normalised by lexJS. Invocation may be
// direct, parenthesised, a tagged template, or via
// .call/.apply/.bind (wave 14: those spellings previously
// evaded every pattern), and the legacy vendor-prefixed
// getUserMedia spellings are the same camera/microphone
// capture. Reflect.apply and tracked aliases /
// destructured API objects are matched in scanCode
// (wave 44 second pass: they previously evaded, while a
// shadowed navigator/qualifier was counted).
const qualifierChain = `(?:(?:window|globalThis|self|top|parent|frames|opener)\s*\)*\s*(?:\[\s*[0-9]+\s*\]\s*\)*\s*)?\.\s*)*`

const globalPrefix = `(?:^|[^\w$.])` + qualifierChain +
	`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator\s*\)*\s*\.\s*`

// callSuffix is an invocation: direct, parenthesised,
// .call/.apply/.bind, or a tagged template (the lexer
// leaves a placeholder where the template literal was,
// directly after the method name).
const callSuffix = `\)*\s*(?:\.\s*(?:call|apply|bind)\s*)?\)*\s*(?:\(|\x01[0-9]+\x02)`

var apiPatterns = []struct {
	re    *regexp.Regexp
	shape string
}{
	{regexp.MustCompile(globalPrefix + `bluetooth\s*\)*\s*\.\s*requestDevice` + callSuffix), "bluetooth:requestDevice"},
	{regexp.MustCompile(globalPrefix + `usb\s*\)*\s*\.\s*requestDevice` + callSuffix), "usb:requestDevice"},
	{regexp.MustCompile(globalPrefix + `hid\s*\)*\s*\.\s*requestDevice` + callSuffix), "hid:requestDevice"},
	{regexp.MustCompile(globalPrefix + `serial\s*\)*\s*\.\s*requestPort` + callSuffix), "serial:requestPort"},
	{regexp.MustCompile(globalPrefix + `serial\s*\)*\s*\.\s*requestDevice` + callSuffix), "serial:requestDevice"},
	{regexp.MustCompile(globalPrefix + `geolocation\s*\)*\s*\.\s*getCurrentPosition` + callSuffix), "geolocation:getCurrentPosition"},
	{regexp.MustCompile(globalPrefix + `geolocation\s*\)*\s*\.\s*watchPosition` + callSuffix), "geolocation:watchPosition"},
	{regexp.MustCompile(globalPrefix + `mediaDevices\s*\)*\s*\.\s*getUserMedia` + callSuffix), "mediaDevices:getUserMedia"},
	{regexp.MustCompile(globalPrefix + `(?:webkit|moz|ms)GetUserMedia` + callSuffix), "mediaDevices:getUserMedia"},
	{regexp.MustCompile(globalPrefix + `getUserMedia` + callSuffix), "mediaDevices:getUserMedia"},
}

// apiShape validates an (object, method) pair and returns
// its category shape, or "" for a combination that is not
// a listed powerful API.
func apiShape(object, method string) string {
	switch object {
	case "bluetooth", "usb", "hid":
		if method == "requestDevice" {
			return object + ":requestDevice"
		}
	case "serial":
		if method == "requestPort" || method == "requestDevice" {
			return "serial:" + method
		}
	case "geolocation":
		if method == "getCurrentPosition" || method == "watchPosition" {
			return "geolocation:" + method
		}
	case "mediaDevices":
		if method == "getUserMedia" {
			return "mediaDevices:getUserMedia"
		}
	}
	return ""
}

const apiObjectAlt = `(bluetooth|usb|hid|serial|geolocation|mediaDevices)`
const apiMethodAlt = `(requestDevice|requestPort|getCurrentPosition|watchPosition|getUserMedia)`

var (
	// Reflect.apply(navigator.bluetooth.requestDevice, …)
	// and the legacy getUserMedia spelling.
	reflectRe = regexp.MustCompile(
		`(?:^|[^\w$.])` + qualifierChain + `Reflect\s*\)*\s*\.\s*apply\s*\(\s*\(?\s*` +
			`(?:` + qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator\s*\)*\s*\.\s*` +
			`(?:` + apiObjectAlt + `\s*\)*\s*\.\s*` + apiMethodAlt +
			`|((?:webkit|moz|ms)GetUserMedia|getUserMedia))\b` +
			`|([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` + apiMethodAlt + `\b` +
			`|([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` + apiObjectAlt +
			`\s*\)*\s*\.\s*` + apiMethodAlt + `\b)`)
	// Alias assignment / invalidation events.
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=(?:[^=>]|$)`)
	aliasCompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=|\*\*=|<<=|>>=|>>>=|&=|\|=|\^=)` +
			`|(?:\+\+|--)\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	// RHS spellings that keep the navigator / API object
	// itself as the assigned value.
	aliasNavRHSRe = regexp.MustCompile(
		`^\s*\(?\s*(` + qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator)\s*\)*\s*` +
			`(?:\|\||\?\?|[;,\]\)}]|:|$)`)
	aliasAPIRHSRe = regexp.MustCompile(
		`^\s*\(?\s*(` + qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator)\s*\)*\s*\.\s*` +
			apiObjectAlt + `\s*\)*\s*(?:\|\||\?\?|[;,\]\)}]|:|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*(?:\|\||\?\?|[;,\]\)}]|:|$)`)
	aliasObjCopyRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` +
			apiObjectAlt + `\s*\)*\s*(?:\|\||\?\?|[;,\]\)}]|:|$)`)
	destructureRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s*|\(\s*)\{((?:[^{}]|\{[^{}]*\})*)\}\s*=\s*` +
			`(` + qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator\b` +
			`|([A-Za-z_$][A-Za-z0-9_$]*)\b)`)
	// Uses through an alias name.
	aliasNavUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` + apiObjectAlt +
			`\s*\)*\s*\.\s*` + apiMethodAlt + callSuffix)
	aliasNavLegacyUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*((?:webkit|moz|ms)GetUserMedia|getUserMedia)` +
			callSuffix)
	aliasAPIUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` + apiMethodAlt + callSuffix)
	chainWordRe = regexp.MustCompile(`[A-Za-z]+`)
)

// scan inventories one body: executable snippets only,
// lexed so quoted/commented code is inert.
// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (navigator itself, a global
// qualifier for a bracket-concatenated name, a \u escape
// spelling one, an HTML entity in a handler, or a
// javascript:/srcdoc surface whose code may be encoded);
// bodies without any cannot match, so skip the lex
// entirely. Wave 44: top/parent/frames/opener were
// qualifiers in the patterns but missing here, so
// top['nav'+'igator']… was skipped before matching.
var scanNeedles = []string{
	"navigator", "window", "globalthis", "self", "top",
	"parent", "frames", "opener", "defaultview", "reflect",
	"javascript:", "srcdoc", `\u`, "&",
}

func mayContain(body string) bool {
	lower := strings.ToLower(body)
	for _, needle := range scanNeedles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(shape string) {
		if insecure {
			add(VerdictInsecureContextAPI, true, shape)
		} else {
			add(VerdictPowerfulAPI, false, shape)
		}
	}
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		code, literals = review29bNormalize(code, literals)
		_ = literals
		scanCode(code, emit)
	}
}

// scanCode inventories one lexed snippet: direct calls,
// Reflect.apply spellings, and uses through a tracked
// alias (const nav = navigator, const bt =
// navigator.bluetooth, const {usb: u} = navigator, and
// copies of those). A use counts only while the alias
// still holds the object: a later reassignment to
// anything else, or a compound assignment, ends it. A
// shadowed navigator/qualifier (a local binding of that
// name) stays quiet.
func scanCode(code string, emit func(shape string)) {
	shadowed := shadowedGlobals(code)
	for _, pattern := range apiPatterns {
		for _, match := range pattern.re.FindAllString(code, -1) {
			if !matchShadowed(match, shadowed) {
				emit(pattern.shape)
			}
		}
	}
	events := aliasEvents(code, shadowed)
	scanExtractedMethods(code, shadowed, events, emit)
	// Reflect.apply forms (direct and through an alias).
	for _, m := range reflectRe.FindAllStringSubmatchIndex(code, -1) {
		match := code[m[0]:m[1]]
		if reflectShadowed(match, shadowed) {
			continue
		}
		switch {
		case m[2] >= 0: // direct object.method
			if shape := apiShape(code[m[2]:m[3]], code[m[4]:m[5]]); shape != "" &&
				!matchShadowed(match, shadowed) {
				emit(shape)
			}
		case m[6] >= 0: // direct legacy getUserMedia
			if !matchShadowed(match, shadowed) {
				emit("mediaDevices:getUserMedia")
			}
		case m[8] >= 0: // alias object.method
			name := code[m[8]:m[9]]
			if kind := aliasKindAt(events, name, m[0]); kind != "" &&
				kind != "navigator" {
				if shape := apiShape(kind, code[m[10]:m[11]]); shape != "" {
					emit(shape)
				}
			}
		case m[12] >= 0: // alias navigator object.method
			name := code[m[12]:m[13]]
			if aliasKindAt(events, name, m[0]) == "navigator" {
				if shape := apiShape(code[m[14]:m[15]], code[m[16]:m[17]]); shape != "" {
					emit(shape)
				}
			}
		}
	}
	// Alias uses. A name preceded by a dot or identifier
	// character is a property of something else, not the
	// alias binding.
	precededOK := func(pos int) bool {
		if pos == 0 {
			return true
		}
		c := code[pos-1]
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '$' || c == '.')
	}
	for _, m := range aliasNavUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if name == "navigator" || !precededOK(m[2]) {
			continue // direct form already counted above
		}
		if aliasKindAt(events, name, m[0]) == "navigator" {
			if shape := apiShape(code[m[4]:m[5]], code[m[6]:m[7]]); shape != "" {
				emit(shape)
			}
		}
	}
	for _, m := range aliasNavLegacyUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if name == "navigator" || !precededOK(m[2]) {
			continue
		}
		if aliasKindAt(events, name, m[0]) == "navigator" {
			emit("mediaDevices:getUserMedia")
		}
	}
	for _, m := range aliasAPIUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if name == "navigator" || !precededOK(m[2]) {
			continue
		}
		if kind := aliasKindAt(events, name, m[0]); kind != "" &&
			kind != "navigator" {
			if shape := apiShape(kind, code[m[4]:m[5]]); shape != "" {
				emit(shape)
			}
		}
	}
}

// aliasEvent is one point where a name starts (kind !=
// "") or stops (kind == "") holding the navigator or an
// API object (kind is "navigator" or the object name).
type aliasEvent struct {
	pos  int
	kind string
}

func aliasEvents(code string, shadowed map[string]bool) map[string][]aliasEvent {
	events := map[string][]aliasEvent{}
	add := func(name string, pos int, kind string) {
		if name == "navigator" || name == "window" ||
			name == "globalThis" || name == "self" ||
			name == "top" || name == "parent" ||
			name == "frames" || name == "opener" ||
			name == "Reflect" || name == "document" {
			return
		}
		events[name] = append(events[name], aliasEvent{pos, kind})
	}
	// Destructured API objects: const {bluetooth: bt} =
	// navigator / = navAlias.
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		fromNav := m[6] < 0
		if fromNav && matchShadowed(code[m[4]:m[5]], shadowed) {
			continue
		}
		if !fromNav && aliasKindAt(events, code[m[6]:m[7]], m[0]) != "navigator" {
			// The source may be an alias assigned later in
			// the snippet text than this scan order; the
			// assignment pass below has not run yet, so
			// re-check after it via a second pass marker:
			// handled by destructureFromAlias below.
			continue
		}
		for _, binding := range destructureBindings(code[m[2]:m[3]]) {
			add(binding.name, m[0], binding.object)
		}
	}
	// Assignments in source order, so a copy of an alias
	// resolves against the state at that point.
	type assign struct {
		name string
		pos  int
		rhs  string
		log  string
	}
	var assigns []assign
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		// The match consumes one byte past '='; the RHS
		// starts just after '=' itself.
		eq := strings.IndexByte(code[m[0]:m[1]], '=')
		assigns = append(assigns, assign{
			name: code[m[2]:m[3]], pos: m[0],
			rhs: code[m[0]+eq+1:],
			log: submatch(code, m, 2),
		})
	}
	sort.Slice(assigns, func(i, j int) bool { return assigns[i].pos < assigns[j].pos })
	for _, a := range assigns {
		kind := ""
		switch {
		case aliasNavRHSRe.MatchString(a.rhs):
			if m := aliasNavRHSRe.FindStringSubmatch(a.rhs); m != nil &&
				!matchShadowed(m[1], shadowed) {
				kind = "navigator"
			}
		case aliasAPIRHSRe.MatchString(a.rhs):
			if m := aliasAPIRHSRe.FindStringSubmatch(a.rhs); m != nil &&
				!matchShadowed(m[1], shadowed) {
				kind = m[2]
			}
		case aliasObjCopyRHSRe.MatchString(a.rhs):
			if m := aliasObjCopyRHSRe.FindStringSubmatch(a.rhs); m != nil &&
				aliasKindAt(events, m[1], a.pos) == "navigator" {
				kind = m[2]
			}
		case aliasCopyRHSRe.MatchString(a.rhs):
			if m := aliasCopyRHSRe.FindStringSubmatch(a.rhs); m != nil {
				kind = aliasKindAt(events, m[1], a.pos)
			}
		}
		// ||= / ??= / &&= only assign conditionally; the
		// alias holds only if the RHS is the object and
		// the name was nullish/falsy before — not provable
		// here, so a logical assignment ends tracking
		// unless it re-assigns the same kind.
		if a.log != "" && kind != aliasKindAt(events, a.name, a.pos) {
			kind = ""
		}
		add(a.name, a.pos, kind)
	}
	// Second destructure pass for sources that are
	// themselves aliases (now that assignments are known).
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		if m[6] < 0 {
			continue // from navigator: done above
		}
		if aliasKindAt(events, code[m[6]:m[7]], m[0]) != "navigator" {
			continue
		}
		for _, binding := range destructureBindings(code[m[2]:m[3]]) {
			add(binding.name, m[0], binding.object)
		}
	}
	for _, m := range aliasCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		name := submatch(code, m, 1)
		if name == "" {
			name = submatch(code, m, 2)
		}
		add(name, m[0], "")
	}
	for name := range events {
		evs := events[name]
		sort.Slice(evs, func(i, j int) bool { return evs[i].pos < evs[j].pos })
		events[name] = evs
	}
	return events
}

func submatch(code string, m []int, group int) string {
	if group*2+1 >= len(m) || m[group*2] < 0 {
		return ""
	}
	return code[m[group*2]:m[group*2+1]]
}

// aliasKindAt returns what name held just before pos.
func aliasKindAt(events map[string][]aliasEvent, name string, pos int) string {
	kind, best := "", -1
	for _, ev := range events[name] {
		if ev.pos < pos && ev.pos >= best {
			best, kind = ev.pos, ev.kind
		}
	}
	return kind
}

type destructureBinding struct{ object, name string }

// destructureBindings extracts API-object bindings from
// an object-destructure body: {bluetooth, usb: u} binds
// bluetooth and u. Nested patterns and defaults on the
// object itself do not bind the object.
func destructureBindings(body string) []destructureBinding {
	var out []destructureBinding
	for _, part := range splitTopLevel(body) {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "...") {
			continue
		}
		object, rest := part, ""
		if i := strings.Index(part, ":"); i >= 0 {
			object, rest = strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
		}
		if apiShape(object, "requestDevice") == "" &&
			object != "serial" && object != "geolocation" &&
			object != "mediaDevices" {
			continue
		}
		name := object
		if rest != "" {
			if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
				continue
			}
			name = rest
			if i := strings.Index(name, "="); i >= 0 {
				name = strings.TrimSpace(name[:i])
			}
		} else if i := strings.Index(name, "="); i >= 0 {
			continue // {bluetooth = fallback}: may not be the API
		}
		if identRe.MatchString(name) {
			out = append(out, destructureBinding{object, name})
		}
	}
	return out
}

func splitTopLevel(body string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, body[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, body[start:])
}

// matchShadowed reports whether a direct match's global
// reference is a local binding: a shadowed qualifier in
// its chain, a shadowed document, or a bare navigator
// when navigator itself is shadowed.
func matchShadowed(match string, shadowed map[string]bool) bool {
	if len(shadowed) == 0 {
		return false
	}
	qualified := false
	for _, word := range chainWordRe.FindAllString(match, -1) {
		switch word {
		case "window", "globalThis", "self", "top", "parent",
			"frames", "opener", "document", "defaultView":
			qualified = true
			if shadowed[word] {
				return true
			}
		case "navigator":
			if !qualified && shadowed["navigator"] {
				return true
			}
			return false
		}
	}
	return false
}

func reflectShadowed(match string, shadowed map[string]bool) bool {
	if len(shadowed) == 0 {
		return false
	}
	qualified := false
	for _, word := range chainWordRe.FindAllString(match, -1) {
		if word == "Reflect" {
			return !qualified && shadowed["Reflect"]
		}
		switch word {
		case "window", "globalThis", "self", "top", "parent",
			"frames", "opener":
			qualified = true
			if shadowed[word] {
				return true
			}
		}
	}
	return false
}

// Precompiled shadow patterns, so a body with thousands
// of snippets does not recompile them per snippet.
var qualifierShadowRes = func() map[string][]*regexp.Regexp {
	out := map[string][]*regexp.Regexp{}
	for _, name := range []string{
		"window", "globalThis", "self", "top", "parent",
		"frames", "opener", "Reflect", "document",
	} {
		for _, pat := range []string{
			`\b(?:const|let|var|function|class)\s*\*?\s*` + name + `\b`,
			`(?:^|[;,{])\s*` + name + `\s*=(?:[^=>]|$)`,
			`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?` + name + `\s+(?:of|in)\b`,
		} {
			out[name] = append(out[name], regexcache.MustCompile(pat))
		}
	}
	return out
}()

var navigatorDerivedRes = []*regexp.Regexp{
	regexp.MustCompile(
		`(?:\b(?:const|let|var)\s+|(?:^|[;,{])\s*)navigator\s*=\s*` +
			qualifierChain + `navigator\b`),
	regexp.MustCompile(
		`\b(?:const|let|var)\s*\{[^{}]*\bnavigator\s*(?:,[^{}]*)?\}\s*=\s*` +
			`(?:window|globalThis|self|top|parent|frames|opener)\b`),
}

var navigatorShadowRes = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, pat := range []string{
		`\b(?:const|let|var|function|class)\s*\*?\s*navigator\b`,
		`(?:^|[;,{])\s*navigator\s*=(?:[^=>]|$)`,
		`\bnavigator\s*=>`,
		`\(\s*(?:[^()]*,\s*)?navigator\s*(?:,[^()]*)?\)\s*=>`,
		`\bfunction\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^()]*\bnavigator\b[^()]*\)`,
		`\bcatch\s*\(\s*navigator\s*\)`,
		`\bimport\s+navigator\b`,
		`\bimport\s*\{[^}]*\bas\s+navigator\b`,
		`\bimport\s*\*\s*as\s+navigator\b`,
		`\bimport\s*\{[^}]*\bnavigator\s*[,}]`,
		`\bfor\s*\(\s*(?:(?:const|let|var)\s+)?navigator\s+(?:of|in)\b`,
		`\b(?:const|let|var)\s*\{[^{}]*\bnavigator\s*[,}:]`,
	} {
		out = append(out, regexcache.MustCompile(pat))
	}
	return out
}()

// shadowedGlobals reports navigator / qualifier / Reflect
// / document names bound to something other than the
// global in this snippet. Qualifiers count as shadowed
// only on an explicit declaration or assignment, so an
// IIFE window parameter stays live; navigator also
// shadows as a parameter, catch or import binding. A
// navigator derived from the global itself (const
// navigator = window.navigator, const {navigator} =
// window) is the global, not a shadow.
func shadowedGlobals(code string) map[string]bool {
	shadowed := map[string]bool{}
	for name, res := range qualifierShadowRes {
		for _, re := range res {
			if re.MatchString(code) {
				shadowed[name] = true
				break
			}
		}
	}
	for _, re := range navigatorDerivedRes {
		if re.MatchString(code) {
			return shadowed
		}
	}
	for _, re := range navigatorShadowRes {
		if re.MatchString(code) {
			shadowed["navigator"] = true
			break
		}
	}
	return shadowed
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included) and
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling) and inet_aton spellings of 127/8.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

// isAtonLoopback reports whether host is an inet_aton
// spelling of a 127/8 address (127.1, 0x7f000001,
// 0177.0.0.1, 2130706433), which browsers normalise to
// dotted decimal and treat as a secure context. Part
// bounds follow the browser IPv4 parser: non-final
// parts are single bytes and the final part fills the
// remaining bytes, so an overflowing spelling is a
// (loud) domain name, not loopback.
func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
		values[i] = n
	}
	if len(parts) == 1 {
		return values[0]>>24 == 127
	}
	return values[0] == 127
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// normalizeLabel folds identity padding: control and
// zero-width characters drop and whitespace runs
// collapse, so padded spellings of one identity
// aggregate together and a label cannot inject lines
// into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod upper-cases a method and drops
// whitespace, control and zero-width characters in it,
// so padded spellings aggregate with the clean one.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f ||
			r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := parsePage(raw)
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
		// A percent-encoded control character in a
		// segment must not inject a Detail line.
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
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
