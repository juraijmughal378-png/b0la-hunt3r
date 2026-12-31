// Package batteryguard inventories Battery Status shapes in recorded
// HTML/JS bodies: navigator.getBattery.
//
// Why it matters: Battery level and timing were a proven fingerprinting
// vector, which is why most browsers removed the API; a page
// still reading it is either legacy or fingerprinting, and
// either way a reviewer should see it.
//
// Verdicts:
//   - batteryguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - batteryguard_get_battery (quiet): navigator.getBattery shape.
//   - batteryguard_manager (quiet): BatteryManager shape.
//   - batteryguard_change_event (quiet): BatteryManager change-event shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package batteryguard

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
	VerdictInsecureContext = "batteryguard_insecure_context"
	VerdictGetBattery      = "batteryguard_get_battery"
	VerdictManager         = "batteryguard_manager"
	VerdictChangeEvent     = "batteryguard_change_event"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated batteryguard signal. Shapes carries
// category shapes only — never values or URLs.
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

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapeList := make([]string, 0, len(e.Shapes))
	for _, sh := range e.Shapes {
		if strings.HasPrefix(sh, "BatteryManager.") && reviewScrubShape(strings.TrimPrefix(sh, "BatteryManager.")) != "{redacted}" {
			shapeList = append(shapeList, sh)
		} else {
			shapeList = append(shapeList, reviewShapes([]string{sh}, "navigator.getBattery", "BatteryManager")...)
		}
	}
	shapes := strings.Join(shapeList, ", ")
	method := reviewMethod(e.Method)
	template := reviewScrubTemplate(e.Template)
	hits := reviewClampNonNeg(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Battery Status (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
	if e.Verdict != VerdictGetBattery && e.Verdict != VerdictManager && e.Verdict != VerdictChangeEvent {
		return fmt.Sprintf("%s %s carries an unjudged %s signal (%s) — no verdict is claimed; %d hit(s), identities %s, statuses %v",
			method, template, "Battery Status", shapes, hits, ids, statuses)
	}
	return fmt.Sprintf("%s %s uses Battery Status (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		method, template, shapes, hits, ids, statuses)
}

// Analyze inventories Battery Status shapes in served responses,
// loud first, then method, template and verdict.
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
		add := func(verdict string, loud bool, shape string) {
			method := normalizeMethod(ex.Method)
			key := strings.Join([]string{reviewOrigin(page), method, template, verdict}, "\x00")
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
			if label := normalizeLabel(ex.IdentityLabel); label != "" {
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
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

var (
	batteryDirectRe = regexp.MustCompile(
		navigatorQualifier + `\s*\.\s*getBattery\s*\(`)
	// .call/.apply execute getBattery; .bind(...)() too,
	// while a bare .bind only makes a function (tracked
	// as a function alias below, judged when called).
	batteryCallApplyRe = regexp.MustCompile(
		navigatorQualifier + `\s*\.\s*getBattery\s*\.\s*(?:call|apply)\s*\(`)
	batteryBindCallRe = regexp.MustCompile(
		navigatorQualifier + `\s*\.\s*getBattery\s*\.\s*bind\s*\([^()]*\)\s*\(`)
	batteryBindAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier +
			`\s*\.\s*getBattery\s*\.\s*bind\s*\(`)
	// navAliasRe tracks `const nav = navigator` (or the
	// window-qualified spelling) so nav.getBattery()
	// still inventories.
	navAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier + `\b`)
	batteryFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" + `\s+in\s+\(?\s*` + navigatorQualifier + `\b`)
	managerFeatureRe = regexp.MustCompile(
		"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" + `\s+in\s+\(?\s*(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)`)
	// batteryFnAliasRe tracks `const gb = navigator.getBattery`
	// (no call) and destructureAliases the destructured
	// spelling, so a later gb() still inventories.
	batteryFnAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + navigatorQualifier + `\s*\.\s*getBattery\b`)
	managerShadowRe = regexp.MustCompile(
		`\b(?:class|function|const|let|var)\s+BatteryManager\b`)
	// A BatteryManager parameter (function, arrow or
	// catch) shadows the platform interface for bare
	// references just as a declaration does; a default
	// value referencing it does not.
	managerParamShadowRe = regexp.MustCompile(
		`function\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\((?:[^)]*?,)?\s*BatteryManager\s*(?:,|\)|=)` +
			`|\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*)*BatteryManager\b[^)]*\)\s*=>` +
			`|\bBatteryManager\s*=>` +
			`|catch\s*\(\s*BatteryManager\s*\)`)
	managerTypeofRe = regexp.MustCompile(
		`typeof\s*(?:\(\s*)?` + globalQualifier + `BatteryManager`)
	managerInstanceofRe = regexp.MustCompile(
		`instanceof\s+(?:\(\s*)?` + globalQualifier + `BatteryManager`)
	managerQualifiedRe = regexp.MustCompile(
		`(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*BatteryManager`)
	// batteryAliasRe tracks a variable assigned from
	// navigator.getBattery() (awaited or a .then parameter)
	// so its change-event shapes still inventory, while an
	// untracked receiver stays inert.
	batteryAliasRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(?:await\s*)?\(?\s*` +
			navigatorQualifier + `\s*\.\s*getBattery\s*\(`)
	batteryThenRe = regexp.MustCompile(
		navigatorQualifier +
			`\s*\.\s*getBattery\s*\(\s*\)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:function\s*\(\s*|\(\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)?(?:=>|\{)`)
	batteryChainedEventRe = regexp.MustCompile(
		`\(\s*await\s+` + navigatorQualifier +
			`\s*\.\s*getBattery\s*\(\s*\)\s*\)\s*\.\s*addEventListener\s*\(\s*` + "(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
	batteryChainedHandlerRe = regexp.MustCompile(
		`\(\s*await\s+` + navigatorQualifier +
			`\s*\.\s*getBattery\s*\(\s*\)\s*\)\s*\.\s*on(levelchange|chargingchange|chargingtimechange|dischargingtimechange)\s*=`)
	placeholderRe = regexp.MustCompile("\x01([0-9]+)\x02")
)

var batteryEvents = map[string]bool{
	"levelchange": true, "chargingchange": true,
	"chargingtimechange": true, "dischargingtimechange": true,
}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	for _, snippet := range extractJS(body) {
		if !snippetMayMatch(snippet, "attery", "ttery") {
			continue
		}
		code, literals := lexJS(snippet)
		code, literals = review29bNormalize(code, literals)
		code = reviewShadowNavigator(code)
		for _, m := range batteryDirectRe.FindAllStringIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emit(VerdictGetBattery, "navigator.getBattery")
			}
		}
		for _, re := range []*regexp.Regexp{batteryCallApplyRe, batteryBindCallRe} {
			for _, m := range re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) {
					emit(VerdictGetBattery, "navigator.getBattery")
				}
			}
		}
		for _, m := range batteryFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if literalName(literals, code[m[2]:m[3]]) == "getBattery" &&
				boundaryBefore(code, m[0]) && receiverEndsHere(code, m[1]) {
				emit(VerdictGetBattery, "navigator.getBattery")
			}
		}
		for _, m := range managerFeatureRe.FindAllStringSubmatchIndex(code, -1) {
			if literalName(literals, code[m[2]:m[3]]) == "BatteryManager" &&
				boundaryBefore(code, m[0]) && receiverEndsHere(code, m[1]) {
				emit(VerdictManager, "BatteryManager")
			}
		}
		// A locally declared BatteryManager shadows the
		// platform interface for bare references; the
		// window-qualified and feature shapes below are
		// still the platform's.
		managerShadowed := managerShadowRe.MatchString(code) ||
			managerParamShadowRe.MatchString(code)
		for _, re := range []*regexp.Regexp{managerTypeofRe, managerInstanceofRe} {
			for _, m := range re.FindAllStringIndex(code, -1) {
				qualified := strings.Contains(code[m[0]:m[1]], ".")
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
					(qualified || !managerShadowed) {
					emit(VerdictManager, "BatteryManager")
				}
			}
		}
		for _, m := range managerQualifiedRe.FindAllStringIndex(code, -1) {
			before := strings.TrimSpace(code[:m[0]])
			if strings.HasSuffix(before, "typeof") ||
				strings.HasSuffix(before, "instanceof") {
				continue
			}
			if boundaryBefore(code, m[0]) &&
				(m[1] >= len(code) || !isIdentByte(code[m[1]])) {
				emit(VerdictManager, "BatteryManager")
			}
		}
		aliases := map[string]bool{}
		for _, m := range batteryAliasRe.FindAllStringSubmatchIndex(code, -1) {
			// const b = await navigator.getBattery().foo
			// binds a member, not the BatteryManager.
			if boundaryBefore(code, m[0]) && !memberAfterCall(code, m[1]-1) {
				aliases[code[m[2]:m[3]]] = true
			}
		}
		for _, m := range batteryThenRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				aliases[code[m[2]:m[3]]] = true
			}
		}
		// Function aliases: const gb = navigator.getBattery
		// (or destructured), later gb() is the same call.
		fnAliases := map[string]bool{}
		for _, m := range batteryFnAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "(") ||
				strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") {
				continue
			}
			fnAliases[code[m[2]:m[3]]] = true
		}
		for _, alias := range destructureAliases(code, literals, navigatorQualifier) {
			fnAliases[alias] = true
		}
		// Navigator aliases: const nav = navigator, then
		// nav.getBattery() / 'getBattery' in nav / a
		// destructured or assigned function from nav, and
		// a BatteryManager bound from nav.getBattery().
		for _, m := range navAliasRe.FindAllStringSubmatchIndex(code, -1) {
			nav := code[m[2]:m[3]]
			if !boundaryBefore(code, m[0]) || nav == "navigator" ||
				nav == "window" || nav == "globalThis" || nav == "self" {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, ".") ||
				strings.HasPrefix(rest, "[") || strings.HasPrefix(rest, "(") {
				continue // nav binds a member/call result, not navigator
			}
			q := regexp.QuoteMeta(nav)
			for _, re := range []*regexp.Regexp{
				regexcache.MustCompile(q + `\s*\.\s*getBattery\s*\(`),
				regexcache.MustCompile(q + `\s*\.\s*getBattery\s*\.\s*(?:call|apply)\s*\(`),
				regexcache.MustCompile(q + `\s*\.\s*getBattery\s*\.\s*bind\s*\([^()]*\)\s*\(`),
			} {
				for _, dm := range re.FindAllStringIndex(code, -1) {
					if boundaryBefore(code, dm[0]) {
						emit(VerdictGetBattery, "navigator.getBattery")
					}
				}
			}
			featureRe := regexcache.MustCompile(
				"(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)" + `\s+in\s+\(?\s*` + q + `\b`)
			for _, dm := range featureRe.FindAllStringSubmatchIndex(code, -1) {
				if literalName(literals, code[dm[2]:dm[3]]) == "getBattery" &&
					boundaryBefore(code, dm[0]) && receiverEndsHere(code, dm[1]) {
					emit(VerdictGetBattery, "navigator.getBattery")
				}
			}
			fnRe := regexcache.MustCompile(
				`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + q + `\s*\.\s*getBattery\b`)
			for _, dm := range fnRe.FindAllStringSubmatchIndex(code, -1) {
				if !boundaryBefore(code, dm[0]) {
					continue
				}
				if rest := strings.TrimSpace(code[dm[1]:]); strings.HasPrefix(rest, ".bind") {
					fnAliases[code[dm[2]:dm[3]]] = true
					continue
				} else if strings.HasPrefix(rest, "(") ||
					strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") {
					continue
				}
				fnAliases[code[dm[2]:dm[3]]] = true
			}
			for _, alias := range destructureAliases(code, literals, q) {
				fnAliases[alias] = true
			}
			battRe := regexcache.MustCompile(
				`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(?:await\s*)?\(?\s*` + q + `\s*\.\s*getBattery\s*\(`)
			for _, dm := range battRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, dm[0]) && !memberAfterCall(code, dm[1]-1) {
					aliases[code[dm[2]:dm[3]]] = true
				}
			}
			thenRe := regexcache.MustCompile(q +
				`\s*\.\s*getBattery\s*\(\s*\)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:function\s*\(\s*|\(\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)?(?:=>|\{)`)
			for _, dm := range thenRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, dm[0]) {
					aliases[code[dm[2]:dm[3]]] = true
				}
			}
		}
		// Bound function aliases: const gb =
		// navigator.getBattery.bind(navigator); gb().
		for _, m := range batteryBindAliasRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				fnAliases[code[m[2]:m[3]]] = true
			}
		}
		// A BatteryManager bound through a function alias:
		// const b = await gb(), or gb().then(b => …), so
		// its change-event shapes still inventory.
		for fn := range fnAliases {
			q := regexp.QuoteMeta(fn)
			battRe := regexcache.MustCompile(
				`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(?:await\s*)?\(?\s*` + q + `\s*\(`)
			for _, dm := range battRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, dm[0]) && !memberAfterCall(code, dm[1]-1) {
					aliases[code[dm[2]:dm[3]]] = true
				}
			}
			thenRe := regexcache.MustCompile(q +
				`\s*\(\s*\)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:function\s*\(\s*|\(\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)?(?:=>|\{)`)
			for _, dm := range thenRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, dm[0]) {
					aliases[code[dm[2]:dm[3]]] = true
				}
			}
		}
		for alias := range fnAliases {
			callRe := regexcache.MustCompile(regexp.QuoteMeta(alias) + `\s*(?:\.\s*(?:call|apply)\s*)?\(`)
			for _, m := range callRe.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) {
					emit(VerdictGetBattery, "navigator.getBattery")
				}
			}
		}
		emitEvent := func(name string) {
			if batteryEvents[name] {
				emit(VerdictChangeEvent, "BatteryManager."+name)
			}
		}
		for alias := range aliases {
			eventRe := regexcache.MustCompile(regexp.QuoteMeta(alias) +
				`\s*\.\s*addEventListener\s*\(\s*` + "(\x01[0-9]+\x02(?:\\s*\\+\\s*\x01[0-9]+\x02)*)")
			for _, m := range eventRe.FindAllStringSubmatchIndex(code, -1) {
				if !boundaryBefore(code, m[0]) {
					continue
				}
				if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
					continue
				}
				emitEvent(literalName(literals, code[m[2]:m[3]]))
			}
			handlerRe := regexcache.MustCompile(regexp.QuoteMeta(alias) +
				`\s*\.\s*on(levelchange|chargingchange|chargingtimechange|dischargingtimechange)\s*=`)
			for _, m := range handlerRe.FindAllStringSubmatchIndex(code, -1) {
				if boundaryBefore(code, m[0]) && assignmentOnly(code, m[1]) {
					emitEvent(code[m[2]:m[3]])
				}
			}
		}
		for _, m := range batteryChainedEventRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			if rest := strings.TrimSpace(code[m[1]:]); strings.HasPrefix(rest, "+") {
				continue
			}
			emitEvent(literalName(literals, code[m[2]:m[3]]))
		}
		for _, m := range batteryChainedHandlerRe.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) && assignmentOnly(code, m[1]) {
				emitEvent(code[m[2]:m[3]])
			}
		}
	}
}

// destructureAliases returns the local names bound to
// getBattery by destructuring the receiver named by
// qualifier (navigator, optionally global-qualified, or a
// tracked navigator alias): const {userAgent,
// getBattery: gb} = navigator binds gb wherever the
// property sits in the pattern. A renamed other property
// ({foo: getBattery}), a nested pattern
// ({getBattery: {level}}) and a default-value reference
// ({x = getBattery}) bind no function and stay inert.
func destructureAliases(code string, literals []string, qualifier string) []string {
	rhsRe := regexcache.MustCompile(`\}\s*=\s*(` + qualifier + `)\b`)
	var out []string
	for _, m := range rhsRe.FindAllStringSubmatchIndex(code, -1) {
		if !receiverEndsHere(code, m[1]) || !boundaryBefore(code, m[2]) {
			continue
		}
		// Walk back from the pattern's closing brace to
		// its matching opening brace (literals and
		// comments are already lexed away).
		closeBrace := m[0]
		depth, openBrace := 0, -1
		for i := closeBrace; i >= 0; i-- {
			switch code[i] {
			case '}':
				depth++
			case '{':
				depth--
				if depth == 0 {
					openBrace = i
				}
			}
			if openBrace >= 0 {
				break
			}
		}
		if openBrace < 0 {
			continue
		}
		for _, prop := range splitTopLevel(code[openBrace+1 : closeBrace]) {
			if alias, ok := destructurePropAlias(strings.TrimSpace(prop), literals); ok {
				out = append(out, alias)
			}
		}
	}
	return out
}

// splitTopLevel splits a destructuring pattern on commas
// that are not nested in (), [] or {} (default values).
func splitTopLevel(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

var (
	destructureIdentRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*`)
	destructureKeyRe   = regexp.MustCompile("^(?:\\[\\s*)?(\x01[0-9]+\x02)(?:\\s*\\])?\\s*:\\s*([A-Za-z_$][A-Za-z0-9_$]*)")
)

// destructurePropAlias judges one pattern property:
// getBattery, getBattery: alias (either with an optional
// default), or a quoted/computed 'getBattery': alias key.
func destructurePropAlias(prop string, literals []string) (string, bool) {
	if m := destructureKeyRe.FindStringSubmatch(prop); m != nil {
		if literalName(literals, m[1]) == "getBattery" {
			return m[2], true
		}
		return "", false
	}
	name := destructureIdentRe.FindString(prop)
	if name != "getBattery" {
		return "", false
	}
	rest := strings.TrimSpace(prop[len(name):])
	switch {
	case rest == "" || strings.HasPrefix(rest, "="):
		return "getBattery", true
	case strings.HasPrefix(rest, ":"):
		alias := destructureIdentRe.FindString(strings.TrimSpace(rest[1:]))
		if alias != "" {
			return alias, true
		}
	}
	return "", false
}

// literalName resolves a literal or literal-concatenated
// placeholder expression to its decoded value.
func literalName(literals []string, expr string) string {
	name := ""
	for _, p := range placeholderRe.FindAllStringSubmatch(expr, -1) {
		name += literalValue(literals, p[1])
	}
	return name
}

// assignmentOnly reports whether a handler match ending
// at i is an assignment, not a comparison or arrow.
func assignmentOnly(code string, i int) bool {
	return i >= len(code) || (code[i] != '=' && code[i] != '>')
}

// navigatorQualifier is navigator, optionally qualified
// by a global/frame object chain (window., top.,
// frames[0]., window[0]. — 2026-12-28c); bracket
// access is normalised to dot form by lexJS.
const navigatorQualifier = `(?:(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*navigator`

// globalQualifier is an optional global/frame-object
// qualifier chain; bracket access is normalised to
// dot form by lexJS before matching.
const globalQualifier = `(?:(?:(?:window|globalThis|self|top|parent|frames|opener)(?:\s*\[\s*[0-9]+\s*\])*)\s*\.\s*)*`

// boundaryBefore reports whether a match at i is not glued
// to a preceding identifier character or dot, so lookalike
// identifiers and member expressions (foo.Name) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

// boundaryAfter reports whether a match ending at i is not
// glued to a following identifier character or dot, so
// Name2 and Name.member stay inert while a bare
// construction without parentheses still counts.
func boundaryAfter(code string, i int) bool {
	if i >= len(code) {
		return true
	}
	c := code[i]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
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

// normalizeLabel folds an identity label so padded or
// unicode-spaced spellings of one identity aggregate
// together and a label cannot inject lines into a
// rendered detail: control/format characters drop,
// every unicode space folds to one ASCII space.
func normalizeLabel(label string) string {
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops every
// whitespace/control/format character inside it, so
// padded spellings aggregate together.
func normalizeMethod(method string) string {
	return reviewMethod(method)
}

// foldHost maps fullwidth ASCII and ideographic /
// fullwidth dots to ASCII, as browser host parsing
// (UTS-46) does before resolving: ｌocalhost and
// app。localhost are loopback spellings.
func foldHost(host string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
}

// receiverEndsHere reports whether a feature-test
// receiver ending at i really ends there: a following
// member access ('x' in navigator.foo) tests a
// different object and stays inert.
func receiverEndsHere(code string, i int) bool {
	rest := strings.TrimSpace(code[i:])
	return !strings.HasPrefix(rest, ".") &&
		!strings.HasPrefix(rest, "[")
}

// memberAfterCall reports whether the call whose
// opening paren is at open is followed by a member
// access or index, so the assigned value is a member
// of the result, not the result itself.
func memberAfterCall(code string, open int) bool {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				rest := strings.TrimSpace(code[i+1:])
				// (await navigator.getBattery()).level
				// binds a member through the grouping
				// parens, not the BatteryManager.
				for strings.HasPrefix(rest, ")") {
					rest = strings.TrimSpace(rest[1:])
				}
				return strings.HasPrefix(rest, ".") ||
					strings.HasPrefix(rest, "[")
			}
		}
	}
	return false
}

// snippetMayMatch is the keyword prefilter: a snippet
// with no keyword fragment and no unicode escape
// cannot contain a listed shape (every escape-spelled
// keyword carries a \u), so large benign bodies skip
// the lexer entirely.
// literalConcatRe spots a literal concatenation even
// with whitespace or comments around the +, which can
// split a keyword so no plain fragment survives
// ('getBat' /*x*/ + 'tery', `getBat`+`tery`).
var literalConcatRe = regexp.MustCompile(
	"['\"`](?:\\s|/\\*[\\s\\S]*?\\*/|//[^\\n]*\\n)*\\+" +
		"|\\+(?:\\s|/\\*[\\s\\S]*?\\*/|//[^\\n]*\\n)*['\"`]")

var octalEscapeRe = regexp.MustCompile(`\\[0-7]`)

func snippetMayMatch(snippet string, fragments ...string) bool {
	if strings.Contains(snippet, `\u`) ||
		strings.Contains(snippet, `\x`) ||
		octalEscapeRe.MatchString(snippet) ||
		literalConcatRe.MatchString(snippet) {
		// Escape-spelled and literal-concatenated
		// keywords carry no plain fragment.
		return true
	}
	for _, fragment := range fragments {
		if strings.Contains(snippet, fragment) {
			return true
		}
	}
	return false
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	host = foldHost(host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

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
		// Non-final parts are single bytes; the final
		// part fills the remaining bytes.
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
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
			parts = append(parts, reviewSegment(seg))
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
