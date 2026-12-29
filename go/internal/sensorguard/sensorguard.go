// Package sensorguard inventories Generic Sensors shapes in recorded
// HTML/JS bodies: Accelerometer/Gyroscope/AmbientLightSensor/Magnetometer
// and (wave-O review) LinearAccelerationSensor/GravitySensor/
// AbsoluteOrientationSensor/RelativeOrientationSensor.
//
// Why it matters: Motion and ambient sensors leak activity, surroundings and
// keystroke timing side channels; inventoried so a reviewer
// asks why this page needs them, and browsers gate them
// behind secure contexts.
//
// Verdicts:
//   - sensorguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - sensorguard_accelerometer (quiet): new Accelerometer shape.
//   - sensorguard_gyroscope (quiet): new Gyroscope shape.
//   - sensorguard_ambient_light (quiet): new AmbientLightSensor shape.
//   - sensorguard_magnetometer (quiet): new Magnetometer shape.
//   - sensorguard_linear_acceleration / _gravity /
//     _absolute_orientation / _relative_orientation
//     (quiet): the remaining Generic Sensor constructors.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package sensorguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext     = "sensorguard_insecure_context"
	VerdictAccelerometer       = "sensorguard_accelerometer"
	VerdictGyroscope           = "sensorguard_gyroscope"
	VerdictAmbientLight        = "sensorguard_ambient_light"
	VerdictMagnetometer        = "sensorguard_magnetometer"
	VerdictLinearAcceleration  = "sensorguard_linear_acceleration"
	VerdictGravity             = "sensorguard_gravity"
	VerdictAbsoluteOrientation = "sensorguard_absolute_orientation"
	VerdictRelativeOrientation = "sensorguard_relative_orientation"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated sensorguard signal. Shapes carries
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
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	e.Hits = reviewClampNonNeg(e.Hits)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewDedupeShapes(e.Shapes), ", ")
	e.Statuses = reviewCleanStatuses(e.Statuses)
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Generic Sensors (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	switch e.Verdict {
	case VerdictAccelerometer, VerdictGyroscope, VerdictAmbientLight, VerdictMagnetometer,
		VerdictLinearAcceleration, VerdictGravity,
		VerdictAbsoluteOrientation, VerdictRelativeOrientation:
	default:
		return fmt.Sprintf("%s %s inventoried (%s) — unjudged verdict, no claim made; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Generic Sensors (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Generic Sensors shapes in served responses,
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
			method := reviewMethod(ex.Method)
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
			if label := reviewLabel(ex.IdentityLabel); label != "" {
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

// ctorPatterns are construction shapes for the listed
// constructors: a bare or global-qualified `new` (with
// or without parentheses) and Reflect.construct.
// Matches glued to an identifier or a dot on either
// side are lookalikes, not the global constructor.
var ctorPatterns = []struct {
	re      *regexp.Regexp
	verdict string
	shape   string
}{
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `Accelerometer`), VerdictAccelerometer, "new Accelerometer"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `Accelerometer`), VerdictAccelerometer, "new Accelerometer"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `Gyroscope`), VerdictGyroscope, "new Gyroscope"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `Gyroscope`), VerdictGyroscope, "new Gyroscope"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `AmbientLightSensor`), VerdictAmbientLight, "new AmbientLightSensor"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `AmbientLightSensor`), VerdictAmbientLight, "new AmbientLightSensor"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `Magnetometer`), VerdictMagnetometer, "new Magnetometer"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `Magnetometer`), VerdictMagnetometer, "new Magnetometer"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `LinearAccelerationSensor`), VerdictLinearAcceleration, "new LinearAccelerationSensor"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `LinearAccelerationSensor`), VerdictLinearAcceleration, "new LinearAccelerationSensor"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `GravitySensor`), VerdictGravity, "new GravitySensor"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `GravitySensor`), VerdictGravity, "new GravitySensor"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `AbsoluteOrientationSensor`), VerdictAbsoluteOrientation, "new AbsoluteOrientationSensor"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `AbsoluteOrientationSensor`), VerdictAbsoluteOrientation, "new AbsoluteOrientationSensor"},
	{regexp.MustCompile(`new\s*(?:\(\s*)*` + globalQualifier + `RelativeOrientationSensor`), VerdictRelativeOrientation, "new RelativeOrientationSensor"},
	{regexp.MustCompile(globalQualifier + `Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*` + globalQualifier + `RelativeOrientationSensor`), VerdictRelativeOrientation, "new RelativeOrientationSensor"},
}

// scanNeedles is the cheap prefilter: every matchable
// shape carries a needle (or a \u escape / HTML entity
// spelling one, or a global qualifier for a bracket-
// concatenated name); bodies without any cannot match,
// so skip the lex entirely.
var scanNeedles = []string{
	"accelerometer", "gyroscope", "ambientlight",
	"magnetometer", "sensor", "window", "globalthis",
	"self", `\u`, "&#", "javascript", "srcdoc",
	"eval", "function", "settimeout", "setinterval", "import",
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

// Constructor alias shapes: const A = window.Accelerometer;
// new A(). Assignments and uses are processed in source
// order, so a use before the assignment, or after the
// alias is reassigned, does not count.
var (
	aliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	aliasUseRe = regexp.MustCompile(
		`(?:new\s*(?:\(\s*)*|Reflect\s*\.\s*construct\s*\(\s*(?:\(\s*)*)` +
			`([A-Za-z_$][A-Za-z0-9_$]*)`)
	aliasRHSRe = regexp.MustCompile(`^\s*(?:\(\s*)*` + globalQualifier +
		`(Accelerometer|Gyroscope|AmbientLightSensor|Magnetometer|LinearAccelerationSensor|GravitySensor|AbsoluteOrientationSensor|RelativeOrientationSensor)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	aliasCopyRHSRe = regexp.MustCompile(
		`^\s*(?:\(\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\)\s*)*\s*(?:[;,\])|&?:]|$)`)
	// const {Accelerometer: A} = window: a renamed
	// destructured constructor is an alias like any
	// other; destructuring from anything but the
	// global object itself is a lookalike.
	destructureRe = regexp.MustCompile(
		`\{\s*([^{}]*)\}\s*=\s*\(?\s*(?:window|globalThis|self)\s*\)?\s*(?:[;,\])|&?:]|$)`)
	destructureEntryRe = regexp.MustCompile(
		`^(Accelerometer|Gyroscope|AmbientLightSensor|Magnetometer|LinearAccelerationSensor|GravitySensor|AbsoluteOrientationSensor|RelativeOrientationSensor)(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?$`)
)

var sensorVerdicts = map[string]struct{ verdict, shape string }{
	"Accelerometer":             {VerdictAccelerometer, "new Accelerometer"},
	"Gyroscope":                 {VerdictGyroscope, "new Gyroscope"},
	"AmbientLightSensor":        {VerdictAmbientLight, "new AmbientLightSensor"},
	"Magnetometer":              {VerdictMagnetometer, "new Magnetometer"},
	"LinearAccelerationSensor":  {VerdictLinearAcceleration, "new LinearAccelerationSensor"},
	"GravitySensor":             {VerdictGravity, "new GravitySensor"},
	"AbsoluteOrientationSensor": {VerdictAbsoluteOrientation, "new AbsoluteOrientationSensor"},
	"RelativeOrientationSensor": {VerdictRelativeOrientation, "new RelativeOrientationSensor"},
}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	if !mayContain(body) {
		return
	}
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
		code, _ := lexJSStringEvalE(snippet)
		for _, p := range ctorPatterns {
			for _, m := range p.re.FindAllStringIndex(code, -1) {
				if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) {
					emit(p.verdict, p.shape)
				}
			}
		}
		scanAliases(code, emit)
	}
}

func scanAliases(code string, emit func(verdict, shape string)) {
	type event struct {
		at      int
		assign  bool
		name    string
		rhs     string
		logic   bool
		verdict string // destructured alias target
		shape   string
	}
	var events []event
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || isCompareOrArrow(code, m[1]) {
			continue
		}
		events = append(events, event{
			at: m[0], assign: true, name: code[m[2]:m[3]],
			rhs: code[m[1]:], logic: m[4] >= 0,
		})
	}
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			em := destructureEntryRe.FindStringSubmatch(strings.TrimSpace(entry))
			if em == nil {
				continue // default/rest/computed entry
			}
			name := em[2]
			if name == "" {
				name = em[1]
			}
			a := sensorVerdicts[em[1]]
			events = append(events, event{
				at: m[0], assign: true, name: name,
				verdict: a.verdict, shape: a.shape,
			})
		}
	}
	for _, m := range aliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || !boundaryAfter(code, m[1]) {
			continue
		}
		if _, direct := sensorVerdicts[code[m[2]:m[3]]]; direct {
			continue // direct shape, already counted
		}
		events = append(events, event{
			at: m[0], name: code[m[2]:m[3]],
		})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	tracked := map[string]struct{ verdict, shape string }{}
	for _, e := range events {
		if !e.assign {
			if a, ok := tracked[e.name]; ok {
				emit(a.verdict, a.shape)
			}
			continue
		}
		if e.verdict != "" {
			tracked[e.name] = struct{ verdict, shape string }{e.verdict, e.shape}
			continue
		}
		if m := aliasRHSRe.FindStringSubmatch(e.rhs); m != nil {
			tracked[e.name] = sensorVerdicts[m[1]]
			continue
		}
		if m := aliasCopyRHSRe.FindStringSubmatch(e.rhs); m != nil {
			if a, ok := tracked[m[1]]; ok {
				tracked[e.name] = a
				continue
			}
		}
		if !e.logic {
			delete(tracked, e.name)
		}
	}
}

// isCompareOrArrow reports whether the = ending at i
// is really ==, === or =>, not an assignment.
func isCompareOrArrow(code string, i int) bool {
	return i < len(code) && (code[i] == '=' || code[i] == '>')
}

// globalQualifier is an optional global-object qualifier
// (window., globalThis. or self., the global itself
// optionally parenthesised); bracket access is
// normalised to dot form by lexJS before matching.
const globalQualifier = `(?:\(?(?:window|globalThis|self)\s*\)?\s*\.\s*)?`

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

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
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
	host = strings.TrimSuffix(strings.ToLower(reviewFoldString(host)), ".")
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
