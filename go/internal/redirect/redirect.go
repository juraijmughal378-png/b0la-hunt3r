// Package redirect is the open-redirect parameter inventory
// over recorded traffic: the third extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-c.md
// §1).
//
// Open redirect (CWE-601, Broken Access Control in the OWASP
// Top 10) is a trust-laundering primitive: the link starts
// on the legitimate domain, the victim logs in, and the app
// bounces them to an attacker page — or chains into OAuth
// redirect_uri validation and SSRF protections that trust
// the first hop. It hides in login flows (?next=),
// post-action redirects (?return_to=) and leftover generic
// endpoints (/go?url=). Naive validators that only check
// startsWith("/") fall to protocol-relative //evil.com and
// backslash /\evil.com values.
//
// This module inventories every recorded request carrying a
// redirect-shaped parameter — next, return_to, returnUrl,
// redirect, redirect_uri, url, goto, continue, destination,
// back, target, callback — in the query string or JSON
// body, classifies each value's shape, and records whether
// a 3xx response followed. Value shapes:
//
//   - relative: a local path (/dashboard) — the safe shape.
//   - absolute_external: scheme://host with a host other
//     than the request's own host.
//   - protocol_relative: //host — the classic validator
//     bypass.
//   - backslash: /\host or \/host tricks.
//   - absolute_same_host: scheme://own-host — usually
//     benign, still inventoried.
//   - other: anything else (bare words, fragments).
//
// Verdicts per (template, parameter, location):
//   - redirect_external_observed: an external-shaped value
//     (absolute_external, protocol_relative or backslash)
//     was sent and a 3xx followed at least once — the
//     server redirected on client-supplied external input.
//   - redirect_external_sent: external-shaped values were
//     sent but no 3xx followed in the recordings.
//   - redirect_relative_only: only relative/same-host
//     values observed — the safe shape, inventoried.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis/
// tenantid rule. The Recorder export carries no Location
// header, so the module cannot prove the 3xx went to the
// supplied value; an allowlist may have rewritten it.
// Confirmation needs a live probe watching the Location
// header (Week 3 traffic, stopped by the user). Values are
// classified, never recorded verbatim; external hosts are
// named because they are the evidence.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package redirect

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictExternalObserved = "redirect_external_observed"
	VerdictExternalSent     = "redirect_external_sent"
	VerdictRelativeOnly     = "redirect_relative_only"
)

// Value shapes.
const (
	ShapeRelative         = "relative"
	ShapeAbsoluteExternal = "absolute_external"
	ShapeProtocolRelative = "protocol_relative"
	ShapeBackslash        = "backslash"
	ShapeAbsoluteSameHost = "absolute_same_host"
	ShapeOther            = "other"
	ShapeScriptScheme     = "script_scheme"
)

// Locations a redirect parameter was found.
const (
	LocationQuery = "query"
	LocationBody  = "body"
)

// redirectParams are the normalised parameter names that
// mark a redirect target.
var redirectParams = map[string]bool{
	"next": true, "returnto": true, "returnurl": true,
	"redirect": true, "redirecturi": true, "redirecturl": true,
	"url": true, "goto": true, "continue": true,
	"destination": true, "back": true, "target": true,
	"callback": true, "forward": true, "redir": true,
	"nexturl": true, "redirectto": true, "callbackurl": true,
	"returnpath": true, "return": true, "successurl": true,
}

func normaliseParam(name string) string {
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	return lowered
}

func isRedirectParam(name string) bool {
	return redirectParams[normaliseParam(name)]
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// classifyValue names a redirect value's shape against the
// request's own host, returning the external host when one
// is present.
func classifyValue(value, ownHost string) (shape, host string) {
	// WHATWG URL parsing strips tab/newline anywhere and
	// leading C0 controls/space: classify what a browser
	// would navigate to, not the raw spelling.
	trimmed := strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(value)
	trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool { return r <= 0x20 })
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return ShapeOther, ""
	}
	lower := strings.ToLower(trimmed)
	for _, scheme := range []string{"javascript:", "data:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return ShapeScriptScheme, ""
		}
	}
	if strings.HasPrefix(trimmed, "//") {
		rest := strings.TrimLeft(trimmed, "/")
		host = hostCandidate(rest)
		if host != "" && sameHost(host, ownHost) {
			return ShapeAbsoluteSameHost, host
		}
		return ShapeProtocolRelative, host
	}
	if strings.HasPrefix(trimmed, "/\\") || strings.HasPrefix(trimmed, "\\/") || strings.HasPrefix(trimmed, "\\\\") {
		rest := strings.TrimLeft(trimmed, "/\\")
		host = hostCandidate(rest)
		if host != "" && sameHost(host, ownHost) {
			return ShapeAbsoluteSameHost, host
		}
		return ShapeBackslash, host
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		if sameHost(parsed.Host, ownHost) {
			return ShapeAbsoluteSameHost, parsed.Host
		}
		return ShapeAbsoluteExternal, parsed.Hostname()
	}
	if strings.HasPrefix(trimmed, "/") {
		return ShapeRelative, ""
	}
	return ShapeOther, ""
}

// sameHost compares host spellings ignoring case, a
// trailing dot, and default ports (80/443 either side).
func sameHost(a, b string) bool {
	return normaliseHost(a) == normaliseHost(b) && normaliseHost(a) != ""
}

func normaliseHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i >= 0 {
			rest := host[i+1:]
			if rest == ":80" || rest == ":443" {
				rest = ""
			}
			return host[:i+1] + rest
		}
		return host
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if port := host[i+1:]; port == "80" || port == "443" {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(host, ".")
}

// hostCandidate extracts a hostname from the start of a
// protocol-relative/backslash value. The candidate is cut
// at the first path/query/fragment delimiter and must be
// hostname-shaped; anything else yields "" so query text
// can never be recorded as a "host" (fuzz finding
// 2026-12-13: "//?m=..." leaked the query into Detail).
func hostCandidate(rest string) string {
	candidate := rest
	if i := strings.IndexAny(candidate, "/?#\\"); i >= 0 {
		candidate = candidate[:i]
	}
	if candidate == "" {
		return ""
	}
	if i := strings.LastIndex(candidate, "@"); i >= 0 {
		candidate = candidate[i+1:]
	}
	if strings.HasPrefix(candidate, "[") {
		if i := strings.Index(candidate, "]"); i >= 0 {
			return candidate[1:i]
		}
		return ""
	}
	host := candidate
	if i := strings.LastIndex(candidate, ":"); i >= 0 {
		host = candidate[:i]
		for _, r := range candidate[i+1:] {
			if r < '0' || r > '9' {
				return ""
			}
		}
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return ""
		}
	}
	return host
}

func isExternalShape(shape string) bool {
	return shape == ShapeAbsoluteExternal || shape == ShapeProtocolRelative ||
		shape == ShapeBackslash || shape == ShapeScriptScheme
}

// bodyRedirectParams returns redirect-shaped string fields
// in a JSON request body, by field name as sent.
func bodyRedirectParams(body string) map[string][]string {
	out := map[string][]string{}
	if body == "" {
		return out
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		if values, ferr := url.ParseQuery(body); ferr == nil {
			for name, vals := range values {
				if isRedirectParam(name) {
					out[name] = append(out[name], vals...)
				}
			}
		}
		return out
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				if isRedirectParam(key) {
					switch val := v.Values[key].(type) {
					case string:
						out[key] = append(out[key], val)
					case []any:
						for _, item := range val {
							if s, ok := item.(string); ok {
								out[key] = append(out[key], s)
							}
						}
					}
				}
				walk(v.Values[key], depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 6)
	return out
}

// Entry is one (template, parameter, location) record:
// value shapes observed, external hosts named, whether a
// 3xx followed, and the verdict.
type Entry struct {
	Template       string
	Param          string
	Location       string
	Hits           int
	Identities     []string
	Shapes         map[string]int
	ExternalHosts  []string
	Redirects      int
	ExternalRedirs int
	Verdict        string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	hosts := strings.Join(e.ExternalHosts, ", ")
	if hosts == "" {
		hosts = "an unnamed external host"
	}
	switch e.Verdict {
	case VerdictExternalObserved:
		return fmt.Sprintf("%s takes %s from the client (%s); external-shaped value(s) to %s were sent and a 3xx followed — the Recorder export has no Location header, so a live probe must confirm the redirect target", e.Template, e.Param, e.Location, hosts)
	case VerdictExternalSent:
		return fmt.Sprintf("%s takes %s from the client (%s); external-shaped value(s) to %s were sent but no 3xx followed in the recordings", e.Template, e.Param, e.Location, hosts)
	default:
		return fmt.Sprintf("%s takes %s from the client (%s); only relative or same-host values observed — the safe shape", e.Template, e.Param, e.Location)
	}
}

// Analyze inventories redirect parameters in the
// recordings, in verdict-severity order, then template
// order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		hosts      map[string]bool
	}
	entries := map[string]*entryAgg{}
	record := func(template, param, location, identity, value, ownHost string, status int) {
		key := template + "\x00" + param + "\x00" + location
		agg, ok := entries[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Template: template, Param: param, Location: location, Shapes: map[string]int{}},
				identities: map[string]bool{},
				hosts:      map[string]bool{},
			}
			entries[key] = agg
		}
		shape, host := classifyValue(value, ownHost)
		agg.entry.Hits++
		agg.entry.Shapes[shape]++
		if label := strings.TrimSpace(identity); label != "" {
			agg.identities[label] = true
		}
		if host != "" && isExternalShape(shape) {
			agg.hosts[host] = true
		}
		if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
			agg.entry.Redirects++
			if isExternalShape(shape) {
				agg.entry.ExternalRedirs++
			}
		}
	}
	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		ownHost := ""
		if parsed, err := url.Parse(ex.URL); err == nil {
			ownHost = parsed.Host
			for name, values := range parsed.Query() {
				if !isRedirectParam(name) {
					continue
				}
				for _, value := range values {
					record(template, name, LocationQuery, ex.IdentityLabel, value, ownHost, ex.Status)
				}
			}
		}
		for field, values := range bodyRedirectParams(ex.RequestBody) {
			for _, value := range values {
				record(template, field, LocationBody, ex.IdentityLabel, value, ownHost, ex.Status)
			}
		}
	}
	out := []Entry{}
	for _, agg := range entries {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.ExternalHosts = sortedKeys(agg.hosts)
		external := entry.Shapes[ShapeAbsoluteExternal] + entry.Shapes[ShapeProtocolRelative] + entry.Shapes[ShapeBackslash] + entry.Shapes[ShapeScriptScheme]
		switch {
		case external > 0 && entry.ExternalRedirs > 0:
			entry.Verdict = VerdictExternalObserved
		case external > 0:
			entry.Verdict = VerdictExternalSent
		default:
			entry.Verdict = VerdictRelativeOnly
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictExternalObserved: 0, VerdictExternalSent: 1, VerdictRelativeOnly: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Param != out[j].Param {
			return out[i].Param < out[j].Param
		}
		return out[i].Location < out[j].Location
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
