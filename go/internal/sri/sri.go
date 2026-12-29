// Package sri inventories subresource-integrity and
// mixed-content shapes in recorded HTML responses:
// cross-origin scripts and stylesheets loaded without an
// integrity hash, and https pages pulling http
// subresources.
//
// Why it matters: a cross-origin script without SRI is a
// standing supply-chain delegation — whoever controls
// (or compromises) that origin runs code in the page's
// origin, with the victim's session. Mixed content
// downgrades an https page's transport for the
// subresource, and active mixed content (scripts) is
// script injection for any network attacker. Header
// policy modules judge response headers; this module
// reads what the body actually loads.
//
// Verdicts:
//   - sri_script_no_integrity (loud): cross-origin
//     <script src> with no integrity attribute on a
//     served page.
//   - sri_style_no_integrity (quiet): cross-origin
//     stylesheet without integrity — defacement-grade,
//     inventoried quiet.
//   - sri_mixed_active (loud): https page loading an
//     http script or stylesheet.
//   - sri_mixed_passive (quiet): https page loading http
//     images/media/frames.
//   - sri_integrity_observed (quiet): cross-origin
//     subresources carrying integrity hashes — the good
//     shape, inventoried so coverage is visible.
//
// Preload/modulepreload/prefetch fetches and leading stylesheet
// @import rules load subresources too and are judged the
// same way; an enforcing upgrade-insecure-requests policy
// (header shape or a meta policy before the load) upgrades
// http subresources, so they are not mixed content.
//
// Markup is tokenised as a browser reads it: comments,
// raw-text, template, noscript and plaintext content are
// inert, data-* lookalikes are not attributes, the first
// duplicate attribute wins, a <base href> retargets the
// relative subresources after it, svg/math foreign content
// loads via href rather than src, and integrity metadata
// only counts when a browser would enforce it (known
// algorithm, digest of the right length). Hosts compare
// canonically (WHATWG IPv4 spellings, punycode), and http
// loopback is potentially trustworthy, never mixed
// content.
//
// Subresource hosts are recorded (they are page-visible
// infrastructure, not secrets); full URLs and query
// strings are not. Signals, not findings: a first-party
// CDN under the same control may be deliberate.
package sri

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/url"
	"sort"
	"strconv"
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
	VerdictScriptNoIntegrity = "sri_script_no_integrity"
	VerdictStyleNoIntegrity  = "sri_style_no_integrity"
	VerdictMixedActive       = "sri_mixed_active"
	VerdictMixedPassive      = "sri_mixed_passive"
	VerdictIntegrityObserved = "sri_integrity_observed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated sri signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Hosts      []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Scrub every rendered field: a hand-built entry must
	// not inject lines or leak a secret-shaped identity,
	// method, template segment or host (2026-12-19).
	method := normalizeMethod(e.Method)
	template := displayTemplate(e.Template)
	ids := strings.Join(capSorted(displayIdentities(e.Identities), 64), ", ")
	hosts := strings.Join(capSorted(displayHosts(e.Hosts), 64), ", ")
	statuses := e.Statuses
	if len(statuses) > 64 {
		statuses = statuses[:64]
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	switch e.Verdict {
	case VerdictScriptNoIntegrity:
		return signalOnlyDetail(fmt.Sprintf("%s %s loads cross-origin scripts without integrity hashes (%s) — supply-chain delegation into the page origin; %d hit(s), identities %s, statuses %v — signal only: a first-party CDN may be deliberate; fix if not: pin SRI hashes and a CSP script-src allowlist",
			method, template, hosts, hits, ids, statuses))
	case VerdictStyleNoIntegrity:
		return signalOnlyDetail(fmt.Sprintf("%s %s loads cross-origin stylesheets without integrity hashes (%s); %d hit(s), identities %s, statuses %v",
			method, template, hosts, hits, ids, statuses))
	case VerdictMixedActive:
		return signalOnlyDetail(fmt.Sprintf("%s %s is https but loads active subresources over http (%s) — transport downgrade on executable content; %d hit(s), identities %s, statuses %v — signal only: confirm the page is really served over https in production; fix if confirmed: serve every subresource over https and add upgrade-insecure-requests",
			method, template, hosts, hits, ids, statuses))
	case VerdictMixedPassive:
		return signalOnlyDetail(fmt.Sprintf("%s %s is https but loads passive subresources over http (%s); %d hit(s), identities %s, statuses %v",
			method, template, hosts, hits, ids, statuses))
	default:
		return signalOnlyDetail(fmt.Sprintf("%s %s loads cross-origin subresources with integrity hashes (%s); %d hit(s), identities %s, statuses %v",
			method, template, hosts, hits, ids, statuses))
	}
}

// Analyze inventories SRI/mixed-content shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
		method := normalizeMethod(ex.Method)
		// Origin scopes grouping (2026-12-25 guard sample
		// 4): the template is path-only, so the same path
		// on different origins must not pool hits or
		// identities. The key is never rendered.
		origin := originKey(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := normalizeLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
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
		if !strings.Contains(strings.ToLower(body), "<") {
			continue
		}
		page, err := parseURLLoose(ex.URL)
		if err != nil || page.Host == "" ||
			!strings.EqualFold(page.Scheme, "http") &&
				!strings.EqualFold(page.Scheme, "https") {
			continue // only an http(s) page loads subresources
		}
		if _, candidate, valid := parseWHATWGIPv4(page.Hostname()); candidate && !valid {
			continue // a browser rejects this host outright
		}
		if strings.Contains(page.Hostname(), "%") {
			continue // IPv6 zone / invalid escape: a browser rejects the host
		}
		if !validPort(page) {
			continue // port above 65535: a browser rejects the URL
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")
		// An enforcing upgrade-insecure-requests policy
		// upgrades http subresources to https before the
		// fetch, so they are not mixed content. The header
		// shape is recorded at capture; a meta policy joins
		// when the scan reaches it (below).
		upgradeInsecure := false
		for _, h := range ex.ResponseHeaders {
			if h.Present && h.CSP != nil && h.CSP.UpgradeInsecure &&
				strings.EqualFold(strings.TrimSpace(h.Name), "content-security-policy") {
				upgradeInsecure = true
			}
		}

		tags := scanTags(body)
		// The document base URL: the first <base href>
		// retargets the relative subresources after it
		// (earlier ones were already fetched against the
		// page), while cross-origin is still judged
		// against the page.
		base := page
		baseSeen := false

		judge := func(rawSrc, kind string, hasIntegrity bool) {
			// Only ASCII whitespace is URL whitespace: a
			// leading NBSP makes the reference relative,
			// it does not trim away (wave 11).
			if strings.Trim(rawSrc, " \t\n\f\r") == "" {
				return
			}
			resolved := resolve(base, rawSrc)
			if resolved == nil || resolved.Host == "" || !validPort(resolved) {
				return // an invalid port loads nothing
			}
			scheme := strings.ToLower(resolved.Scheme)
			if scheme != "http" && scheme != "https" {
				return // data:, blob:, javascript: load nothing cross-origin
			}
			rawHost := resolved.Hostname()
			if strings.Contains(rawHost, "%") {
				return // IPv6 zone / invalid escape: nothing loads
			}
			_, candidate, valid := parseWHATWGIPv4(rawHost)
			if candidate && !valid {
				return // a browser rejects this host; nothing loads
			}
			// One spelling per host: trailing-dot,
			// punycode/unicode and IP-literal spellings
			// of one host record identically, not as
			// two hosts (wave 40).
			host := displayHost(canonicalHost(rawHost))
			if len(host) > 253 {
				host = "{oversized-host}"
			}
			crossOrigin := isCrossOrigin(page, resolved)
			if httpsPage && scheme == "http" && !upgradeInsecure && !isLoopbackHost(rawHost) {
				if kind == "script" || kind == "style" || kind == "embed" {
					add(ex, template, VerdictMixedActive, true, host)
				} else {
					add(ex, template, VerdictMixedPassive, false, host)
				}
			}
			if !crossOrigin {
				return
			}
			switch {
			case hasIntegrity:
				add(ex, template, VerdictIntegrityObserved, false, host)
			case kind == "script":
				add(ex, template, VerdictScriptNoIntegrity, true, host)
			case kind == "style":
				add(ex, template, VerdictStyleNoIntegrity, false, host)
			}
		}

		for _, tag := range tags {
			// A rendered element's style attribute loads its
			// url() references (wave 5B); inert elements
			// (template/noscript/script/style/link/meta/base/
			// title/head) render no box and load nothing.
			if styleAttr, ok := tag.attrs["style"]; ok {
				switch tag.name {
				case "template", "noscript", "script", "style",
					"link", "meta", "base", "title", "head":
				default:
					for _, u := range cssURLs(styleAttr) {
						judge(u, "passive", false)
					}
				}
			}
			if tag.foreign {
				if tag.name == "style" {
					if styleTypeLoads(tag.attrs["type"]) {
						for _, imp := range cssImports(tag.content) {
							judge(imp, "style", false)
						}
						for _, u := range cssURLs(tag.content) {
							judge(u, "passive", false)
						}
					}
					continue
				}
				// svg/math content loads via (xlink:)href,
				// never src; other foreign elements load
				// nothing judged here.
				href, ok := tag.attrs["href"]
				if !ok {
					href, ok = tag.attrs["xlink:href"]
				}
				if !ok {
					continue
				}
				switch tag.name {
				case "script":
					if scriptTypeLoads(tag.attrs["type"]) {
						judge(href, "script", validIntegrity(tag.attrs["integrity"]))
					}
				case "image", "use":
					judge(href, "passive", false)
				}
				continue
			}
			switch tag.name {
			case "meta":
				if strings.EqualFold(strings.TrimSpace(tag.attrs["http-equiv"]),
					"content-security-policy") &&
					models.ParseCSPShape(tag.attrs["content"]).UpgradeInsecure {
					upgradeInsecure = true
				}
			case "style":
				if styleTypeLoads(tag.attrs["type"]) {
					for _, imp := range cssImports(tag.content) {
						judge(imp, "style", false)
					}
					for _, u := range cssURLs(tag.content) {
						judge(u, "passive", false)
					}
				}
			case "base":
				if href, ok := tag.attrs["href"]; ok && !baseSeen {
					baseSeen = true
					if resolved := resolve(page, href); resolved != nil && resolved.Host != "" && validPort(resolved) {
						if _, candidate, valid := parseWHATWGIPv4(resolved.Hostname()); !candidate || valid {
							base = resolved
						}
					}
				}
			case "script":
				_, nomodule := tag.attrs["nomodule"]
				if src, ok := tag.attrs["src"]; ok && scriptTypeLoads(tag.attrs["type"]) &&
					!(nomodule && scriptTypeEssence(tag.attrs["type"]) != "module") {
					judge(src, "script", validIntegrity(tag.attrs["integrity"]))
				}
			case "link":
				rel := asciiFields(strings.ToLower(tag.attrs["rel"]))
				href, hasHref := tag.attrs["href"]
				integrity := validIntegrity(tag.attrs["integrity"])
				switch {
				case containsToken(rel, "stylesheet") && !containsToken(rel, "alternate"):
					if _, disabled := tag.attrs["disabled"]; !disabled && hasHref &&
						styleTypeLoads(tag.attrs["type"]) {
						judge(href, "style", integrity)
					}
				case containsToken(rel, "modulepreload"):
					if hasHref {
						judge(href, "script", integrity)
					}
				case containsToken(rel, "preload"):
					// A preload fetch is a real subresource
					// load; SRI applies to script/style.
					// An unknown destination preloads
					// nothing; worker destinations fetch
					// scripts, xslt a stylesheet, and an
					// image preload may carry its URL in
					// imagesrcset instead of href.
					switch strings.ToLower(strings.Trim(tag.attrs["as"], " \t\n\f\r")) {
					case "script", "worker", "serviceworker",
						"sharedworker", "audioworklet", "paintworklet":
						if hasHref && scriptPreloadTypeLoads(tag.attrs["type"]) {
							judge(href, "script", integrity)
						}
					case "style", "xslt":
						if hasHref && styleTypeLoads(tag.attrs["type"]) {
							judge(href, "style", integrity)
						}
					case "embed", "object", "document", "frame", "iframe":
						// Document destinations are active
						// mixed content (2026-12-29).
						if hasHref {
							judge(href, "embed", false)
						}
					case "image":
						if candidates := srcsetCandidates(tag.attrs["imagesrcset"]); len(candidates) > 0 {
							for _, candidate := range candidates {
								judge(candidate, "passive", false)
							}
						} else if hasHref {
							judge(href, "passive", false)
						}
					case "", "audio", "font", "json", "manifest",
						"report", "track", "video":
						if hasHref {
							judge(href, "passive", false)
						}
					}
				case containsToken(rel, "prefetch"):
					// A prefetch is a real subresource fetch
					// (review 2026-12-28): an http prefetch on
					// an https page is mixed content, blockable
					// for a document/script destination and
					// passive for media. It executes nothing,
					// so it never earns an SRI verdict.
					if hasHref {
						switch strings.ToLower(strings.Trim(tag.attrs["as"], " \t\n\f\r")) {
						case "image", "audio", "video", "track":
							judge(href, "passive", false)
						default:
							judge(href, "embed", false)
						}
					}
				case containsToken(rel, "icon") ||
					containsToken(rel, "apple-touch-icon") ||
					containsToken(rel, "mask-icon") ||
					containsToken(rel, "manifest"):
					if hasHref {
						judge(href, "passive", false)
					}
				}
			case "img", "image":
				// <image> is parsed as <img> in HTML content.
				// A non-empty srcset wins; src is only the
				// fallback when no candidate is offered.
				if candidates := srcsetCandidates(tag.attrs["srcset"]); len(candidates) > 0 {
					for _, candidate := range candidates {
						judge(candidate, "passive", false)
					}
				} else if src, ok := tag.attrs["src"]; ok {
					judge(src, "passive", false)
				}
			case "source":
				// <source> loads only as a child of
				// <picture> (srcset) or <video>/<audio>
				// (src); a stray source, a picture
				// source's src and a video source's
				// srcset load nothing (wave 40).
				switch tag.parent {
				case "picture":
					for _, candidate := range srcsetCandidates(tag.attrs["srcset"]) {
						judge(candidate, "passive", false)
					}
				case "video", "audio":
					if src, ok := tag.attrs["src"]; ok {
						judge(src, "passive", false)
					}
				}
			case "track":
				if tag.parent == "video" || tag.parent == "audio" {
					if src, ok := tag.attrs["src"]; ok {
						judge(src, "passive", false)
					}
				}
			case "video":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "passive", false)
				}
				if poster, ok := tag.attrs["poster"]; ok {
					judge(poster, "passive", false)
				}
			case "audio":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "passive", false)
				}
			case "frame":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "embed", false)
				}
			case "body", "table", "thead", "tbody", "tfoot", "tr", "td", "th":
				if bg, ok := tag.attrs["background"]; ok {
					judge(bg, "passive", false)
				}
			case "iframe":
				// srcdoc takes precedence over src. An
				// http iframe is active mixed content
				// (2026-12-29), not passive.
				if _, srcdoc := tag.attrs["srcdoc"]; !srcdoc {
					if src, ok := tag.attrs["src"]; ok {
						judge(src, "embed", false)
					}
				}
			case "input":
				// Enumerated attribute: the keyword matches
				// exactly (ASCII case-insensitive); a padded
				// value is the text state and loads nothing.
				if strings.EqualFold(tag.attrs["type"], "image") {
					if src, ok := tag.attrs["src"]; ok {
						judge(src, "passive", false)
					}
				}
			case "embed":
				if src, ok := tag.attrs["src"]; ok {
					judge(src, "embed", false)
				}
			case "object":
				if data, ok := tag.attrs["data"]; ok {
					judge(data, "embed", false)
				}
			}
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = capSorted(sortedKeys(g.identities), 64)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = capSorted(sortedKeys(g.hosts), 64)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// resolve parses a subresource reference against the page
// (or base) URL the way a browser resolves it: tab/LF/CR
// removed anywhere, leading/trailing C0 controls and
// spaces trimmed, backslashes read as slashes in
// authority spellings (https:\\host, \\host).
func resolve(page *url.URL, src string) *url.URL {
	ref, err := parseURLLoose(cleanURLRef(src))
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
}

// parseURLLoose is url.Parse plus the browser's
// percent-decoded-host reading: Go rejects escapes in
// the host, browsers decode them, so
// "https://%63dn.example/x.js" loads from cdn.example
// and must be judged, not skipped (wave 29). The
// decoded host must be plain host characters.
func parseURLLoose(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		if strings.HasPrefix(raw, "//") {
			i = -1 // authority starts at raw[2:]
		} else {
			return parsed, err
		}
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
		return parsed, err
	}
	for _, r := range decoded {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '.' || r == '-' || r == '_' ||
			r == ':' || r == '[' || r == ']') {
			return parsed, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// isInvisibleRune reports zero-width, bidi-control,
// soft-hyphen and variation-selector runes: padding that
// must not split one identity or method into two, nor
// ride into a report as spoofing bytes.
func isInvisibleRune(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x2069 ||
		r >= 0xfe00 && r <= 0xfe0f || r >= 0xe0100 && r <= 0xe01ef ||
		r == 0xfeff || r == 0x00ad || r == 0x061c || r == 0x180e
}

// homoglyphs folds Cyrillic/Greek letters that render as
// Latin ones to the letter they imitate, so a lookalike
// spelling cannot split one identity or route in two
// (the exposure/shadow direction; a legitimately
// non-Latin name partially folds — deliberate tradeoff).
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

// foldLookalikes folds fullwidth ASCII to ASCII, drops
// invisible/format runes and folds homoglyph letters.
// Ideographic/fullwidth full stops fold to '.' only when
// dot is set (host spellings a browser's IDNA mapping
// treats as label separators).
func foldLookalikes(s string, dot bool) string {
	return foldLookalikesMode(s, dot, true)
}

// foldHostLookalikes is foldLookalikes without homoglyph
// folding: a Cyrillic homograph host is a different host
// a browser loads from, not the Latin one it imitates —
// folding it would read a homograph CDN as same-origin
// (wave 40).
func foldHostLookalikes(s string) string {
	return foldLookalikesMode(s, true, false)
}

func foldLookalikesMode(s string, dot, homoglyph bool) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isInvisibleRune(r):
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case dot && (r == 0x3002 || r == 0xff61):
			return '.'
		}
		if homoglyph {
			if folded, ok := homoglyphs[r]; ok {
				return folded
			}
			// Math/circled disguises fold for labels only
			// (2026-12-25 guard sample 4); the host path
			// (homoglyph=false) keeps them distinct.
			return foldDisguisedRune(r)
		}
		return r
	}, s)
}

// containsSecretShape reports whether a recorded label,
// method or host label carries credential material: a
// known credential prefix glued anywhere, a token- or
// email-shaped field, or a credential name=value pair.
// Such values render redacted, never verbatim.
func containsSecretShape(s string) bool {
	s = foldDisguisedString(s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk_live_", "sk-test-", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxs-", "akia", "asia", "aiza", "-----begin",
		"password=", "passwd=", "token=", "secret=", "api_key=",
		"apikey=", "access_token=", "session=", "credential=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
			r == '/' || r == ':' || r == '|' || r == ',' || r == ';'
	}) {
		if models.IsTokenPathSegment(field) || isEmailShaped(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	at := strings.Index(s, "@")
	return at > 0 && strings.Contains(s[at+1:], ".") &&
		!strings.HasSuffix(s, ".")
}

// redactedHash renders a secret-shaped value as a stable
// redacted record: distinct secrets stay distinct entries
// without the value ever printing.
func redactedHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

func capSorted(values []string, max int) []string {
	if len(values) > max {
		return values[:max]
	}
	return values
}

// displayHost renders a recorded host safely: fullwidth
// and ideographic-dot spellings fold to the host a
// browser loads from, format padding drops, and a
// token-shaped label (a secret subdomain) redacts.
func displayHost(host string) string {
	host = foldHostLookalikes(strings.ToLower(host))
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if label != "" && containsSecretShape(label) {
			labels[i] = "{redacted}"
		}
	}
	return strings.Join(labels, ".")
}

func displayHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, displayHost(host))
	}
	return out
}

func displayIdentities(identities []string) []string {
	out := make([]string, 0, len(identities))
	for _, id := range identities {
		if folded := normalizeLabel(id); folded != "" {
			out = append(out, folded)
		}
	}
	return out
}

// displayTemplate scrubs a template segment by segment
// for Detail: credential pairs and secret-shaped segments
// redact, lookalikes fold, oversized segments fold, and
// control-bearing segments fold to {redacted} via
// models.FoldPathSegment (wave 7B). A normal template
// renders unchanged.
func displayTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		parts[i] = cleanSegmentDisplay(seg)
	}
	return strings.Join(parts, "/")
}

func cleanSegmentDisplay(seg string) string {
	seg = foldLookalikes(seg, false)
	if name, _, ok := strings.Cut(seg, "="); ok && credentialSegmentName(name) {
		return strings.ToLower(name) + "={redacted}"
	}
	if containsSecretShape(seg) {
		return "{redacted}"
	}
	seg = models.FoldPathSegment(seg)
	if len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	return cleanSegment(seg)
}

func credentialSegmentName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "password", "passwd", "pwd", "token", "secret", "api_key",
		"apikey", "access_token", "session", "session_id",
		"credential", "credentials", "authorization", "auth":
		return true
	}
	return false
}

// normalizeLabel folds an identity label for aggregation:
// control characters become field breaks, invisible
// padding drops, the first field wins, and the result is
// capped — so padding cannot split one identity, inject
// lines into a rendered Detail, or echo unbounded text.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	label = foldLookalikes(label, false)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	first := fields[0]
	if containsSecretShape(first) || containsSecretShape(label) {
		return redactedHash(strings.TrimSpace(label))
	}
	return capLabel(strings.ToLower(first), 128)
}

// normalizeMethod upper-cases a method and drops
// whitespace (including NBSP), control and invisible
// characters inside it, capped like a label.
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return redactedHash(strings.TrimSpace(method))
	}
	method = foldLookalikes(method, false)
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f ||
			r > 0x7f && unicode.IsSpace(r) {
			return -1
		}
		return r
	}, method)
	return capLabel(strings.ToUpper(method), 32)
}

// capLabel truncates to at most max bytes on a rune
// boundary.
func capLabel(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func cleanURLRef(src string) string {
	s := wsStripReplacer.Replace(src)
	s = strings.Trim(s, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	if len(s) >= 2 && isSlash(s[0]) && isSlash(s[1]) {
		// Authority spelling: //host, \\host, /\host.
		return "//" + strings.ReplaceAll(s[2:], `\`, "/")
	}
	if i := strings.Index(s, ":"); i > 0 {
		scheme := strings.ToLower(s[:i])
		if scheme == "http" || scheme == "https" || scheme == "ws" || scheme == "wss" {
			rest := s[i+1:]
			j := 0
			for j < len(rest) && isSlash(rest[j]) {
				j++
			}
			if j > 0 {
				return scheme + "://" + strings.ReplaceAll(rest[j:], `\`, "/")
			}
			// Slash-less special scheme: a browser reads
			// https:cdn.example.net/x.js as an authority
			// reference to that host. A query/fragment-only
			// or dot-relative remainder stays relative.
			if rest != "" && !strings.HasPrefix(rest, "?") &&
				!strings.HasPrefix(rest, "#") && !strings.HasPrefix(rest, ".") {
				return scheme + "://" + strings.ReplaceAll(rest, `\`, "/")
			}
		}
	}
	return s
}

func isSlash(b byte) bool { return b == '/' || b == '\\' }

// isCrossOrigin compares canonical hosts: case and a
// trailing dot fold, IP literals compare by address
// (expanded/4-in-6 spellings are the same host), ports
// compare numerically so a leading-zero default port
// (":0443") folds and a non-default explicit port is a
// different origin (wave 29: both spellings previously
// false-positived as cross-origin). Scheme alone does
// not make a same-host http subresource cross-origin
// here — that is the mixed-content verdict's axis.
func isCrossOrigin(page, resolved *url.URL) bool {
	if canonicalHost(page.Hostname()) != canonicalHost(resolved.Hostname()) {
		return true
	}
	// Ports compare by effective value: a page on a
	// non-default port loading the same host on the
	// default port is cross-origin, explicit or not.
	// Scheme alone (http on an https page, both on their
	// scheme defaults) is the mixed-content axis, not
	// this one.
	pagePort, subPort := effectivePort(page), effectivePort(resolved)
	if pagePort == subPort {
		return false
	}
	pageDef, _ := strconv.Atoi(defaultPort(page.Scheme))
	subDef, _ := strconv.Atoi(defaultPort(resolved.Scheme))
	return !(pagePort == pageDef && subPort == subDef)
}

// canonicalHost folds a hostname to the one spelling a
// browser loads from: case and a trailing dot fold, IP
// literals (including WHATWG IPv4 spellings) compare by
// address, and a punycode label compares as the unicode
// label it encodes.
func canonicalHost(host string) string {
	host = strings.TrimRight(foldHostLookalikes(strings.ToLower(host)), ".")
	if ip, candidate, valid := parseWHATWGIPv4(host); candidate && valid {
		return ip.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// isLoopbackHost reports whether a hostname is loopback:
// localhost (or a *.localhost name) or a loopback IP in
// any spelling a browser accepts. http loopback is
// potentially trustworthy, so it is never mixed content.
func isLoopbackHost(host string) bool {
	host = strings.TrimRight(foldHostLookalikes(strings.ToLower(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip, candidate, valid := parseWHATWGIPv4(host); candidate && valid {
		return ip.IsLoopback()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// parseWHATWGIPv4 parses the IPv4 spellings browsers
// accept (127.1, 0177.0.0.1, 0x7f000001, 2130706433).
// candidate reports whether the host ends in a number and
// so is read as an IPv4 attempt at all; a candidate that
// is not valid (999.1.1.1, example.123) is a host a
// browser rejects outright.
func parseWHATWGIPv4(host string) (ip net.IP, candidate, valid bool) {
	if strings.Contains(host, ":") {
		return nil, false, false // IPv6 literal, not IPv4
	}
	parts := strings.Split(host, ".")
	check := parts
	if len(check) > 1 && check[len(check)-1] == "" {
		check = check[:len(check)-1]
	}
	last := check[len(check)-1]
	if last == "" {
		return nil, false, false
	}
	if _, ok := parseIPv4Number(last); !ok && !isAllDigits(last) {
		return nil, false, false
	}
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return nil, true, false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, true, false
		}
		n, ok := parseIPv4Number(part)
		if !ok {
			return nil, true, false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return nil, true, false
		}
	}
	if nums[len(nums)-1] >= uint64(1)<<(8*(5-len(nums))) {
		return nil, true, false
	}
	addr := nums[len(nums)-1]
	for i, n := range nums[:len(nums)-1] {
		addr += n << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)), true, true
}

// parseIPv4Number parses one WHATWG IPv4 part: 0x-prefixed
// hex, leading-zero octal, otherwise decimal. Values cap
// above 2^32 so range checks still reject them.
func parseIPv4Number(s string) (uint64, bool) {
	radix := uint64(10)
	switch {
	case len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'):
		radix, s = 16, s[2:]
	case len(s) >= 2 && s[0] == '0':
		radix, s = 8, s[1:]
	}
	if s == "" {
		return 0, true // "0x" and "0" both read as zero
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		var d uint64
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		if d >= radix {
			return 0, false
		}
		if n <= 0xffffffff {
			n = n*radix + d
		}
	}
	return n, true
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492) so it compares equal to its unicode
// spelling. Bounded and total: any malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		// Bias adaptation (RFC 3492 section 6.1).
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// effectivePort is the numeric port, defaulting by
// scheme; an unparseable port stays distinct via -1
// only when present (url.Parse already rejects most).
func effectivePort(u *url.URL) int {
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			return n
		}
		return -1
	}
	if n, err := strconv.Atoi(defaultPort(u.Scheme)); err == nil {
		return n
	}
	return 0
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
}

// validIntegrity reports whether an integrity attribute
// carries at least one token a browser would enforce:
// sha256/384/512 with a base64 digest of the right length.
// Empty, unknown-algorithm and wrong-length metadata
// enforces nothing.
func validIntegrity(attr string) bool {
	for _, token := range asciiFields(attr) {
		algo, digest, ok := strings.Cut(token, "-")
		if !ok {
			continue
		}
		digest, _, _ = strings.Cut(digest, "?")
		want := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[strings.ToLower(algo)]
		if want == 0 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(digest)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(digest)
		}
		if err == nil && len(raw) == want {
			return true
		}
	}
	return false
}

var jsMIMEEssences = map[string]bool{
	"application/ecmascript": true, "application/javascript": true,
	"application/x-ecmascript": true, "application/x-javascript": true,
	"text/ecmascript": true, "text/javascript": true,
	"text/javascript1.0": true, "text/javascript1.1": true,
	"text/javascript1.2": true, "text/javascript1.3": true,
	"text/javascript1.4": true, "text/javascript1.5": true,
	"text/jscript": true, "text/livescript": true,
	"text/x-ecmascript": true, "text/x-javascript": true,
}

// scriptTypeLoads reports whether a script element's type
// makes a browser fetch and run its src: absent/empty,
// module, or a JavaScript MIME type essence. A text/plain
// or importmap script loads nothing from src.
func scriptTypeEssence(typ string) string {
	return strings.ToLower(strings.Trim(strings.Split(typ, ";")[0], " \t\n\f\r"))
}

func scriptTypeLoads(typ string) bool {
	essence := scriptTypeEssence(typ)
	return essence == "" || essence == "module" || jsMIMEEssences[essence]
}

// styleTypeLoads reports whether a style element or
// stylesheet link type makes a browser apply it: absent,
// empty, or a text/css essence. A text/plain style block
// is inert text and its @imports load nothing (wave 11).
func styleTypeLoads(typ string) bool {
	essence := scriptTypeEssence(typ)
	return essence == "" || essence == "text/css"
}

// scriptPreloadTypeLoads is scriptTypeLoads without the
// module keyword, which is not a MIME type a preload
// type attribute can carry.
func scriptPreloadTypeLoads(typ string) bool {
	essence := scriptTypeEssence(typ)
	return essence == "" || jsMIMEEssences[essence]
}

// validPort reports whether the URL port, if present, is
// one a browser accepts (0-65535). Go parses :99999
// happily; a browser rejects the whole URL, so nothing
// loads from it and it never becomes the document base.
func validPort(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n <= 65535
}

// asciiFields splits on ASCII whitespace only: NBSP does
// not separate HTML tokens.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

func containsToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

// srcsetCandidates returns the URL of each srcset
// candidate; descriptors are dropped. Parsing follows
// the HTML srcset algorithm: a candidate URL runs to
// whitespace, a trailing comma ends the candidate with
// no descriptor (so descriptor-less candidates after the
// first are not lost), and a data: candidate keeps its
// inner commas and is judged (and skipped) whole.
func srcsetCandidates(srcset string) []string {
	var out []string
	rest := srcset
	for {
		rest = strings.TrimLeft(rest, " \t\n\f\r,")
		if rest == "" {
			return out
		}
		end := strings.IndexAny(rest, " \t\n\f\r")
		if end < 0 {
			out = append(out, strings.TrimSuffix(rest, ","))
			return out
		}
		url := rest[:end]
		rest = rest[end:]
		if strings.HasSuffix(url, ",") {
			out = append(out, strings.TrimSuffix(url, ","))
			continue
		}
		out = append(out, url)
		if i := strings.Index(rest, ","); i >= 0 {
			rest = rest[i+1:]
		} else {
			return out
		}
	}
}

// htmlTag is one opening tag with its attributes, first
// duplicate winning as in HTML parsing, values
// entity-decoded. foreign marks svg/math content, which
// loads via href rather than src.
type htmlTag struct {
	name    string
	attrs   map[string]string
	foreign bool
	// content is the raw text of a style element, kept so
	// leading @import rules can be judged; other raw-text
	// content is inert and discarded.
	content string
	// parent is the enclosing element's name ("" at top
	// level), for elements that only load as a specific
	// parent's child (<source>, <track>).
	parent string
}

var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true,
	"embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "param": true,
	"source": true, "track": true, "wbr": true,
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true, "noscript": true,
}

// breakoutElements pop out of svg/math foreign content
// back to HTML when a browser meets them there.
var breakoutElements = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true,
	"br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true,
	"embed": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"hr": true, "i": true, "img": true, "li": true,
	"listing": true, "menu": true, "meta": true, "nobr": true,
	"ol": true, "p": true, "pre": true, "ruby": true,
	"s": true, "small": true, "span": true, "strong": true,
	"strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

// scanTags tokenises opening tags a browser would act on:
// comments (including abrupt and incorrectly-closed
// spellings), doctypes and bogus comments are skipped,
// quoted attribute values may contain '>', the content of
// raw-text elements (script, style, textarea, title,
// noscript, iframe fallback and friends), template
// content and everything after <plaintext> is inert text,
// and svg/math foreign content is marked until an HTML
// integration point (foreignObject, desc, title,
// annotation-xml, MathML text elements) or a breakout
// element returns to HTML. An unterminated tag at EOF is
// never emitted. One linear pass: no rescanning.
func scanTags(body string) []htmlTag {
	var tags []htmlTag
	lower := asciiLower(body)
	type context struct {
		name        string
		integration bool
	}
	var stack []context
	var elemStack []string
	// "In select"/"in frameset" modes (2026-12-29b)
	// ignore link/style/img/base/meta tokens; script
	// and template are still processed in select.
	inSelect := false
	framesetDepth := 0
	framesetDone := false
	parentOf := func() string {
		if len(elemStack) == 0 {
			return ""
		}
		return elemStack[len(elemStack)-1]
	}
	inForeign := func() bool {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].integration {
				return false
			}
			if stack[i].name == "svg" || stack[i].name == "math" {
				return true
			}
		}
		return false
	}
	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			rest := body[i:]
			switch {
			case strings.HasPrefix(rest, "<!-->"):
				i += len("<!-->")
			case strings.HasPrefix(rest, "<!--->"):
				i += len("<!--->")
			default:
				end := commentEnd(body, i+4)
				if end < 0 {
					return tags
				}
				i = end
			}
			continue
		case inForeign() && strings.HasPrefix(body[i:], "<![CDATA["):
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				return tags
			}
			i += 9 + end + 3
			continue
		case i+2 < len(body) && body[i+1] == '/' && isASCIILetter(body[i+2]):
			// Closing tag: pop any foreign context it ends.
			j := i + 2
			for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '/' && body[j] != '>' {
				j++
			}
			name := lower[i+2 : j]
			i = skipTagRest(body, j)
			if !inForeign() {
				switch name {
				case "select":
					inSelect = false
				case "frameset":
					if framesetDepth > 0 {
						framesetDepth--
						if framesetDepth == 0 {
							framesetDone = true
						}
					}
				}
			}
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k].name == name {
					stack = stack[:k]
					break
				}
			}
			for k := len(elemStack) - 1; k >= 0; k-- {
				if elemStack[k] == name {
					elemStack = elemStack[:k]
					break
				}
			}
			continue
		case i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?' || body[i+1] == '/'):
			// Doctype or bogus comment: to the first '>'.
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				return tags
			}
			i += end + 1
			continue
		case i+1 >= len(body) || !isASCIILetter(body[i+1]):
			i++
			continue
		}
		tag, next, selfClosing, ok := parseTag(body, i)
		if !ok {
			return tags // EOF inside the tag: never emitted
		}
		i = next
		if inForeign() {
			switch {
			case breakoutElements[tag.name] ||
				tag.name == "font" && (hasAttr(tag, "color") || hasAttr(tag, "face") || hasAttr(tag, "size")):
				stack = nil // breakout: HTML again
				elemStack = nil
			case tag.name == "svg" || tag.name == "math":
				if !selfClosing {
					stack = append(stack, context{name: tag.name})
					elemStack = append(elemStack, tag.name)
				}
				continue
			case isIntegrationPoint(tag):
				if !selfClosing {
					stack = append(stack, context{name: tag.name, integration: true})
					elemStack = append(elemStack, tag.name)
				}
				continue
			case tag.name == "template":
				i = skipTemplate(body, lower, i)
				continue
			case tag.name == "style":
				tag.foreign = true
				tag.parent = parentOf()
				if !selfClosing {
					contentEnd, after := rawTextClose(body, lower, i, "style")
					tag.content = body[i:contentEnd]
					i = after
				}
				tags = append(tags, tag)
				continue
			default:
				tag.foreign = true
				tag.parent = parentOf()
				if !selfClosing && !voidElements[tag.name] {
					elemStack = append(elemStack, tag.name)
				}
				tags = append(tags, tag)
				continue
			}
		}
		tag.parent = parentOf()
		if inSelect {
			switch tag.name {
			case "script", "template":
			case "input", "keygen", "textarea", "table":
				inSelect = false // table pops the select (2026-12-29c)
			case "select":
				inSelect = false
				continue
			default:
				continue
			}
		} else if framesetDepth > 0 || framesetDone {
			switch tag.name {
			case "script":
				if framesetDone {
					// "After frameset" mode ignores a
					// script token (2026-12-29c); skip
					// its raw content so markup spelled
					// there stays text.
					_, after := rawTextClose(body, lower, i, tag.name)
					i = after
					continue
				}
			case "frame", "frameset", "noframes":
				if framesetDone {
					continue
				}
				if tag.name == "frameset" {
					framesetDepth++
				}
			default:
				continue
			}
		}
		switch {
		case tag.name == "plaintext":
			return tags // the rest is text
		case tag.name == "svg" || tag.name == "math":
			if !selfClosing {
				stack = append(stack, context{name: tag.name})
				elemStack = append(elemStack, tag.name)
			}
		case tag.name == "template":
			i = skipTemplate(body, lower, i)
		case rawTextElements[tag.name]:
			contentEnd, after := rawTextClose(body, lower, i, tag.name)
			if tag.name == "style" {
				tag.content = body[i:contentEnd]
			}
			tags = append(tags, tag)
			i = after
		default:
			if tag.name == "select" {
				inSelect = true
			}
			if tag.name == "frameset" && framesetDepth == 0 {
				framesetDepth = 1
			}
			// A self-closing solidus on a non-void HTML
			// element is ignored: <picture/> stays open.
			if !voidElements[tag.name] {
				elemStack = append(elemStack, tag.name)
			}
			tags = append(tags, tag)
		}
	}
	return tags
}

func hasAttr(tag htmlTag, name string) bool {
	_, ok := tag.attrs[name]
	return ok
}

// isIntegrationPoint reports HTML integration points and
// MathML text integration points inside foreign content.
func isIntegrationPoint(tag htmlTag) bool {
	switch tag.name {
	case "foreignobject", "desc", "title",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := strings.ToLower(strings.TrimSpace(tag.attrs["encoding"]))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}

// commentEnd returns the index just past a comment close
// (--> or the incorrectly-closed --!>) at or after from,
// or -1 if the comment never closes.
func commentEnd(body string, from int) int {
	plain := strings.Index(body[from:], "-->")
	bang := strings.Index(body[from:], "--!>")
	switch {
	case plain < 0 && bang < 0:
		return -1
	case bang >= 0 && (plain < 0 || bang < plain):
		return from + bang + len("--!>")
	default:
		return from + plain + len("-->")
	}
}

// parseTag parses one opening tag at start, returning the
// tag, the index just past '>', whether it spelled a
// self-closing "/>", and whether it closed at all.
func parseTag(body string, start int) (htmlTag, int, bool, bool) {
	i := start + 1
	nameStart := i
	for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '/' && body[i] != '>' {
		i++
	}
	tag := htmlTag{name: asciiLower(body[nameStart:i]), attrs: map[string]string{}}
	for i < len(body) {
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return tag, i + 1, false, true
		}
		if body[i] == '/' {
			// Only "/>" is self-closing; a solidus before
			// an attribute name is recovered from.
			if i+1 < len(body) && body[i+1] == '>' {
				return tag, i + 2, true, true
			}
			i++
			continue
		}
		attrStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '/' && body[i] != '>' {
			i++
		}
		name := asciiLower(body[attrStart:i])
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		value := ""
		if i < len(body) && body[i] == '=' {
			i++
			for i < len(body) && isHTMLSpace(body[i]) {
				i++
			}
			if i < len(body) && (body[i] == '"' || body[i] == '\'') {
				quote := body[i]
				i++
				valueStart := i
				for i < len(body) && body[i] != quote {
					i++
				}
				value = body[valueStart:i]
				if i < len(body) {
					i++
				}
			} else {
				valueStart := i
				for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				value = body[valueStart:i]
			}
		}
		if name != "" {
			if _, seen := tag.attrs[name]; !seen {
				tag.attrs[name] = html.UnescapeString(value)
			}
		}
	}
	return tag, i, false, false
}

// skipTagRest returns the index just past the '>' ending
// a tag whose name ends at from, honouring quoted
// attribute values; len(body) if it never closes.
func skipTagRest(body string, from int) int {
	for i := from; i < len(body); i++ {
		switch body[i] {
		case '"', '\'':
			quote := body[i]
			i++
			for i < len(body) && body[i] != quote {
				i++
			}
		case '>':
			return i + 1
		}
	}
	return len(body)
}

// tagNameEnds reports whether the byte at pos ends a tag
// name (whitespace, solidus, '>' or EOF), so </scriptx>
// never closes a script.
func tagNameEnds(body string, pos int) bool {
	return pos >= len(body) || isHTMLSpace(body[pos]) ||
		body[pos] == '/' || body[pos] == '>'
}

func skipRawText(body, lower string, i int, name string) int {
	_, after := rawTextClose(body, lower, i, name)
	return after
}

// rawTextClose finds the close of a raw-text element:
// the index where its content ends and the index just
// past the closing tag. A fake close (</scriptx>) closes
// nothing.
func rawTextClose(body, lower string, i int, name string) (int, int) {
	if name == "script" {
		return scriptClose(body, lower, i)
	}
	needle := "</" + name
	for {
		idx := strings.Index(lower[i:], needle)
		if idx < 0 {
			return len(body), len(body)
		}
		pos := i + idx
		if tagNameEnds(body, pos+len(needle)) {
			return pos, skipTagRest(body, pos+len(needle))
		}
		i = pos + len(needle)
	}
}

// scriptClose finds a script element's close under the
// script-data escaped states: after <!-- a nested
// <script> double-escapes, the next </script> only ends
// the double escape (the markup after it is still script
// text), and --> ends the escape from either escaped
// state (review 2026-12-28c: ignoring it while
// double-escaped swallowed the real elements after the
// close). <!--> and <!---> never enter the escape. A
// plain first-</script> scan invents elements out of
// that text (wave 11).
func scriptClose(body, lower string, i int) (int, int) {
	escaped, doubleEscaped := false, false
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		dash := -1
		if escaped {
			dash = strings.Index(body[i:], "-->")
		}
		if dash >= 0 && (lt < 0 || dash < lt) {
			escaped, doubleEscaped = false, false
			i += dash + len("-->")
			continue
		}
		if lt < 0 {
			break
		}
		pos := i + lt
		switch {
		case strings.HasPrefix(body[pos:], "<!--") && !escaped:
			rest := body[pos+len("<!--"):]
			switch {
			case strings.HasPrefix(rest, ">"):
				i = pos + len("<!-->")
			case strings.HasPrefix(rest, "->"):
				i = pos + len("<!--->")
			default:
				escaped = true
				i = pos + len("<!--")
			}
		case strings.HasPrefix(lower[pos:], "</script") &&
			tagNameEnds(body, pos+len("</script")):
			if doubleEscaped {
				doubleEscaped = false
				i = skipTagRest(body, pos+len("</script"))
				continue
			}
			return pos, skipTagRest(body, pos+len("</script"))
		case escaped && !doubleEscaped &&
			strings.HasPrefix(lower[pos:], "<script") &&
			tagNameEnds(body, pos+len("<script")):
			doubleEscaped = true
			i = pos + len("<script")
		default:
			i = pos + 1
		}
	}
	return len(body), len(body)
}

// cssImports returns the URLs of leading @import rules
// in a stylesheet: the only position a browser honours
// them (after @charset and empty @layer statements, CDO/
// CDC wrappers aside). An @import after any other rule,
// inside a conditional group, a comment or a string is
// inert and never returned.
func cssImports(content string) []string {
	css := stripCSSComments(content)
	var out []string
	seenCharset, seenRule := false, false
	i := 0
	for i < len(css) {
		i = skipCSSSpace(css, i)
		if i >= len(css) {
			break
		}
		if end, ok := matchCSSAtRule(css, i, "charset"); ok {
			_ = end
			// @charset counts only once, before every
			// other rule; a second or late @charset is
			// an unknown at-rule and drops the @imports
			// after it (wave 40).
			if seenCharset || seenRule {
				return out
			}
			seenCharset = true
			stmtEnd, terminated := cssStatementEnd(css, i)
			if !terminated {
				return out
			}
			i = stmtEnd
			continue
		}
		if _, ok := matchCSSAtRule(css, i, "layer"); ok {
			seenRule = true
			stmtEnd, terminated := cssStatementEnd(css, i)
			if !terminated {
				return out // a block rule: later imports are inert
			}
			i = stmtEnd
			continue
		}
		if kwEnd, ok := matchCSSAtRule(css, i, "import"); ok {
			seenRule = true
			end, _ := cssStatementEnd(css, i)
			if imp := cssImportURL(css[kwEnd:end]); imp != "" {
				out = append(out, imp)
			}
			i = end
			continue
		}
		switch {
		case strings.HasPrefix(css[i:], "<!--"):
			i += len("<!--")
		case strings.HasPrefix(css[i:], "-->"):
			i += len("-->")
		default:
			return out
		}
	}
	return out
}

// cssURLs extracts the url(...) references a stylesheet or
// style attribute actually loads — backgrounds, fonts,
// cursors, masks (wave 5B). @import references are judged
// separately as styles and skipped here so they are not
// double-counted; comments, string literals, custom-property
// values (inert until a var() uses them, and that use site
// carries no URL) and @supports preludes load nothing.
func cssURLs(content string) []string {
	css := stripCSSComments(content)
	var out []string
	i := 0
	for i < len(css) && len(out) < 256 {
		switch css[i] {
		case '"', '\'':
			i = skipCSSString(css, i)
			continue
		case '@':
			if _, ok := matchCSSAtRule(css, i, "import"); ok {
				end, _ := cssStatementEnd(css, i)
				i = end
				continue
			}
			if _, ok := matchCSSAtRule(css, i, "supports"); ok {
				// Skip the condition prelude; rules inside
				// the block still load.
				depth := 0
				for i < len(css) {
					switch css[i] {
					case '"', '\'':
						i = skipCSSString(css, i)
						continue
					case '(':
						depth++
					case ')':
						if depth > 0 {
							depth--
						}
					case '{':
						if depth == 0 {
							i++
							goto preludeDone
						}
					case ';':
						if depth == 0 {
							i++
							goto preludeDone
						}
					}
					i++
				}
			preludeDone:
				continue
			}
			i++
			continue
		}
		end := cssIdentEnd(css, i)
		if end == i {
			i++
			continue
		}
		if !strings.EqualFold(cssUnescape(css[i:end]), "url") ||
			end >= len(css) || css[end] != '(' {
			i = end
			continue
		}
		// A url() in a custom-property value loads nothing
		// by itself.
		declStart := strings.LastIndexAny(css[:i], ";{}") + 1
		decl := css[declStart:i]
		customProp := false
		if colon := strings.Index(decl, ":"); colon >= 0 {
			customProp = strings.HasPrefix(
				strings.TrimSpace(decl[:colon]), "--")
		}
		inner := end + 1
		for inner < len(css) && isHTMLSpace(css[inner]) {
			inner++
		}
		var raw string
		if inner < len(css) && (css[inner] == '"' || css[inner] == '\'') {
			strEnd := skipCSSString(css, inner)
			if strEnd >= inner+2 {
				raw = css[inner+1 : strEnd-1]
			}
			i = strEnd
			if i < len(css) && css[i] == ')' {
				i++
			}
		} else {
			start := inner
			for inner < len(css) && css[inner] != ')' {
				if css[inner] == '\\' && inner+1 < len(css) {
					inner++
				}
				inner++
			}
			raw = css[start:inner]
			i = inner
			if i < len(css) {
				i++ // the closing paren
			}
		}
		if !customProp {
			if u := cssUnescape(strings.Trim(raw, " \t\n\f\r")); u != "" {
				out = append(out, u)
			}
		}
	}
	return out
}

// matchCSSAtRule matches an at-keyword at i, CSS escapes
// in the keyword included (@\69mport is @import to a
// browser), returning the index just past the keyword.
func matchCSSAtRule(css string, i int, rule string) (int, bool) {
	if i >= len(css) || css[i] != '@' {
		return 0, false
	}
	end := cssIdentEnd(css, i+1)
	if end == i+1 {
		return 0, false
	}
	if !strings.EqualFold(cssUnescape(css[i+1:end]), rule) {
		return 0, false
	}
	return end, true
}

// cssIdentEnd returns the index just past the CSS
// identifier starting at i, stepping over escapes whole
// (a hex escape plus its one whitespace terminator, or a
// single escaped character).
func cssIdentEnd(css string, i int) int {
	for i < len(css) {
		switch {
		case css[i] == '\\' && i+1 < len(css) &&
			css[i+1] != '\n' && css[i+1] != '\r' && css[i+1] != '\f':
			i++
			digits := 0
			for i < len(css) && digits < 6 && isHexDigit(css[i]) {
				i++
				digits++
			}
			if digits > 0 {
				if i < len(css) && isHTMLSpace(css[i]) {
					i++
				}
			} else {
				i++
			}
		case isCSSIdent(css[i]):
			i++
		default:
			return i
		}
	}
	return i
}

func isCSSIdent(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
		b >= '0' && b <= '9' || b == '-' || b == '_' || b >= 0x80
}

func skipCSSSpace(css string, i int) int {
	for i < len(css) && isHTMLSpace(css[i]) {
		i++
	}
	return i
}

// cssStatementEnd returns the index just past the ';'
// ending the statement at i, honouring strings and
// parentheses (a data: URL carries semicolons), and
// whether a ';' terminated it before any block opened.
func cssStatementEnd(css string, i int) (int, bool) {
	depth := 0
	for i < len(css) {
		switch css[i] {
		case '"', '\'':
			i = skipCSSString(css, i)
		case '(':
			depth++
			i++
		case ')':
			if depth > 0 {
				depth--
			}
			i++
		case ';':
			if depth == 0 {
				return i + 1, true
			}
			i++
		case '{':
			if depth == 0 {
				return i, false
			}
			i++
		default:
			i++
		}
	}
	return len(css), false
}

func skipCSSString(css string, i int) int {
	quote := css[i]
	i++
	for i < len(css) && css[i] != quote {
		if css[i] == '\\' {
			i++
		}
		i++
	}
	if i < len(css) {
		i++
	}
	return i
}

// cssImportURL extracts the URL from the part of an
// @import statement after the keyword: a string literal
// or url(...) form (the function name may carry CSS
// escapes, \75rl(...) included), escapes resolved.
func cssImportURL(rest string) string {
	rest = strings.Trim(rest, " \t\n\f\r")
	if end := cssIdentEnd(rest, 0); end > 0 && end < len(rest) &&
		rest[end] == '(' && strings.EqualFold(cssUnescape(rest[:end]), "url") {
		inner := rest[end+1:]
		if close := strings.LastIndex(inner, ")"); close >= 0 {
			inner = inner[:close]
		}
		inner = strings.Trim(inner, " \t\n\f\r")
		if len(inner) >= 2 && (inner[0] == '"' || inner[0] == '\'') {
			if strEnd := skipCSSString(inner, 0); strEnd >= 2 {
				inner = inner[1 : strEnd-1]
			}
		}
		return cssUnescape(strings.Trim(inner, " \t\n\f\r"))
	}
	if len(rest) >= 1 && (rest[0] == '"' || rest[0] == '\'') {
		end := skipCSSString(rest, 0)
		if end >= 2 {
			return cssUnescape(rest[1 : end-1])
		}
	}
	return ""
}

func cssUnescape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if s[i] == '\n' || s[i] == '\r' || s[i] == '\f' {
			continue // line continuation
		}
		hexDigits := 0
		value := 0
		for i < len(s) && hexDigits < 6 && isHexDigit(s[i]) {
			value = value*16 + hexValue(s[i])
			i++
			hexDigits++
		}
		if hexDigits > 0 {
			if i < len(s) && isHTMLSpace(s[i]) {
				i++ // one whitespace terminator is consumed
			}
			i--
			if value == 0 || value > 0x10ffff {
				b.WriteRune(0xfffd)
			} else {
				b.WriteRune(rune(value))
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexDigit(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func hexValue(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	default:
		return int(b-'A') + 10
	}
}

// stripCSSComments replaces /* */ comments with a space,
// leaving string literals untouched.
func stripCSSComments(css string) string {
	if !strings.Contains(css, "/*") {
		return css
	}
	var b strings.Builder
	for i := 0; i < len(css); {
		switch {
		case css[i] == '"' || css[i] == '\'':
			end := skipCSSString(css, i)
			b.WriteString(css[i:end])
			i = end
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			b.WriteByte(' ')
			if end < 0 {
				return b.String()
			}
			i += 2 + end + 2
		default:
			b.WriteByte(css[i])
			i++
		}
	}
	return b.String()
}

// skipTemplate skips template content in one pass,
// tracking nesting and stepping over comments and
// raw-text elements whose text may spell a fake
// </template>. Deeply nested templates stay linear.
func skipTemplate(body, lower string, i int) int {
	depth := 1
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return len(body)
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			rest := body[i:]
			switch {
			case strings.HasPrefix(rest, "<!-->"):
				i += len("<!-->")
			case strings.HasPrefix(rest, "<!--->"):
				i += len("<!--->")
			default:
				end := commentEnd(body, i+4)
				if end < 0 {
					return len(body)
				}
				i = end
			}
		case strings.HasPrefix(lower[i:], "</template") &&
			tagNameEnds(body, i+len("</template")):
			depth--
			i = skipTagRest(body, i+len("</template"))
			if depth == 0 {
				return i
			}
		case strings.HasPrefix(lower[i:], "<template") &&
			tagNameEnds(body, i+len("<template")):
			depth++
			i = skipTagRest(body, i+len("<template"))
		default:
			// A raw-text element inside the template may
			// carry a fake </template> in its text.
			advanced := false
			if i+1 < len(body) && isASCIILetter(body[i+1]) {
				j := i + 1
				for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '/' && body[j] != '>' {
					j++
				}
				if name := lower[i+1 : j]; rawTextElements[name] {
					i = skipRawText(body, lower, skipTagRest(body, j), name)
					advanced = true
				}
			}
			if !advanced {
				i++
			}
		}
	}
	return i
}

// asciiLower lower-cases ASCII letters only, preserving
// byte length so indices into the original stay valid on
// unicode input.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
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
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, cleanSegmentDisplay(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// cleanSegment percent-encodes any control bytes left in
// a path segment (defence in depth: FoldPathSegment
// already folds control-bearing segments to {redacted})
// so a decoded %0A cannot inject a Detail line.
func cleanSegment(seg string) string {
	if !strings.ContainsAny(seg, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return seg
	}
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c == 0x7f {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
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

// isIDShaped reports whether a segment is a numeric, UUID
// or ObjectId identifier rather than route structure.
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
