// Package samlguard inventories SAML shapes in recorded
// traffic: SAMLResponse/SAMLRequest parameters, RelayState
// targets and metadata documents.
//
// Why it matters: SAML is an authentication boundary. An
// assertion with no Signature element is the shape behind
// classic signature-stripping and wrapping attacks if the
// service provider fails to verify; a RelayState pointing
// at an external host is an open-redirect / phishing shape
// after login; SAML messages over plaintext http expose
// assertions to the network. Metadata is inventoried quiet
// so federation coverage is visible.
//
// Verdicts:
//   - samlguard_unsigned_assertion_shape (loud): decoded
//     SAMLResponse contains an Assertion but no Signature
//     element.
//   - samlguard_signed_assertion_shape (quiet): decoded
//     SAMLResponse carries a Signature/SignedInfo element.
//   - samlguard_relaystate_external (loud): RelayState is
//     an absolute (or protocol-relative) URL to a different
//     host than the target.
//   - samlguard_plaintext_http (loud): SAML parameter
//     exchanged over http:// to a non-localhost host.
//   - samlguard_metadata_served (quiet): SAML metadata
//     (metadata path or EntityDescriptor body) served 2xx.
//   - samlguard_undecodable (quiet): SAMLResponse present
//     but not base64-decodable — inventoried, shape
//     unjudgeable (may be encrypted or deflated).
//
// Assertion content is never stored or printed: only the
// presence of Assertion/Signature element names is judged,
// and only hosts/templates are recorded. Signals, not
// findings: an unsigned assertion may still be rejected by
// the SP, and some IdPs sign the Response, not the
// Assertion — which this shape check already credits.
package samlguard

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictUnsignedAssertionShape = "samlguard_unsigned_assertion_shape"
	VerdictSignedAssertionShape   = "samlguard_signed_assertion_shape"
	VerdictRelayStateExternal     = "samlguard_relaystate_external"
	VerdictPlaintextHTTP          = "samlguard_plaintext_http"
	VerdictMetadataServed         = "samlguard_metadata_served"
	VerdictUndecodable            = "samlguard_undecodable"
)

// maxBodyScan bounds bodies and parameter values scanned.
const maxBodyScan = 256 * 1024

var metadataPathRe = regexp.MustCompile(`(?i)/saml/metadata(?:[./;]|$)`)

// Entry is one aggregated samlguard signal.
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

// Detail renders the human sentence for the entry. It
// never contains assertion content or parameter values.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	hosts := strings.Join(e.Hosts, ", ")
	switch e.Verdict {
	case VerdictUnsignedAssertionShape:
		return fmt.Sprintf("%s %s carried a SAMLResponse whose decoded assertion has no Signature element — signature-stripping shape if the SP does not verify; %d hit(s), identities %s, statuses %v — signal only: the SP may still reject it; fix if confirmed: require and verify signed assertions (and reject unsigned ones) at the SP, sign assertions at the IdP",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictRelayStateExternal:
		return fmt.Sprintf("%s %s carried a RelayState pointing at an external host (%s) — post-login open-redirect shape; %d hit(s), identities %s, statuses %v — signal only: cross-domain federation may be deliberate; fix if not: allowlist RelayState to same-host relative paths",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictPlaintextHTTP:
		return fmt.Sprintf("%s %s exchanged a SAML parameter over plaintext http (%s) — assertions exposed to the network; %d hit(s), identities %s, statuses %v — signal only: confirm production scheme; fix if confirmed: https-only ACS/SSO endpoints with HSTS",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictSignedAssertionShape:
		return fmt.Sprintf("%s %s carried a SAMLResponse with a Signature element present; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictMetadataServed:
		return fmt.Sprintf("%s %s served SAML metadata (EntityDescriptor shape); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carried a SAMLResponse that is not base64-decodable — shape unjudgeable (encrypted/deflated or malformed); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories SAML shapes in recorded exchanges,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
		}
	}

	for _, ex := range exchanges {
		page, err := url.Parse(browserURLSpelling(ex.URL))
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		params := samlParamValues(page, ex.RequestBody)
		host := canonicalHostPort("", page.Hostname())

		for _, resp := range params["samlresponse"] {
			if resp == "" {
				continue
			}
			decoded, ok := decodeSAML(resp)
			if !ok {
				add(ex, template, VerdictUndecodable, false, "")
				continue
			}
			// Comments/CDATA/attribute values/PIs quote
			// markup; they do not carry it (wave 51).
			counts := countXMLElements(decoded)
			assertions := counts["Assertion"]
			signatures := counts["Signature"]
			switch {
			case assertions > 1 && assertions > signatures:
				// Wrapping shape: extra assertions beyond the
				// signed count must not hide behind a signature.
				add(ex, template, VerdictUnsignedAssertionShape, true, "")
			case signatures > 0 || counts["SignedInfo"] > 0:
				add(ex, template, VerdictSignedAssertionShape, false, "")
			case assertions > 0:
				add(ex, template, VerdictUnsignedAssertionShape, true, "")
			}
		}
		for _, relay := range params["relaystate"] {
			if relay != "" {
				if ext := externalHost(relay, page.Hostname()); ext != "" {
					add(ex, template, VerdictRelayStateExternal, true, ext)
				}
			}
		}
		hasSAML := false
		for _, name := range []string{"samlresponse", "samlrequest"} {
			for _, v := range params[name] {
				if v != "" {
					hasSAML = true
				}
			}
		}
		if hasSAML && strings.EqualFold(page.Scheme, "http") && !isLocalhost(host) {
			add(ex, template, VerdictPlaintextHTTP, true, host)
		}
		if ex.Status >= 200 && ex.Status < 300 {
			body := ex.ResponseBody
			if len(body) > maxBodyScan {
				body = body[:maxBodyScan]
			}
			counts := countXMLElements(body)
			if metadataPathRe.MatchString(page.Path) ||
				counts["EntityDescriptor"]+counts["EntitiesDescriptor"] > 0 {
				add(ex, template, VerdictMetadataServed, false, host)
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = sortedKeys(g.hosts)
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

// samlParams collects the first value of each SAML
// parameter (lower-cased names) from the URL query and a
// form-encoded request body.
func samlParams(page *url.URL, requestBody string) map[string]string {
	out := map[string]string{}
	for name, vals := range samlParamValues(page, requestBody) {
		if len(vals) > 0 {
			out[name] = vals[0]
		}
	}
	return out
}

// samlParamValues collects every distinct value of each
// SAML parameter, query before body, capped per parameter.
// Duplicate parameters are judged too: stacks disagree on
// first-vs-last, so an unsigned/external second value is
// still a shape worth surfacing (hardening 2026-12-16).
func samlParamValues(page *url.URL, requestBody string) map[string][]string {
	out := map[string][]string{}
	collect := func(values url.Values) {
		// Deterministic key order: exact canonical spelling
		// first, then sorted order.
		keys := make([]string, 0, len(values))
		for name := range values {
			keys = append(keys, name)
		}
		sort.Slice(keys, func(i, j int) bool {
			canonical := func(k string) bool {
				return k == "SAMLResponse" || k == "SAMLRequest" || k == "RelayState"
			}
			if canonical(keys[i]) != canonical(keys[j]) {
				return canonical(keys[i])
			}
			return keys[i] < keys[j]
		})
		for _, name := range keys {
			lower := strings.ToLower(name)
			switch lower {
			case "samlresponse", "samlrequest", "relaystate":
				for _, v := range values[name] {
					seen := false
					for _, existing := range out[lower] {
						if existing == v {
							seen = true
						}
					}
					if !seen && len(out[lower]) < 8 {
						out[lower] = append(out[lower], v)
					}
				}
			}
		}
	}
	// Query strings split on ';' in some stacks; form
	// bodies do not (pinned behaviour, wave 51).
	collect(parseParams(page.RawQuery, true))
	body := requestBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	collect(parseParams(body, false))
	return out
}

// parseParams parses a query/form string splitting on both
// '&' and ';' (url.ParseQuery drops semicolon-separated
// pairs whole, blinding the inventory to them — wave 51).
// Malformed escapes keep their raw value.
func parseParams(raw string, semicolon bool) url.Values {
	out := url.Values{}
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || semicolon && r == ';'
	}) {
		if !semicolon && strings.Contains(pair, ";") {
			// Not form encoding: the pair is skipped whole
			// (pinned ParseQuery behaviour).
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}
		if unescaped, err := url.QueryUnescape(value); err == nil {
			value = unescaped
		}
		out[name] = append(out[name], value)
	}
	return out
}

// countXMLElements counts opening element local names in an
// XML document, skipping comments, CDATA, processing
// instructions, declarations and quoted attribute values —
// markup quoted in any of those is not carried markup.
func countXMLElements(s string) map[string]int {
	counts := map[string]int{}
	for i := 0; i < len(s); {
		lt := strings.IndexByte(s[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		rest := s[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				return counts
			}
			i += 4 + end + 3
		case strings.HasPrefix(rest, "<![CDATA["):
			end := strings.Index(rest[9:], "]]>")
			if end < 0 {
				return counts
			}
			i += 9 + end + 3
		case strings.HasPrefix(rest, "<?"):
			end := strings.Index(rest[2:], "?>")
			if end < 0 {
				return counts
			}
			i += 2 + end + 2
		case strings.HasPrefix(rest, "<!"):
			end := strings.IndexByte(rest, '>')
			if end < 0 {
				return counts
			}
			i += end + 1
		default:
			j := i + 1
			closing := false
			if j < len(s) && s[j] == '/' {
				closing = true
				j++
			}
			start := j
			for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' ||
				s[j] >= '0' && s[j] <= '9' || s[j] == '_' || s[j] == '-' || s[j] == '.' || s[j] == ':') {
				j++
			}
			if j == start {
				i++
				continue
			}
			if !closing {
				name := s[start:j]
				if k := strings.LastIndexByte(name, ':'); k >= 0 {
					name = name[k+1:]
				}
				// Known SAML names match case-insensitively
				// (lenient parsers; prior regex behaviour).
				for _, known := range []string{"Assertion", "Signature", "SignedInfo"} {
					if strings.EqualFold(name, known) {
						name = known
						break
					}
				}
				counts[name]++
			}
			// Skip the rest of the tag quote-aware.
			var quote byte
			for j < len(s) {
				c := s[j]
				if quote != 0 {
					if c == quote {
						quote = 0
					}
				} else if c == '"' || c == '\'' {
					quote = c
				} else if c == '>' {
					j++
					break
				}
				j++
			}
			i = j
		}
	}
	return counts
}

// decodeSAML base64-decodes a SAML parameter value,
// tolerating URL-encoding artefacts (spaces for '+',
// missing padding, URL-safe alphabet). Bounded input.
func decodeSAML(value string) (string, bool) {
	v := strings.TrimSpace(value)
	if len(v) > maxBodyScan {
		v = v[:maxBodyScan]
	}
	// Candidate order matters: a '+' that arrived
	// form-decoded became a space, and simply stripping
	// spaces yields still-decodable garbage — so restore
	// '+' before ever stripping whitespace.
	candidates := []string{v, strings.ReplaceAll(v, " ", "+")}
	if unescaped, err := url.QueryUnescape(v); err == nil && unescaped != v {
		candidates = append(candidates, unescaped,
			strings.ReplaceAll(unescaped, " ", "+"))
	}
	candidates = append(candidates, strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, v))
	for _, cand := range candidates {
		padded := cand
		if rem := len(padded) % 4; rem != 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
			base64.RawStdEncoding, base64.RawURLEncoding,
		} {
			if decoded, err := enc.DecodeString(padded); err == nil && len(decoded) > 0 {
				return string(decoded), true
			}
			if decoded, err := enc.DecodeString(cand); err == nil && len(decoded) > 0 {
				return string(decoded), true
			}
		}
	}
	return "", false
}

// externalHost returns the host of an absolute or
// protocol-relative RelayState URL when it differs from
// the target host, else "". Browser cleanup applies:
// tab/LF/CR stripped, leading C0/space trimmed, backslashes
// read as slashes in authority position.
func externalHost(relay, targetHost string) string {
	ref := strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(relay)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	} else if len(ref) >= 2 &&
		(ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		ref = "//" + strings.ReplaceAll(ref[2:], "\\", "/")
	}
	parsed, err := url.Parse(decodePercentHost(ref))
	if err != nil || parsed.Host == "" {
		return ""
	}
	host := canonicalHostPort("", parsed.Hostname())
	target := canonicalHostPort("", targetHost)
	if host == target {
		return ""
	}
	if len(host) > 253 {
		return "(oversized host)"
	}
	// A token-shaped label riding in the host is folded,
	// never recorded verbatim.
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if models.IsTokenPathSegment(label) {
			labels[i] = "{redacted}"
		}
	}
	return strings.Join(labels, ".")
}

func isLocalhost(host string) bool {
	return isLoopbackHost(host)
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(browserURLSpelling(raw))
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		seg = cleanSegment(seg)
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
