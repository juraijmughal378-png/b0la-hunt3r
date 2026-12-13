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

var (
	assertionRe = regexp.MustCompile(`(?is)<(?:[A-Za-z0-9_-]+:)?Assertion[\s>/]`)
	signatureRe = regexp.MustCompile(`(?is)<[^>]*:?(Signature|SignedInfo)[\s>/]`)
)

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
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
		}
	}

	for _, ex := range exchanges {
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		params := samlParams(page, ex.RequestBody)
		host := strings.ToLower(page.Hostname())

		if resp, ok := params["samlresponse"]; ok && resp != "" {
			decoded, ok := decodeSAML(resp)
			switch {
			case !ok:
				add(ex, template, VerdictUndecodable, false, "")
			case signatureRe.MatchString(decoded):
				add(ex, template, VerdictSignedAssertionShape, false, "")
			case assertionRe.MatchString(decoded):
				add(ex, template, VerdictUnsignedAssertionShape, true, "")
			}
		}
		if relay, ok := params["relaystate"]; ok && relay != "" {
			if ext := externalHost(relay, page.Hostname()); ext != "" {
				add(ex, template, VerdictRelayStateExternal, true, ext)
			}
		}
		_, hasResponse := params["samlresponse"]
		_, hasRequest := params["samlrequest"]
		if (hasResponse || hasRequest) &&
			strings.EqualFold(page.Scheme, "http") && !isLocalhost(host) {
			add(ex, template, VerdictPlaintextHTTP, true, host)
		}
		if ex.Status >= 200 && ex.Status < 300 {
			body := ex.ResponseBody
			if len(body) > maxBodyScan {
				body = body[:maxBodyScan]
			}
			if strings.Contains(strings.ToLower(page.Path), "/saml/metadata") ||
				strings.Contains(body, "EntityDescriptor") {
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

// samlParams collects SAML parameters (lower-cased names)
// from the URL query and a form-encoded request body.
func samlParams(page *url.URL, requestBody string) map[string]string {
	out := map[string]string{}
	collect := func(values url.Values) {
		// Deterministic key order (coverage review
		// 2026-12-13): case-variant duplicates must not
		// resolve by map iteration. Exact canonical
		// spelling wins, then sorted order.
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
			vals := values[name]
			lower := strings.ToLower(name)
			switch lower {
			case "samlresponse", "samlrequest", "relaystate":
				if len(vals) > 0 {
					if _, seen := out[lower]; !seen {
						out[lower] = vals[0]
					}
				}
			}
		}
	}
	collect(page.Query())
	body := requestBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	if values, _ := url.ParseQuery(body); values != nil {
		collect(values)
	}
	return out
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
// the target host, else "".
func externalHost(relay, targetHost string) string {
	ref, err := url.Parse(strings.TrimSpace(relay))
	if err != nil || ref.Host == "" {
		return ""
	}
	// Hostname comparison: an explicit default port or
	// case difference on the same host is not external
	// (coverage review 2026-12-13).
	if strings.EqualFold(ref.Hostname(), targetHost) {
		return ""
	}
	return strings.ToLower(ref.Hostname())
}

func isLocalhost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" ||
		host == "::1" || strings.HasSuffix(host, ".localhost")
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
