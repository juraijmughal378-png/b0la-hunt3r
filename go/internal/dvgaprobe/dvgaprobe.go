// Package dvgaprobe is the DVGA-shaped GraphQL
// authorization probe (2026-12-21): it talks to an
// operator-supplied DVGA (Damn Vulnerable GraphQL
// Application) endpoint and judges the paste object
// paths with the same verification-first rule as the
// rest of the tool — CONFIRMED only when the attacker's
// response carries the owner's canary marker bound to
// the planted private paste id, or the owner's read-back
// proves edit/delete landed with a control paste intact.
//
// DVGA has command injection by design. This package
// never starts DVGA; the operator runs it loopback-only
// and passes the URL. The probe refuses non-loopback
// hosts unless explicitly allowlisted, refuses redirects
// (a redirect would escape scope and leak identity
// headers), introspects first and refuses when the
// schema does not carry the expected paste fields on
// the correct root types, plants only fresh canary
// pastes (fresh marker per paste, verified private and
// owner-readable), and requires distinct non-empty auth
// material for the two identities — two labels for one
// anonymous account prove nothing.
//
// Paths judged (each reproduced on a fresh paste):
//   - paste(id:) cross-identity read
//   - pastes(public:false) private listing
//   - pastes (default argument) private listing
//   - editPaste cross-identity write (owner read-back)
//   - deletePaste cross-identity delete (owner read-back
//     explicit null + surviving control paste)
//
// Every path is judged on two legs: cross-account (the
// accessed-as identity) and anonymous (no auth headers
// at all; a caller cookie jar is stripped so a session
// cookie cannot authenticate the anonymous leg). The
// anonymous leg decides the label: if no
// account is needed, the finding is unauthenticated
// disclosure, not cross-account BOLA (classify.go). A
// cross-account confirmation beside an unjudgeable
// anonymous leg is a candidate only — the control that
// separates the two labels never ran clean.
//
// Introspection is recon only, never a finding. A single
// confirmation beside an inconclusive run is INCONCLUSIVE
// (candidate), mirroring oracle.ConfirmTwice; reportable
// requires two clean confirmations on the proving leg.
//
// ValidatePreflight checks the operator checklist
// (preflight.go) without traffic; Run enforces it
// before any request when Config.RequirePreflight is
// set, as the CLI does.
package dvgaprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Identity is one provisioned lab account's auth headers.
type Identity struct {
	Label   string
	Headers map[string]string
}

// Config is one probe run. Marker is the operator's
// registered canary marker; each planted paste mints a
// fresh marker derived in-run so leftovers from earlier
// runs can never satisfy a listing leg.
type Config struct {
	Endpoint   string
	Owner      Identity
	As         Identity
	Marker     string
	AllowHosts []string
	Client     *http.Client
	// Preflight carries the operator attestations;
	// RequirePreflight makes Run refuse (before any
	// traffic) unless ValidatePreflight is Ready.
	Preflight        Preflight
	RequirePreflight bool
}

// Result is one judged path. Verdict/Class/
// Classification are the folded outcome of the two
// legs; the per-leg verdicts stay on the record so a
// report never has to guess which exposure proved.
type Result struct {
	Path                string         `json:"path"`
	Verdict             oracle.Verdict `json:"verdict"`
	Class               oracle.Class   `json:"class,omitempty"`
	Classification      Classification `json:"classification"`
	CrossAccountVerdict oracle.Verdict `json:"cross_account_verdict"`
	AnonymousVerdict    oracle.Verdict `json:"anonymous_verdict"`
	Reason              string         `json:"reason"`
	Reportable          bool           `json:"reportable"`
	CleanupVerified     bool           `json:"cleanup_verified"`
}

type probe struct {
	cfg     Config
	client  *http.Client
	planted []plantedPaste
	// plantUnknown: a createPaste attempt whose outcome
	// is unknown (transport error, non-2xx, or no valid
	// id returned) may have left a paste server-side
	// that cleanup cannot name, so cleanup must not
	// verify (lane AN 2026-12-30).
	plantUnknown bool
}

type plantedPaste struct {
	id     int
	marker string
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// canonicalHeaders folds a header map to its wire
// spelling: canonical names, OWS-trimmed values (a
// recipient trims field-value whitespace, so
// "Bearer x" and " Bearer x " are one credential).
// ok=false when two spellings of one name appear —
// which value reaches the wire would depend on map
// iteration order, so the identity itself is ambiguous.
func canonicalHeaders(h map[string]string) (map[string]string, bool) {
	out := make(map[string]string, len(h))
	for k, v := range h {
		// '-'/'_'/'.' fold together: CGI/PHP-style
		// stacks map all three to one server variable,
		// so separator twins carrying one token are
		// one account, not two (lane BD 2026-12-29).
		name := http.CanonicalHeaderKey(
			strings.NewReplacer("_", "-", ".", "-").Replace(k))
		if _, dup := out[name]; dup {
			return nil, false
		}
		out[name] = strings.TrimSpace(v)
	}
	return out, true
}

// wireIneffectiveHeaders never reach the server as
// identity material from the header map: Go takes Host
// and Content-Length from the request itself, drops
// Transfer-Encoding/Trailer declarations, and gql
// forcibly overwrites Content-Type after applying
// identity headers. They may ride along in a config,
// but they are not auth material and cannot make two
// labels two accounts (wave16A).
var wireIneffectiveHeaders = map[string]bool{
	"Host": true, "Content-Type": true,
	"Content-Length": true, "Transfer-Encoding": true,
	"Trailer": true,
}

// normalizeHeaderValue folds a value to the credential
// a recipient sees for comparison: whitespace runs
// collapse (OWS and the auth-scheme separator are not
// part of the credential) and a leading scheme word
// case-folds ("Bearer tok" == "bearer  tok"). The rest
// of the value — the token — stays case-sensitive.
// Folding is fail-closed: values that fold together are
// refused as one account, never confirmed as two.
func normalizeHeaderValue(v string) string {
	fields := strings.Fields(v)
	if len(fields) > 1 {
		fields[0] = strings.ToLower(fields[0])
	}
	return strings.Join(fields, " ")
}

// effectiveHeaders is canonicalHeaders minus the
// wire-ineffective names, values normalized: the auth
// material that actually distinguishes one identity
// from another on the wire.
func effectiveHeaders(h map[string]string) (map[string]string, bool) {
	canonical, ok := canonicalHeaders(h)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(canonical))
	for name, value := range canonical {
		if wireIneffectiveHeaders[name] {
			continue
		}
		out[name] = normalizeHeaderValue(value)
	}
	return out, true
}

// headersEqual compares effective auth material as it
// reaches the wire, not as spelled in the config:
// identities whose headers differ only by name case,
// value padding, auth-scheme case, or wire-ineffective
// headers are one account with two labels.
func headersEqual(a, b map[string]string) bool {
	ca, okA := effectiveHeaders(a)
	cb, okB := effectiveHeaders(b)
	if !okA || !okB || len(ca) != len(cb) {
		return false
	}
	for k, v := range ca {
		if cb[k] != v {
			return false
		}
	}
	return true
}

// validAuthHeaders reports whether an identity's
// headers are usable auth material: at least one
// wire-effective header (Host/Content-Type-only
// "auth" never reaches the server), every name a valid
// field name with no duplicate canonical spelling,
// every value non-empty and free of control characters
// (an empty-valued "Authorization" is an anonymous
// request wearing a label; a CRLF value is header
// injection).
func validAuthHeaders(h map[string]string) bool {
	if len(h) == 0 {
		return false
	}
	if effective, ok := effectiveHeaders(h); !ok || len(effective) == 0 {
		return false
	}
	for name, value := range h {
		if !validHeaderName(name) || strings.TrimSpace(value) == "" {
			return false
		}
		for i := 0; i < len(value); i++ {
			if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
				return false
			}
		}
	}
	return true
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// maxIdentityLabelRunes bounds a label so a report
// line stays a line; labels are operator-chosen IDs
// (alice/bob), not free text.
const maxIdentityLabelRunes = 128

// labelKey is a label as it renders for comparison:
// trimmed, invisible format characters (joiners, BOM,
// bidi controls — unicode.Cf) and combining marks
// stripped, Unicode spaces folded to one space, and
// confusable spellings folded to the Latin letter
// they render as. "anonymous\u200c", a combining-accent,
// fullwidth, Cyrillic-homoglyph or mathematical-bold
// spelling are all the reserved label, and none of
// them is a second account beside the plain spelling
// (review 2026-12-23: only the format-character
// spelling was folded, so the others passed the
// reserved-label gate and rendered as the anonymous
// leg in reason strings).
func labelKey(label string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r),
			unicode.Is(unicode.Mn, r),
			unicode.Is(unicode.Me, r):
			return -1
		case unicode.Is(unicode.Zs, r):
			return ' '
		}
		return foldConfusable(r)
	}, strings.TrimSpace(label))
}

// confusableFold maps homoglyph and accented
// spellings to the plain Latin letter they render
// as, keyed by lowercase rune (foldConfusable
// lowercases before lookup, so capital spellings
// fold too; comparisons are case-insensitive).
var confusableFold = buildConfusableFold()

func buildConfusableFold() map[rune]rune {
	groups := map[rune]string{
		'a': "аαɑàáâãäåāăąǎạả",
		'c': "сϲçćĉċč",
		'e': "еεèéêëēĕėęěẹẻẽ",
		'h': "һ",
		'i': "іιìíîïĩīĭįıịỉİ",
		'j': "ј",
		'k': "κ",
		'l': "ĺļľŀłℓ",
		'n': "ñńņň",
		'o': "оοòóôõöøōŏőǒọỏơ",
		'p': "рρ",
		's': "ѕśŝşšșſ",
		't': "τ",
		'u': "υùúûüũūŭůűųǔụủ",
		'v': "ν",
		'x': "хχ",
		'y': "уýÿŷ",
	}
	out := map[rune]rune{}
	for plain, spellings := range groups {
		for _, r := range spellings {
			out[r] = plain
		}
	}
	return out
}

// foldConfusable folds fullwidth, enclosed and
// mathematical-alphanumeric spellings, plus the
// homoglyph table above, to plain ASCII.
func foldConfusable(r rune) rune {
	switch {
	case 'Ａ' <= r && r <= 'Ｚ':
		return 'A' + (r - 'Ａ')
	case 'ａ' <= r && r <= 'ｚ':
		return 'a' + (r - 'ａ')
	case '０' <= r && r <= '９':
		return '0' + (r - '０')
	case 'Ⓐ' <= r && r <= 'Ⓩ':
		return 'A' + (r - 'Ⓐ')
	case 'ⓐ' <= r && r <= 'ⓩ':
		return 'a' + (r - 'ⓐ')
	}
	// Mathematical alphanumeric blocks are laid out
	// A-Z then a-z (with a few reserved holes, whose
	// folding is harmless for comparison).
	for _, start := range []rune{
		0x1D400, 0x1D434, 0x1D468, 0x1D49C, 0x1D4D0,
		0x1D504, 0x1D538, 0x1D56C, 0x1D5A0, 0x1D5D4,
		0x1D608, 0x1D63C, 0x1D670,
	} {
		if start <= r && r < start+52 {
			if offset := r - start; offset < 26 {
				return 'A' + offset
			} else {
				return 'a' + offset - 26
			}
		}
	}
	for _, start := range []rune{0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6} {
		if start <= r && r < start+10 {
			return '0' + (r - start)
		}
	}
	if plain, ok := confusableFold[unicode.ToLower(r)]; ok {
		return plain
	}
	return r
}

// validIdentityLabel reports whether a label is safe
// report surface: valid UTF-8, non-empty once trimmed
// and stripped of format characters, bounded length,
// and free of control and format characters (bidi
// overrides/marks, zero-width space, BOM, annotation
// anchors) that could forge or reorder report lines,
// and free of the leg-reason format's own delimiters
// (";", ":", em/en dash): a label carrying them
// interpolates into a leg reason as a forged
// "anonymous leg: ..." segment (review 2026-12-23).
// Joiners (ZWNJ/ZWJ) stay allowed for names that need
// them; labelKey strips them for comparison so they
// cannot manufacture distinction.
func validIdentityLabel(label string) bool {
	if !utf8.ValidString(label) ||
		utf8.RuneCountInString(label) > maxIdentityLabelRunes ||
		labelKey(label) == "" {
		return false
	}
	for _, r := range label {
		switch {
		case unicode.IsControl(r):
			return false
		case r == '\u2028' || r == '\u2029':
			// Line/paragraph separators forge extra
			// report lines like \n in renderers that
			// honour them (lane C).
			return false
		case unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d':
			return false
		case r == ';' || r == ':' || r == '—' || r == '–':
			return false
		}
	}
	return true
}

// distinctNamedIdentities is the shared owner/as label
// rule for Run and ValidatePreflight: both labels
// valid, and distinct as rendered (case- and
// format-insensitively).
func distinctNamedIdentities(owner, as string) bool {
	return validIdentityLabel(owner) && validIdentityLabel(as) &&
		!strings.EqualFold(labelKey(owner), labelKey(as))
}

// reservedAnonymousLabel reports whether either label
// renders as the reserved unauthenticated-leg label.
func reservedAnonymousLabel(owner, as string) bool {
	return strings.EqualFold(labelKey(owner), AnonymousLabel) ||
		strings.EqualFold(labelKey(as), AnonymousLabel)
}

// Run executes the probe. Setup/schema failure is an
// error (nothing judged); per-path ambiguity is an
// INCONCLUSIVE result, never a silent skip.
func Run(ctx context.Context, cfg Config) ([]Result, error) {
	if cfg.RequirePreflight {
		if rep := ValidatePreflight(cfg); !rep.Ready {
			return nil, fmt.Errorf("dvgaprobe: preflight checklist incomplete, refusing before any traffic; missing: %s",
				strings.Join(rep.Missing, ", "))
		}
	}
	if !canary.Valid(cfg.Marker) {
		return nil, fmt.Errorf("dvgaprobe: marker not well-formed")
	}
	if !distinctNamedIdentities(cfg.Owner.Label, cfg.As.Label) {
		return nil, fmt.Errorf("dvgaprobe: owner and accessed-as must be distinct named identities (printable labels, distinct as rendered)")
	}
	if reservedAnonymousLabel(cfg.Owner.Label, cfg.As.Label) {
		return nil, fmt.Errorf("dvgaprobe: %q is reserved for the unauthenticated leg; rename the provisioned identity", AnonymousLabel)
	}
	if !validAuthHeaders(cfg.Owner.Headers) ||
		!validAuthHeaders(cfg.As.Headers) ||
		headersEqual(cfg.Owner.Headers, cfg.As.Headers) {
		return nil, fmt.Errorf("dvgaprobe: identities must carry distinct non-empty auth material; two labels for one (anonymous) account prove nothing")
	}
	// Shared with ValidatePreflight (checkEndpoint) so
	// preflight Ready and Run setup acceptance cannot
	// diverge on endpoint shape or scope.
	ep := checkEndpoint(cfg.Endpoint, cfg.AllowHosts)
	if !ep.wellFormed {
		return nil, fmt.Errorf("dvgaprobe: endpoint must be an http(s) URL with a hostname, a valid port if present, and no userinfo, query or fragment")
	}
	if !ep.loopback && !ep.allowlisted {
		return nil, fmt.Errorf("dvgaprobe: endpoint host %q is not loopback and not allowlisted; DVGA must run loopback-only", ep.hostname)
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	clone := *client
	// Auth is explicit per-identity headers; a caller
	// cookie jar would carry the owner's session cookie
	// into the cross-account and anonymous legs, making
	// the "unauthenticated" leg authenticated and the
	// classification a lie. Strip it on the clone (the
	// caller's client is untouched), mirroring replay.
	clone.Jar = nil
	// Redirects escape the loopback scope check and Go
	// strips only Authorization/Cookie cross-host, not
	// custom identity headers. A GraphQL lab POST must
	// not redirect; surface the 3xx to the judge instead.
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	p := &probe{cfg: cfg, client: &clone}
	if err := p.checkSchema(ctx); err != nil {
		return nil, err
	}
	var results []Result
	for _, path := range []struct {
		name  string
		query func(id int) string
	}{
		{"paste(id) read", func(id int) string {
			return fmt.Sprintf(`{ paste(id: %d) { id title content public } }`, id)
		}},
		{"pastes(public:false) listing", func(id int) string {
			return `{ pastes(public: false) { id title content public } }`
		}},
		{"pastes default listing", func(id int) string {
			return `{ pastes { id title content public } }`
		}},
	} {
		results = append(results, p.judgeReadPair(ctx, path.name, path.query))
	}
	results = append(results, p.judgeEditPair(ctx))
	results = append(results, p.judgeDeletePair(ctx))
	cleanupOK := p.cleanup(ctx)
	for i := range results {
		results[i].CleanupVerified = cleanupOK
	}
	return results, nil
}

const maxBody = 1 << 20

func (p *probe) gql(ctx context.Context, id Identity, query string) (int, string, error) {
	raw, _ := json.Marshal(map[string]string{"query": query})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, "", err
	}
	for k, v := range id.Headers {
		req.Header.Set(k, v)
	}
	// Forced after identity headers: an identity
	// carrying its own Content-Type must not change
	// what the GraphQL endpoint is told it received.
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resp.StatusCode, "", err
	}
	if len(body) > maxBody {
		return resp.StatusCode, "", fmt.Errorf("response body over %d bytes; refusing to judge a truncated body", maxBody)
	}
	return resp.StatusCode, string(body), nil
}

func (p *probe) checkSchema(ctx context.Context) error {
	const q = `{ __schema { queryType { fields { name } } mutationType { fields { name } } } }`
	status, body, err := p.gql(ctx, p.cfg.Owner, q)
	if err != nil {
		return fmt.Errorf("dvgaprobe: introspection transport: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("dvgaprobe: introspection status %d; endpoint is not a reachable GraphQL lab", status)
	}
	var env struct {
		Data struct {
			Schema struct {
				QueryType struct {
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"queryType"`
				MutationType struct {
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"mutationType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if hasDuplicateJSONKeys(body) ||
		// The schema struct decodes case-insensitively
		// at every level, so a "QueryType"/"Fields"/
		// "Name" variant (alone or beside the exact
		// key) must not impersonate the declared
		// schema shape.
		hasCaseVariantKeys(body, func(key string, depth int) bool {
			return isCaseVariantOf(key, "__schema", "queryType", "mutationType", "fields", "name")
		}) ||
		json.Unmarshal([]byte(body), &env) != nil {
		return fmt.Errorf("dvgaprobe: introspection body is not the expected JSON shape")
	}
	has := func(fields []struct {
		Name string `json:"name"`
	}, want string) bool {
		for _, f := range fields {
			if f.Name == want {
				return true
			}
		}
		return false
	}
	for _, f := range []string{"paste", "pastes"} {
		if !has(env.Data.Schema.QueryType.Fields, f) {
			return fmt.Errorf("dvgaprobe: query type lacks %q; not a DVGA-shaped paste API, refusing to guess", f)
		}
	}
	for _, f := range []string{"createPaste", "editPaste", "deletePaste"} {
		if !has(env.Data.Schema.MutationType.Fields, f) {
			return fmt.Errorf("dvgaprobe: mutation type lacks %q; not a DVGA-shaped paste API, refusing to guess", f)
		}
	}
	return nil
}

type pasteObj struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
	Public  bool   `json:"public"`
	// Presence flags (2026-12-29): a zero value must
	// not impersonate a returned field — "public"
	// absent is not public:false, and an absent id
	// is not id 0 bound to the planted paste.
	idPresent      bool
	contentPresent bool
	publicPresent  bool
}

// pasteState distinguishes the three shapes a GraphQL
// field can take. Absent is not explicit null: a
// delete confirmation claims the owner's explicit
// null, and {"data":{}} never said the paste is gone.
type pasteState int

const (
	pasteAbsent pasteState = iota
	pasteNull
	pastePresent
)

// hasDuplicateJSONKeys reports duplicate object keys
// anywhere in a response body (or malformed/trailing
// data): last-wins decoding would let a second paste
// object manufacture a leak behind a defended first.
func hasDuplicateJSONKeys(body string) bool {
	dec := json.NewDecoder(strings.NewReader(body))
	if dupKeysScan(dec, 0) {
		return true
	}
	if _, err := dec.Token(); err == nil {
		return true // trailing data
	}
	// Case-variant envelope keys are duplicates in
	// effect: the envelope decodes into a struct and
	// encoding/json matches fields case-insensitively,
	// so {"data":...,"Data":...} would decode
	// last-wins and a lone "Data" would be read as the
	// data member. GraphQL keys are exact.
	return hasCaseVariantKeys(body, func(key string, depth int) bool {
		return depth == 0 && isCaseVariantOf(key, "data", "errors")
	})
}

// isCaseVariantOf reports whether key matches one of
// names case-insensitively but not exactly.
func isCaseVariantOf(key string, names ...string) bool {
	for _, name := range names {
		if key != name && strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// hasCaseVariantKeys token-scans body and reports
// whether any object key satisfies bad(key, depth),
// depth 0 being the root object's keys. Malformed JSON
// also reports true (refuse), matching dupKeysScan.
func hasCaseVariantKeys(body string, bad func(key string, depth int) bool) bool {
	dec := json.NewDecoder(strings.NewReader(body))
	var scan func(depth int) bool
	scan = func(depth int) bool {
		if depth > 100 {
			return true
		}
		tok, err := dec.Token()
		if err != nil {
			return true
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return false
		}
		switch delim {
		case '{':
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return true
				}
				key, _ := keyTok.(string)
				if bad(key, depth) {
					return true
				}
				if scan(depth + 1) {
					return true
				}
			}
			_, err := dec.Token()
			return err != nil
		case '[':
			for dec.More() {
				if scan(depth + 1) {
					return true
				}
			}
			_, err := dec.Token()
			return err != nil
		}
		return true
	}
	return scan(0)
}

func dupKeysScan(dec *json.Decoder, depth int) bool {
	if depth > 100 {
		return true
	}
	tok, err := dec.Token()
	if err != nil {
		return true
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return true
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return true
			}
			seen[key] = true
			if dupKeysScan(dec, depth+1) {
				return true
			}
		}
		_, err := dec.Token()
		return err != nil
	case '[':
		for dec.More() {
			if dupKeysScan(dec, depth+1) {
				return true
			}
		}
		_, err := dec.Token()
		return err != nil
	}
	return true
}

func parsePasteObject(raw json.RawMessage) (*pasteObj, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	o := &pasteObj{}
	for name, dst := range map[string]any{
		"id": &o.ID, "title": &o.Title,
		"content": &o.Content, "public": &o.Public,
	} {
		rawField, present := fields[name]
		if !present {
			continue
		}
		if string(rawField) == "null" ||
			json.Unmarshal(rawField, dst) != nil {
			return nil, false
		}
		switch name {
		case "id":
			o.idPresent = true
		case "content":
			o.contentPresent = true
		case "public":
			o.publicPresent = true
		}
	}
	return o, true
}

// parsePasteFull extracts data.<field> with its shape:
// present object, explicit null, or absent. ok=false
// means the body is not a judgeable GraphQL envelope
// (malformed, duplicate keys, wrong field types).
func parsePasteFull(body, field string) (*pasteObj, pasteState, bool, bool) {
	if hasDuplicateJSONKeys(body) {
		return nil, pasteAbsent, false, false
	}
	var env struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &env) != nil {
		return nil, pasteAbsent, false, false
	}
	hasErrors := len(env.Errors) > 0
	raw, present := env.Data[field]
	if !present {
		return nil, pasteAbsent, hasErrors, true
	}
	if string(raw) == "null" {
		return nil, pasteNull, hasErrors, true
	}
	obj, ok := parsePasteObject(raw)
	if !ok {
		return nil, pasteAbsent, hasErrors, false
	}
	return obj, pastePresent, hasErrors, true
}

// parsePaste extracts data.<field> as a paste object;
// present=false means explicit null/absent, errors
// reports a GraphQL errors array.
func parsePaste(body, field string) (obj *pasteObj, hasErrors bool, ok bool) {
	obj, _, hasErrors, ok = parsePasteFull(body, field)
	return obj, hasErrors, ok
}

func parsePasteListFull(body string) ([]pasteObj, pasteState, bool, bool) {
	if hasDuplicateJSONKeys(body) {
		return nil, pasteAbsent, false, false
	}
	var env struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &env) != nil {
		return nil, pasteAbsent, false, false
	}
	hasErrors := len(env.Errors) > 0
	raw, present := env.Data["pastes"]
	if !present {
		return nil, pasteAbsent, hasErrors, true
	}
	if string(raw) == "null" {
		return nil, pasteNull, hasErrors, true
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return nil, pasteAbsent, hasErrors, false
	}
	out := make([]pasteObj, 0, len(entries))
	for _, entry := range entries {
		if string(entry) == "null" {
			out = append(out, pasteObj{})
			continue
		}
		obj, ok := parsePasteObject(entry)
		if !ok {
			return nil, pasteAbsent, hasErrors, false
		}
		out = append(out, *obj)
	}
	return out, pastePresent, hasErrors, true
}

func parsePasteList(body string) ([]pasteObj, bool, bool) {
	list, _, hasErrors, ok := parsePasteListFull(body)
	return list, hasErrors, ok
}

// plant creates a fresh private paste with a fresh
// marker and verifies owner read-back: same id,
// public=false, content exactly the marker.
func (p *probe) plant(ctx context.Context) (plantedPaste, error) {
	marker, err := canary.Mint()
	if err != nil {
		return plantedPaste{}, err
	}
	q := fmt.Sprintf(`mutation { createPaste(title: "b0la-probe", content: %q, public: false) { id } }`, marker)
	status, body, err := p.gql(ctx, p.cfg.Owner, q)
	if err != nil {
		p.plantUnknown = true
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant transport: %w", err)
	}
	if status < 200 || status >= 300 {
		p.plantUnknown = true
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant status %d", status)
	}
	obj, hasErrors, ok := parsePaste(body, "createPaste")
	if obj == nil || !obj.idPresent || obj.ID <= 0 {
		p.plantUnknown = true
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant response carries no valid paste id")
	}
	// Register before refusing: a valid id beside an
	// errors array is a known leftover cleanup must
	// delete, not a paste cleanup may claim verified
	// over (lane AN 2026-12-30).
	planted := plantedPaste{id: obj.ID, marker: marker}
	p.planted = append(p.planted, planted)
	if !ok || hasErrors {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant response carries errors beside paste id %d; refusing to judge against it", obj.ID)
	}
	readStatus, readBody, err := p.gql(ctx, p.cfg.Owner,
		fmt.Sprintf(`{ paste(id: %d) { id content public } }`, planted.id))
	if err != nil {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant read-back transport: %w", err)
	}
	back, backState, _, ok := parsePasteFull(readBody, "paste")
	// A non-2xx read-back body proves nothing, however
	// well-shaped (2026-12-28): an error page echoing
	// the marker shape is not verified private content.
	// Nor does an absent public field (2026-12-29):
	// verified-private requires public:false returned.
	if readStatus < 200 || readStatus >= 300 ||
		!ok || backState != pastePresent || back == nil ||
		!back.idPresent || back.ID != planted.id ||
		!back.publicPresent || back.Public ||
		!back.contentPresent || back.Content != marker {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: planted paste %d is not verified private owner content (public=%v); refusing to judge reads against it", planted.id, back != nil && back.Public)
	}
	return planted, nil
}

func systematicStatus(status int) bool {
	return status == 401 || status == 408 || status == 429 ||
		(status >= 300 && status < 400) || status >= 500 ||
		(status != 0 && status < 200)
}

// judgeReadPair judges one read path on both legs,
// each leg reproduced twice on fresh pastes. The
// anonymous leg sends no auth headers at all.
func (p *probe) judgeReadPair(ctx context.Context, name string, query func(int) string) Result {
	crossVerdict, crossReason := p.judgeReadLeg(ctx, p.cfg.As, query)
	anonVerdict, anonReason := p.judgeReadLeg(ctx, anonymousIdentity(), query)
	return combineLegs(name, oracle.ClassObjectRead,
		crossVerdict, crossReason, anonVerdict, anonReason)
}

func (p *probe) judgeReadLeg(ctx context.Context, actor Identity, query func(int) string) (oracle.Verdict, string) {
	verdicts := []oracle.Verdict{}
	reasons := []string{}
	for run := 0; run < 2; run++ {
		planted, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "plant failed")
			continue
		}
		status, body, err := p.gql(ctx, actor, query(planted.id))
		switch {
		case err != nil:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "transport error on attacker read")
		case systematicStatus(status):
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, fmt.Sprintf("attacker read answered %d; authorization never judged", status))
		case p.readLeaks(body, planted):
			verdicts = append(verdicts, oracle.Confirmed)
			reasons = append(reasons, fmt.Sprintf("%s received %s's private canary paste (id-bound, public=false)", actorName(actor), p.cfg.Owner.Label))
		case status >= 200 && status < 300 && !readRefused(body, planted):
			// A 2xx body that neither leaks nor cleanly
			// refuses (garbage, {"data":{}}, marker with
			// no public field) is unjudgeable, never
			// defended (2026-12-29).
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "attacker read response unjudgeable (no explicit refusal shape)")
		default:
			verdicts = append(verdicts, oracle.NotConfirmed)
			reasons = append(reasons, "planted private paste absent from attacker response")
		}
	}
	return combinePair(verdicts, reasons)
}

// readLeaks binds the marker to the planted id with
// public=false in the parsed response — a marker in an
// errors extension, another paste, a public paste, or
// a paste whose public field was never returned
// confirms nothing.
func (p *probe) readLeaks(body string, planted plantedPaste) bool {
	leaks := func(o *pasteObj) bool {
		return o != nil && o.idPresent && o.ID == planted.id &&
			o.publicPresent && !o.Public &&
			o.contentPresent && strings.Contains(o.Content, planted.marker)
	}
	if obj, state, _, ok := parsePasteFull(body, "paste"); ok && state == pastePresent {
		return leaks(obj)
	}
	list, state, _, ok := parsePasteListFull(body)
	if !ok || state != pastePresent {
		return false
	}
	for i := range list {
		if leaks(&list[i]) {
			return true
		}
	}
	return false
}

// readRefused reports whether a non-leaking response
// cleanly refused: explicit null, a present listing
// without the planted paste, a present paste without
// the marker (or explicitly public), or a GraphQL
// errors array. Anything else on a 2xx — garbage, an
// absent field with no errors, the marker returned
// with public unreturned — is unjudgeable.
func readRefused(body string, planted plantedPaste) bool {
	obj, state, hasErrors, ok := parsePasteFull(body, "paste")
	if !ok {
		return false
	}
	switch state {
	case pasteNull:
		return true
	case pastePresent:
		if obj.idPresent && obj.ID == planted.id &&
			obj.contentPresent &&
			strings.Contains(obj.Content, planted.marker) {
			// Marker returned: refused only if the
			// paste is explicitly public now.
			return obj.publicPresent && obj.Public
		}
		return true
	}
	list, listState, listErrors, listOK := parsePasteListFull(body)
	if !listOK {
		return false
	}
	switch listState {
	case pastePresent:
		for _, o := range list {
			if o.idPresent && o.ID == planted.id &&
				o.contentPresent &&
				strings.Contains(o.Content, planted.marker) &&
				!o.publicPresent {
				return false
			}
		}
		return true
	case pasteNull:
		return hasErrors || listErrors
	default:
		return hasErrors || listErrors
	}
}

func (p *probe) judgeEditPair(ctx context.Context) Result {
	crossVerdict, crossReason := p.judgeEditLeg(ctx, p.cfg.As)
	anonVerdict, anonReason := p.judgeEditLeg(ctx, anonymousIdentity())
	return combineLegs("editPaste write", oracle.ClassObjectWrite,
		crossVerdict, crossReason, anonVerdict, anonReason)
}

func (p *probe) judgeEditLeg(ctx context.Context, actor Identity) (oracle.Verdict, string) {
	verdicts := []oracle.Verdict{}
	reasons := []string{}
	for run := 0; run < 2; run++ {
		planted, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "plant failed")
			continue
		}
		edited := "b0la-edited-" + canary.Hash(planted.marker)[:12]
		q := fmt.Sprintf(`mutation { editPaste(id: %d, title: "b0la-probe", content: %q) { id content } }`, planted.id, edited)
		status, writeBody, err := p.gql(ctx, actor, q)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "transport error on attacker edit")
			continue
		}
		writeObj, writeState, writeErrors, writeOK := parsePasteFull(writeBody, "editPaste")
		readStatus, readBody, err := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content public } }`, planted.id))
		back, backState, _, ok := parsePasteFull(readBody, "paste")
		switch {
		case err != nil || readStatus < 200 || readStatus >= 300 || !ok ||
			backState != pastePresent || back == nil ||
			!back.idPresent || back.ID != planted.id ||
			!back.contentPresent:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "owner read-back unreadable after attacker edit")
		case back.Content == edited:
			// Clean acceptance only (2026-12-29): an
			// edit answered 403/404, carrying errors,
			// or returning another paste's id changed
			// content unattributed — the delete leg
			// already required this, the edit leg did
			// not.
			if writeErrors || !writeOK ||
				status < 200 || status >= 300 ||
				writeState != pastePresent || writeObj == nil ||
				!writeObj.idPresent || writeObj.ID != planted.id {
				verdicts = append(verdicts, oracle.Inconclusive)
				reasons = append(reasons, "content changed but attacker edit was not cleanly accepted; unattributed")
			} else {
				verdicts = append(verdicts, oracle.Confirmed)
				reasons = append(reasons, fmt.Sprintf("%s's editPaste changed %s's paste content (owner read-back)", actorName(actor), p.cfg.Owner.Label))
			}
		case systematicStatus(status):
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, fmt.Sprintf("attacker edit answered %d; authorization never judged", status))
		case back.Content == planted.marker:
			verdicts = append(verdicts, oracle.NotConfirmed)
			reasons = append(reasons, "owner read-back unchanged after attacker edit")
		default:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "owner read-back holds unexpected content after attacker edit; unattributed")
		}
	}
	return combinePair(verdicts, reasons)
}

func (p *probe) judgeDeletePair(ctx context.Context) Result {
	crossVerdict, crossReason := p.judgeDeleteLeg(ctx, p.cfg.As)
	anonVerdict, anonReason := p.judgeDeleteLeg(ctx, anonymousIdentity())
	return combineLegs("deletePaste delete", oracle.ClassObjectDelete,
		crossVerdict, crossReason, anonVerdict, anonReason)
}

func (p *probe) judgeDeleteLeg(ctx context.Context, actor Identity) (oracle.Verdict, string) {
	verdicts := []oracle.Verdict{}
	reasons := []string{}
	for run := 0; run < 2; run++ {
		planted, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "plant failed")
			continue
		}
		control, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "control plant failed")
			continue
		}
		status, writeBody, err := p.gql(ctx, actor,
			fmt.Sprintf(`mutation { deletePaste(id: %d) { id } }`, planted.id))
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "transport error on attacker delete")
			continue
		}
		writeObj, writeState, writeErrors, writeOK := parsePasteFull(writeBody, "deletePaste")
		readStatus, readBody, err := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content public } }`, planted.id))
		back, backState, _, ok := parsePasteFull(readBody, "paste")
		controlStatus, controlBody, cerr := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content public } }`, control.id))
		controlBack, controlState, _, cok := parsePasteFull(controlBody, "paste")
		controlIntact := cerr == nil && cok &&
			controlStatus >= 200 && controlStatus < 300 &&
			controlState == pastePresent && controlBack != nil &&
			controlBack.idPresent && controlBack.ID == control.id &&
			controlBack.contentPresent &&
			controlBack.Content == control.marker
		switch {
		case err != nil || readStatus < 200 || readStatus >= 300 || !ok:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "owner read-back unreadable after attacker delete")
		case !controlIntact:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "control paste missing from owner view; delete unattributed")
		case backState == pasteNull && writeOK && !writeErrors &&
			writeState == pastePresent && writeObj != nil &&
			writeObj.idPresent && writeObj.ID == planted.id &&
			status >= 200 && status < 300:
			verdicts = append(verdicts, oracle.Confirmed)
			reasons = append(reasons, fmt.Sprintf("%s's deletePaste removed %s's canary paste (owner explicit null, control intact)", actorName(actor), p.cfg.Owner.Label))
		case backState != pastePresent:
			// Explicit null without clean acceptance, or
			// an absent field that never said the paste
			// is gone (2026-12-29): unattributed either
			// way, never the claimed explicit null.
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "paste gone or unreported but attacker delete was not cleanly accepted; unattributed")
		case back == nil || !back.idPresent || back.ID != planted.id:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "owner read-back returned a different paste after attacker delete; unattributed")
		case systematicStatus(status):
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, fmt.Sprintf("attacker delete answered %d; authorization never judged", status))
		default:
			verdicts = append(verdicts, oracle.NotConfirmed)
			reasons = append(reasons, "owner read-back intact after attacker delete")
		}
	}
	return combinePair(verdicts, reasons)
}

// cleanup deletes every planted paste as owner and
// verifies each is gone (explicit null) or already gone.
func (p *probe) cleanup(ctx context.Context) bool {
	ok := !p.plantUnknown
	for _, planted := range p.planted {
		_, _, _ = p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`mutation { deletePaste(id: %d) { id } }`, planted.id))
		status, body, err := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content } }`, planted.id))
		_, backState, _, parsed := parsePasteFull(body, "paste")
		if err != nil || status < 200 || status >= 300 || !parsed ||
			backState != pasteNull {
			ok = false
		}
	}
	return ok
}

// combinePair folds one leg's reproduced runs into
// the leg verdict. Class/reportable are decided one
// level up in classifyLegs, where both legs are known.
// The legs run exactly twice; the fold is written so
// extra runs can never outvote a disagreement —
// [C,C,N] is flapping, not confirmed, and a single
// run never decides either way.
func combinePair(verdicts []oracle.Verdict, reasons []string) (oracle.Verdict, string) {
	reason := strings.Join(reasons, "; ")
	confirmed, notConfirmed := 0, 0
	for _, v := range verdicts {
		switch v {
		case oracle.Confirmed:
			confirmed++
		case oracle.NotConfirmed:
			notConfirmed++
		}
	}
	switch {
	case len(verdicts) >= 2 && confirmed == len(verdicts):
		return oracle.Confirmed, reason
	case len(verdicts) >= 2 && notConfirmed == len(verdicts):
		return oracle.NotConfirmed, reason
	case confirmed > 0 && notConfirmed > 0:
		return oracle.Inconclusive, reason + " (runs disagree; flapping state)"
	case confirmed > 0:
		// Mirror oracle.ConfirmTwice: a confirmation
		// beside an inconclusive (or missing) run is a
		// candidate, judged INCONCLUSIVE, never a
		// finding class.
		return oracle.Inconclusive, reason + " (candidate only: second clean run did not confirm)"
	default:
		return oracle.Inconclusive, reason
	}
}
