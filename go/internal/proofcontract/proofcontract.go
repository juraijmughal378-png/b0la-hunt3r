// Package proofcontract is the offline evidence-pack
// contract: the second extra-session build of 2026-12-10.
//
// B0LA-HUNT3R's thesis is "signals are cheap, findings
// need evidence". The Week 3 replay engine and Week 4
// oracle (both stopped by the user) will one day produce
// findings; this package defines, in advance and in code,
// what an evidence pack must contain before anything may
// be called a finding — so the proof bar cannot quietly
// lower itself when the engine arrives:
//
//   - identity binding: an owner identity and a distinct
//     accessed-as identity, named in the pack;
//   - canary binding: the canary marker present only as a
//     SHA-256 hash, never the raw marker;
//   - exchange evidence: owner-baseline, accessed and
//     reproduction exchanges, each with method, URL,
//     status and SHA-256 hashes of the redacted request
//     and response — verifiable offline without trusting
//     the tool or re-hitting the target;
//   - oracle verdict: confirmed / refused / inconclusive
//     with the deterministic rule that decided it;
//   - reproduction: a confirmed verdict requires at
//     least two runs with the second run independently
//     confirming;
//   - safety attestation: scope hosts, allowed methods,
//     redirects not followed out of scope, writes
//     excluded — and every exchange URL's host must
//     actually be inside the declared scope;
//   - redaction attestation: every exchange marked
//     redacted, with the redacted field list named;
//   - remediation: a fix recommendation, always.
//
// This is contract and validation only. Nothing here
// replays a request, runs an oracle, or confirms a
// finding; it rejects packs that do not meet the bar.
//
// Guardrails: pure and offline, strict JSON (unknown
// fields are errors), deterministic sorted problems, no
// network I/O, inputs never mutated.
package proofcontract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

const SchemaVersion = 1

const (
	VerdictConfirmed    = "confirmed"
	VerdictRefused      = "refused"
	VerdictInconclusive = "inconclusive"
)

const (
	RoleOwnerBaseline = "owner_baseline"
	RoleAccessed      = "accessed"
	RoleReproduction  = "reproduction"
)

// Pack is one evidence pack under the contract.
type Pack struct {
	SchemaVersion int          `json:"schema_version"`
	Tool          Tool         `json:"tool"`
	Finding       Finding      `json:"finding"`
	Identities    Identities   `json:"identities"`
	Canary        Canary       `json:"canary"`
	Exchanges     []Exchange   `json:"exchanges"`
	Oracle        Oracle       `json:"oracle"`
	Reproduction  Reproduction `json:"reproduction"`
	Safety        Safety       `json:"safety"`
	Redaction     Redaction    `json:"redaction"`
	Remediation   string       `json:"remediation"`
}

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Finding struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	OWASP    string `json:"owasp"`
	CWE      string `json:"cwe"`
}

type Identities struct {
	Owner      string `json:"owner"`
	AccessedAs string `json:"accessed_as"`
}

type Canary struct {
	MarkerSHA256 string `json:"marker_sha256"`
}

type Exchange struct {
	Role           string `json:"role"`
	Identity       string `json:"identity"`
	Method         string `json:"method"`
	URL            string `json:"url"`
	Status         int    `json:"status"`
	RequestSHA256  string `json:"request_sha256"`
	ResponseSHA256 string `json:"response_sha256"`
	Redacted       bool   `json:"redacted"`
}

type Oracle struct {
	Verdict string `json:"verdict"`
	Rule    string `json:"rule"`
	Detail  string `json:"detail"`
}

type Reproduction struct {
	Runs               int  `json:"runs"`
	SecondRunConfirmed bool `json:"second_run_confirmed"`
}

type Safety struct {
	ScopeHosts        []string `json:"scope_hosts"`
	Methods           []string `json:"methods"`
	RedirectsFollowed bool     `json:"redirects_followed"`
	WritesExcluded    bool     `json:"writes_excluded"`
}

type Redaction struct {
	Attested bool     `json:"attested"`
	Fields   []string `json:"fields"`
}

// Result is the validation outcome: valid only with zero
// problems. Problems are sorted and human-readable.
type Result struct {
	Valid    bool
	Problems []string
}

var (
	hashRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	owaspRe    = regexp.MustCompile(`^(API([1-9]|10):(2019|2023)|A(0[1-9]|10):(2017|2021))(\s.*)?$`)
	cweRe      = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}(\s.*)?$`)
	markerRe   = regexp.MustCompile(`(?i)b0la-canary-[0-9a-f]{32}`)
	quotedRe   = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	severities = map[string]bool{
		"critical": true, "high": true, "medium": true,
		"low": true, "info": true,
	}
	writeMethods = map[string]bool{
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	}
)

// Parse strictly decodes a pack: unknown fields, trailing
// data, duplicate object keys and case-variant keys are
// errors, never silently ignored. Duplicate/case-variant
// keys would let the same bytes mean different packs to
// different JSON readers (Go's decoder takes the last
// duplicate and matches keys case-insensitively), which is
// exactly how a refused verdict becomes confirmed in one
// reader and stays refused in another.
func Parse(data []byte) (Pack, error) {
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return Pack{}, fmt.Errorf("proof contract: pack must be a JSON object")
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Pack{}, fmt.Errorf("proof contract: %w", err)
	}
	var pack Pack
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pack); err != nil {
		return Pack{}, fmt.Errorf("proof contract: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Pack{}, fmt.Errorf("proof contract: trailing data after pack")
	}
	canonical, err := json.Marshal(pack)
	if err != nil {
		return Pack{}, fmt.Errorf("proof contract: %w", err)
	}
	if err := rejectNonCanonicalKeys(data, canonical); err != nil {
		return Pack{}, fmt.Errorf("proof contract: %w", err)
	}
	return pack, nil
}

// rejectDuplicateKeys token-scans one JSON document and
// fails if any object repeats a key.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after pack")
	}
	return nil
}

func scanValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = true
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume '}'
		return err
	case '[':
		for dec.More() {
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume ']'
		return err
	}
	return fmt.Errorf("unexpected delimiter %q", delim)
}

// rejectNonCanonicalKeys fails if the input document uses
// any object key that is not spelled exactly as in the
// canonical re-marshal of the decoded pack (Go's decoder
// would otherwise accept case variants like
// "SCHEMA_VERSION").
func rejectNonCanonicalKeys(data, canonical []byte) error {
	var in, canon any
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if err := json.Unmarshal(canonical, &canon); err != nil {
		return err
	}
	return checkKeys(in, canon)
}

func checkKeys(in, canon any) error {
	switch inVal := in.(type) {
	case map[string]any:
		canonMap, ok := canon.(map[string]any)
		if !ok {
			return fmt.Errorf("object where the contract has no object")
		}
		for key, val := range inVal {
			canonVal, ok := canonMap[key]
			if !ok {
				return fmt.Errorf("non-canonical object key %q", key)
			}
			if err := checkKeys(val, canonVal); err != nil {
				return err
			}
		}
	case []any:
		canonArr, ok := canon.([]any)
		if !ok || len(canonArr) == 0 {
			if len(inVal) == 0 {
				return nil
			}
			return fmt.Errorf("array where the contract has no array")
		}
		for i, val := range inVal {
			template := canonArr[0]
			if i < len(canonArr) {
				template = canonArr[i]
			}
			if err := checkKeys(val, template); err != nil {
				return err
			}
		}
	}
	return nil
}

// redactMarkers replaces any raw canary marker in s with
// its hash form, so validation problems never echo the
// secret they are complaining about.
func redactMarkers(s string) string {
	for _, m := range canary.FindMarkers(s) {
		s = strings.ReplaceAll(s, m, "canary-sha256:"+canary.Hash(m))
	}
	s = markerRe.ReplaceAllStringFunc(s, func(m string) string {
		return "canary-sha256:" + canary.Hash(strings.ToLower(m))
	})
	if containsRawMarker(s) {
		// Percent-encoded marker inside a quoted value:
		// scrub the quoted segments rather than echo a
		// trivially decodable secret.
		s = quotedRe.ReplaceAllString(s, `"[redacted]"`)
	}
	return s
}

// containsRawMarker reports whether s carries a raw canary
// marker under the trivial transforms a leak can wear:
// case changes and (repeated) percent-encoding. The marker
// is the secret however it is spelled.
func containsRawMarker(s string) bool {
	cur := s
	for i := 0; i < 4; i++ {
		if len(canary.FindMarkers(strings.ToLower(cur))) > 0 {
			return true
		}
		decoded := pctDecode(cur)
		if decoded == cur {
			return false
		}
		cur = decoded
	}
	return len(canary.FindMarkers(strings.ToLower(cur))) > 0
}

// pctDecode decodes valid %XX escapes, leaving invalid
// ones untouched so one stray % cannot hide an encoded
// marker elsewhere in the string.
func pctDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := fromHex(s[i+1]); ok1 {
				if lo, ok2 := fromHex(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// credentialParam returns the normalised name of the first
// credential-bearing query/fragment parameter in raw (a
// raw query or fragment string), or "". A redacted
// placeholder value is not a leak.
func credentialParam(raw string) string {
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name = strings.ToLower(pctDecode(strings.ReplaceAll(name, "+", " ")))
		name = strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(name)
		if !isCredentialName(name) {
			continue
		}
		value = strings.ToLower(strings.TrimSpace(pctDecode(value)))
		switch value {
		case "", "redacted", "<redacted>", "[redacted]", "***":
			continue
		}
		return name
	}
	return ""
}

func isCredentialName(name string) bool {
	switch name {
	case "token", "password", "passwd", "pwd", "secret",
		"session", "session_id", "sessionid", "sid",
		"phpsessid", "jsessionid", "auth", "authorization",
		"cookie", "credential", "credentials", "signature",
		"apikey", "x_amz_signature", "x_amz_credential":
		return true
	}
	return strings.HasSuffix(name, "_token") ||
		strings.HasSuffix(name, "_key") ||
		strings.HasSuffix(name, "_secret") ||
		strings.HasSuffix(name, "_password")
}

// scopeContains reports whether the exchange URL's host is
// inside the declared scope, honouring a scope entry that
// names the scheme's default port for an implicit-port URL
// (host:443 covers https://host, never http://host).
func scopeContains(scopeHosts map[string]bool, u *url.URL) bool {
	host := canonicalURLHost(u)
	if scopeHosts[host] {
		return true
	}
	port := normalisePort(u.Port())
	switch strings.ToLower(u.Scheme) {
	case "https":
		return (port == "" || port == "443") && scopeHosts[host+":443"]
	case "http":
		return (port == "" || port == "80") && scopeHosts[host+":80"]
	}
	return false
}

// Validate checks a parsed pack against every contract
// rule and returns all problems, sorted.
func Validate(pack Pack) Result {
	problems := []string{}
	add := func(format string, args ...any) {
		// Problems quote pack values (identities, hosts);
		// a value that is itself a raw marker must never be
		// echoed back into a report.
		problems = append(problems, redactMarkers(fmt.Sprintf(format, args...)))
	}

	if pack.SchemaVersion != SchemaVersion {
		add("schema_version must be %d, got %d", SchemaVersion, pack.SchemaVersion)
	}
	if strings.TrimSpace(pack.Tool.Name) == "" {
		add("tool.name is required")
	}
	if strings.TrimSpace(pack.Tool.Version) == "" {
		add("tool.version is required")
	}
	if strings.TrimSpace(pack.Finding.Title) == "" {
		add("finding.title is required")
	}
	if !severities[strings.ToLower(strings.TrimSpace(pack.Finding.Severity))] {
		add("finding.severity must be critical|high|medium|low|info, got %q", pack.Finding.Severity)
	}
	owasp := strings.ToUpper(strings.TrimSpace(pack.Finding.OWASP))
	if !owaspRe.MatchString(owasp) {
		add("finding.owasp must be an OWASP category (e.g. API1:2023), got %q", pack.Finding.OWASP)
	}
	if !cweRe.MatchString(strings.ToUpper(strings.TrimSpace(pack.Finding.CWE))) {
		add("finding.cwe must be a CWE id (e.g. CWE-639), got %q", pack.Finding.CWE)
	}
	// The title's class prefix and the OWASP mapping must
	// name the same class: a BFLA title mapped to API1 (or
	// vice versa) mislabels the proven finding.
	title := strings.ToLower(strings.TrimSpace(pack.Finding.Title))
	switch {
	case strings.HasPrefix(title, "bfla:") && !strings.HasPrefix(owasp, "API5:2023"):
		add("finding.title claims BFLA but finding.owasp is %q, want API5:2023", pack.Finding.OWASP)
	case strings.HasPrefix(title, "bola:") && !strings.HasPrefix(owasp, "API1:2023"):
		add("finding.title claims BOLA but finding.owasp is %q, want API1:2023", pack.Finding.OWASP)
	}
	owner := strings.TrimSpace(pack.Identities.Owner)
	accessed := strings.TrimSpace(pack.Identities.AccessedAs)
	if owner == "" {
		add("identities.owner is required")
	}
	if accessed == "" {
		add("identities.accessed_as is required")
	}
	if owner != "" && strings.EqualFold(owner, accessed) {
		add("identities.owner and identities.accessed_as must differ")
	}
	if !hashRe.MatchString(pack.Canary.MarkerSHA256) {
		add("canary.marker_sha256 must be a lowercase SHA-256 hex hash (never the raw marker)")
	}

	scopeHosts := map[string]bool{}
	for _, h := range pack.Safety.ScopeHosts {
		h = canonicalScopeHost(h)
		if h == "" {
			add("safety.scope_hosts must not contain blank entries")
			continue
		}
		scopeHosts[h] = true
	}
	if len(scopeHosts) == 0 {
		add("safety.scope_hosts must name at least one in-scope host")
	}
	allowedMethods := map[string]bool{}
	for _, m := range pack.Safety.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			add("safety.methods must not contain blank entries")
			continue
		}
		allowedMethods[m] = true
	}
	if len(allowedMethods) == 0 {
		add("safety.methods must name at least one allowed method")
	}
	if pack.Safety.RedirectsFollowed {
		add("safety.redirects_followed must be false: proof traffic must not follow redirects out of scope")
	}

	roles := map[string]int{}
	for i, ex := range pack.Exchanges {
		where := fmt.Sprintf("exchanges[%d]", i)
		switch ex.Role {
		case RoleOwnerBaseline, RoleAccessed, RoleReproduction:
			roles[ex.Role]++
		default:
			add("%s.role must be owner_baseline|accessed|reproduction, got %q", where, ex.Role)
		}
		wantIdentity := accessed
		if ex.Role == RoleOwnerBaseline {
			wantIdentity = owner
		}
		if wantIdentity != "" && ex.Identity != wantIdentity {
			add("%s.identity must be %q for role %s, got %q", where, wantIdentity, ex.Role, ex.Identity)
		}
		method := strings.ToUpper(ex.Method)
		if len(allowedMethods) > 0 && !allowedMethods[method] {
			add("%s.method %q is not in safety.methods", where, ex.Method)
		}
		if pack.Safety.WritesExcluded && writeMethods[method] {
			add("%s.method %q is a write but safety.writes_excluded is true", where, ex.Method)
		}
		if u, err := url.Parse(ex.URL); err != nil || u.Host == "" {
			add("%s.url must be an absolute URL with a host", where)
		} else {
			scheme := strings.ToLower(u.Scheme)
			if scheme != "http" && scheme != "https" {
				add("%s.url scheme %q must be http or https", where, u.Scheme)
			}
			if u.User != nil {
				// Credentials embedded in an evidence URL
				// are a secret leak the redaction
				// attestation does not cover.
				add("%s.url must not contain userinfo/credentials", where)
			}
			if name := credentialParam(u.RawQuery); name != "" {
				add("%s.url must not contain credential parameter %q (redact it)", where, name)
			}
			if name := credentialParam(u.EscapedFragment()); name != "" {
				add("%s.url fragment must not contain credential parameter %q (redact it)", where, name)
			}
			if len(scopeHosts) > 0 && !scopeContains(scopeHosts, u) {
				add("%s.url host %q is outside safety.scope_hosts", where, u.Host)
			}
		}
		if ex.Status < 100 || ex.Status > 599 {
			add("%s.status must be an HTTP status, got %d", where, ex.Status)
		}
		if !hashRe.MatchString(ex.RequestSHA256) {
			add("%s.request_sha256 must be a lowercase SHA-256 hex hash", where)
		}
		if !hashRe.MatchString(ex.ResponseSHA256) {
			add("%s.response_sha256 must be a lowercase SHA-256 hex hash", where)
		}
		if !ex.Redacted {
			add("%s.redacted must be true: evidence packs carry redacted exchanges only", where)
		}
	}
	for _, role := range []string{RoleOwnerBaseline, RoleAccessed, RoleReproduction} {
		if roles[role] == 0 {
			add("exchanges must include at least one %s exchange", role)
		}
	}

	switch pack.Oracle.Verdict {
	case VerdictConfirmed, VerdictRefused, VerdictInconclusive:
	default:
		add("oracle.verdict must be confirmed|refused|inconclusive, got %q", pack.Oracle.Verdict)
	}
	if strings.TrimSpace(pack.Oracle.Rule) == "" {
		add("oracle.rule is required (the deterministic rule that decided the verdict)")
	}
	if pack.Reproduction.Runs < 0 {
		add("reproduction.runs must not be negative, got %d", pack.Reproduction.Runs)
	}
	if pack.Oracle.Verdict == VerdictConfirmed {
		if pack.Reproduction.Runs < 2 {
			add("a confirmed verdict requires reproduction.runs >= 2, got %d", pack.Reproduction.Runs)
		}
		if !pack.Reproduction.SecondRunConfirmed {
			add("a confirmed verdict requires reproduction.second_run_confirmed to be true")
		}
	}
	if !pack.Redaction.Attested {
		add("redaction.attested must be true")
	}
	namedFields := 0
	for _, f := range pack.Redaction.Fields {
		if strings.TrimSpace(f) == "" {
			add("redaction.fields must not contain blank entries")
		} else {
			namedFields++
		}
	}
	if namedFields == 0 {
		add("redaction.fields must name the redacted fields (e.g. authorization, cookie)")
	}
	if strings.TrimSpace(pack.Remediation) == "" {
		add("remediation is required: findings carry fix recommendations")
	}

	// The marker may appear only as its SHA-256 hash. A raw
	// marker in any free-text field turns the evidence pack
	// itself into the leak, however valid the rest is.
	for field, value := range packTextFields(pack) {
		if containsRawMarker(value) {
			add("%s must not contain a raw canary marker (hash only)", field)
		}
	}

	sort.Strings(problems)
	// Identical problems (e.g. two blank entries) collapse
	// to one line; the pack is no more invalid twice.
	problems = dedupeSorted(problems)
	return Result{Valid: len(problems) == 0, Problems: problems}
}

// packTextFields names every free-text string in the pack
// for the raw-marker scan.
func packTextFields(pack Pack) map[string]string {
	fields := map[string]string{
		"tool.name":              pack.Tool.Name,
		"tool.version":           pack.Tool.Version,
		"finding.title":          pack.Finding.Title,
		"finding.severity":       pack.Finding.Severity,
		"finding.owasp":          pack.Finding.OWASP,
		"finding.cwe":            pack.Finding.CWE,
		"identities.owner":       pack.Identities.Owner,
		"identities.accessed_as": pack.Identities.AccessedAs,
		"oracle.verdict":         pack.Oracle.Verdict,
		"oracle.rule":            pack.Oracle.Rule,
		"oracle.detail":          pack.Oracle.Detail,
		"remediation":            pack.Remediation,
	}
	for i, h := range pack.Safety.ScopeHosts {
		fields[fmt.Sprintf("safety.scope_hosts[%d]", i)] = h
	}
	for i, m := range pack.Safety.Methods {
		fields[fmt.Sprintf("safety.methods[%d]", i)] = m
	}
	for i, f := range pack.Redaction.Fields {
		fields[fmt.Sprintf("redaction.fields[%d]", i)] = f
	}
	for i, ex := range pack.Exchanges {
		where := fmt.Sprintf("exchanges[%d]", i)
		fields[where+".role"] = ex.Role
		fields[where+".identity"] = ex.Identity
		fields[where+".method"] = ex.Method
		fields[where+".url"] = ex.URL
	}
	return fields
}

// canonicalScopeHost normalises a declared scope host:
// case-folded, trimmed, trailing dot dropped. A port, if
// declared, is kept (and normalised) — scope for one port
// is not scope for every service on the host.
func canonicalScopeHost(h string) string {
	h = strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
	if host, port, err := net.SplitHostPort(h); err == nil {
		return net.JoinHostPort(strings.TrimRight(host, "."), normalisePort(port))
	}
	return h
}

// canonicalURLHost normalises an exchange URL's host the
// same way, dropping an explicit default port so
// https://host:443 matches a bare "host" scope entry,
// while a non-default port must be declared in scope.
func canonicalURLHost(u *url.URL) string {
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	port := normalisePort(u.Port())
	scheme := strings.ToLower(u.Scheme)
	if port == "" || (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func normalisePort(port string) string {
	if port == "" {
		return ""
	}
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

func dedupeSorted(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}
