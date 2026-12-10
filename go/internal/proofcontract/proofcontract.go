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
	"net/url"
	"regexp"
	"sort"
	"strings"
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
	severities = map[string]bool{
		"critical": true, "high": true, "medium": true,
		"low": true, "info": true,
	}
	writeMethods = map[string]bool{
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	}
)

// Parse strictly decodes a pack: unknown fields and
// trailing data are errors, never silently ignored.
func Parse(data []byte) (Pack, error) {
	var pack Pack
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pack); err != nil {
		return Pack{}, fmt.Errorf("proof contract: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Pack{}, fmt.Errorf("proof contract: trailing data after pack")
	}
	return pack, nil
}

// Validate checks a parsed pack against every contract
// rule and returns all problems, sorted.
func Validate(pack Pack) Result {
	problems := []string{}
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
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
	if !severities[strings.ToLower(pack.Finding.Severity)] {
		add("finding.severity must be critical|high|medium|low|info, got %q", pack.Finding.Severity)
	}
	if strings.TrimSpace(pack.Finding.OWASP) == "" {
		add("finding.owasp is required (map the finding, e.g. API1:2023)")
	}
	owner := strings.TrimSpace(pack.Identities.Owner)
	accessed := strings.TrimSpace(pack.Identities.AccessedAs)
	if owner == "" {
		add("identities.owner is required")
	}
	if accessed == "" {
		add("identities.accessed_as is required")
	}
	if owner != "" && owner == accessed {
		add("identities.owner and identities.accessed_as must differ")
	}
	if !hashRe.MatchString(pack.Canary.MarkerSHA256) {
		add("canary.marker_sha256 must be a lowercase SHA-256 hex hash (never the raw marker)")
	}

	scopeHosts := map[string]bool{}
	for _, h := range pack.Safety.ScopeHosts {
		scopeHosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	if len(scopeHosts) == 0 {
		add("safety.scope_hosts must name at least one in-scope host")
	}
	allowedMethods := map[string]bool{}
	for _, m := range pack.Safety.Methods {
		allowedMethods[strings.ToUpper(strings.TrimSpace(m))] = true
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
		} else if len(scopeHosts) > 0 && !scopeHosts[strings.ToLower(u.Host)] {
			add("%s.url host %q is outside safety.scope_hosts", where, u.Host)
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
	if len(pack.Redaction.Fields) == 0 {
		add("redaction.fields must name the redacted fields (e.g. authorization, cookie)")
	}
	if strings.TrimSpace(pack.Remediation) == "" {
		add("remediation is required: findings carry fix recommendations")
	}

	sort.Strings(problems)
	return Result{Valid: len(problems) == 0, Problems: problems}
}
