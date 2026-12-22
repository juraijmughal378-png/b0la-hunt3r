// Package packnegtest is the integration adapter between
// evidence packs (internal/evidence, whose machine-readable
// core is a proofcontract.Pack) and the negative
// authorization regression suite generator
// (internal/negtest). It converts confirmed evidence-pack
// findings into negtest.Finding inputs and generates the
// suite, so a proven BOLA/BFLA hole becomes a CI regression
// test instead of a report that is read once.
//
// Conversion discipline — the same bar as the oracle:
//
//   - Only CONFIRMED and reportable findings convert.
//     NOT_CONFIRMED, INCONCLUSIVE and shared-downgraded
//     findings (the canary also appeared in the accessed-as
//     baseline, so shared-by-design access was not ruled
//     out) are skipped, each with a stated reason. A
//     regression suite must only pin holes that were
//     actually proven; pinning an unproven one would either
//     fail forever or, worse, pass vacuously.
//   - Missing method, path or identities are skipped with a
//     reason, never guessed. Nothing is invented: no
//     identity is slugified into a different label, no path
//     segment is guessed to be the object id, and a query
//     string is never silently dropped (it may be load-
//     bearing, and negtest forbids queries because that is
//     where tokens leak into repos).
//   - A finding negtest would reject (identity label shape,
//     path shape, duplicate case, token-env collision) is
//     skipped with negtest's reason instead of failing the
//     whole suite, so one malformed pack cannot block the
//     regression tests for every other finding.
//
// Mapping from an evidence pack (FromPack / FromContract):
//
//	Pack.Contract.Oracle.Verdict  -> Verdict (confirmed ->
//	                                 CONFIRMED, refused ->
//	                                 NOT_CONFIRMED,
//	                                 inconclusive ->
//	                                 INCONCLUSIVE)
//	Pack.Contract.Oracle.Rule     -> Rule; the
//	                                 shared_baseline rule also
//	                                 sets SharedDowngraded
//	Pack.Contract.Reproduction    -> Reportable, true only
//	                                 when Runs >= 2 and
//	                                 SecondRunConfirmed (the
//	                                 pack has no reportable
//	                                 flag of its own; this is
//	                                 the same gate evidence.Build
//	                                 enforces)
//	Pack.Contract.Identities      -> Owner / Attacker
//	                                 (AccessedAs)
//	accessed exchange             -> Method / URL (the
//	                                 cross-identity request
//	                                 that proved the finding;
//	                                 the reproduction exchange
//	                                 is never substituted)
//	owner_baseline exchange       -> OwnerStatus, only when
//	                                 its method equals the
//	                                 accessed method (a GET
//	                                 baseline says nothing
//	                                 about the status a DELETE
//	                                 positive control returns)
//	Pack.Contract.Finding.Title   -> Title (skip reporting)
//
// Fields an evidence pack does not carry, and how the gap is
// handled — PackFinding is the adapter input that mirrors
// the pack and lets an operator supply exactly these:
//
//   - URL template / object id: a pack records the concrete
//     URL that was replayed, not which segment is the
//     object id. By default the concrete path becomes the
//     negtest template (no {id}), pinning that exact object
//     path. Supply URLTemplate + ObjectID to generalise.
//   - Request body / content type: a pack stores only
//     request hashes, never the body. Write findings that
//     need a body for the owner positive control must
//     supply RequestBody (test data only); without one the
//     generated owner control fails loudly in CI rather
//     than passing vacuously.
//   - Canary value: a pack stores only its SHA-256.
//     negtest needs only the env-var name, derived by
//     default; the value is supplied to the generated
//     suite via the environment, never embedded.
//   - Enforced/unauthenticated statuses: negtest defaults
//     apply unless the operator overrides them.
//
// Pure and offline: no network I/O, no clock, no
// environment, inputs never mutated, and deterministic —
// the same findings in any order produce the same
// converted findings and byte-identical suite artefacts.
package packnegtest

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// PackFinding is one evidence-pack finding in adapter form:
// the fields a pack carries (see the package mapping) plus
// the operator-suppliable fields a pack lacks. Build one
// with FromPack/FromContract, or directly when the finding
// comes from an oracle decision that never became a pack
// (which is exactly where NOT_CONFIRMED / INCONCLUSIVE /
// shared-downgraded results live — evidence.Build refuses
// to pack them, so they can only arrive in this form).
type PackFinding struct {
	// ID is an optional stable slug passed through to
	// negtest.Finding.ID. A pack carries no ID; when empty
	// negtest derives one from method and path.
	ID string
	// Title names the finding in skip reports. It is never
	// emitted into the generated suite.
	Title string
	// Verdict is the oracle verdict: "CONFIRMED",
	// "NOT_CONFIRMED" or "INCONCLUSIVE" (the proofcontract
	// spellings "confirmed" / "refused" / "inconclusive"
	// are also accepted). Anything else, including empty,
	// is skipped — an unknown verdict is never treated as
	// confirmed.
	Verdict string
	// Reportable is true only after a second clean
	// reproduction confirmed the finding. A CONFIRMED but
	// non-reportable finding is skipped.
	Reportable bool
	// SharedDowngraded marks a finding downgraded because
	// the canary also appeared in the accessed-as baseline
	// (shared object). It is also inferred from
	// Rule == oracle.RuleSharedBaseline. Shared-downgraded
	// findings never convert, whatever the verdict says.
	SharedDowngraded bool
	// Rule is the oracle rule that decided the verdict,
	// carried for skip reasons.
	Rule string
	// Method is the accessed exchange's HTTP method.
	Method string
	// URL is the accessed exchange's URL (full URL or bare
	// path). Only its path is used; a query string or
	// fragment causes a skip rather than a silent drop.
	// Ignored when URLTemplate is set.
	URL string
	// URLTemplate optionally overrides URL with an explicit
	// negtest template such as "/api/v1/orders/{id}".
	URLTemplate string
	// ObjectID is required exactly when URLTemplate
	// contains {id}.
	ObjectID string
	// Owner is the victim identity label; Attacker is the
	// accessed-as identity label. Labels must satisfy
	// negtest's identity shape ([A-Za-z][A-Za-z0-9_-]*);
	// they are never rewritten to fit.
	Owner    string
	Attacker string
	// OwnerStatus, when non-zero, is the status the owner
	// positive control must return for this method. It must
	// be 2xx; a non-2xx value is skipped because no
	// positive control can be formed from it. Zero leaves
	// negtest's default ([200]).
	OwnerStatus int
	// RequestBody / ContentType / CanaryEnv /
	// EnforcedStatuses / UnauthenticatedStatuses pass
	// through to negtest.Finding unchanged. A pack carries
	// none of them (see package doc).
	RequestBody             string
	ContentType             string
	CanaryEnv               string
	EnforcedStatuses        []int
	UnauthenticatedStatuses []int
}

// Skipped is one finding that did not convert, with the
// reason. Skips are data, not errors: the caller reports
// them so an unconverted finding is visible, never silent.
type Skipped struct {
	// Index is the finding's position in the input slice.
	Index int
	ID    string
	Title string
	// Verdict is the finding's verdict as supplied.
	Verdict string
	Reason  string
}

// Result is the outcome of Convert: the negtest inputs
// that converted (deterministically sorted) and every
// finding that was skipped, with reasons (in input order).
type Result struct {
	Findings []negtest.Finding
	Skipped  []Skipped
}

// FromContract maps one proofcontract.Pack to adapter form
// per the package-doc mapping. It never guesses: a pack
// with no accessed exchange yields empty Method/URL, which
// Convert then skips with a reason.
func FromContract(pack proofcontract.Pack) PackFinding {
	f := PackFinding{
		Title:    pack.Finding.Title,
		Rule:     pack.Oracle.Rule,
		Owner:    pack.Identities.Owner,
		Attacker: pack.Identities.AccessedAs,
	}
	switch pack.Oracle.Verdict {
	case proofcontract.VerdictConfirmed:
		f.Verdict = string(oracle.Confirmed)
		// The pack has no reportable flag; reproduction is
		// the evidence of it (the evidence.Build gate).
		f.Reportable = pack.Reproduction.Runs >= 2 &&
			pack.Reproduction.SecondRunConfirmed
	case proofcontract.VerdictRefused:
		f.Verdict = string(oracle.NotConfirmed)
	case proofcontract.VerdictInconclusive:
		f.Verdict = string(oracle.Inconclusive)
	default:
		f.Verdict = pack.Oracle.Verdict
	}
	if pack.Oracle.Rule == oracle.RuleSharedBaseline {
		f.SharedDowngraded = true
	}
	var baseline *proofcontract.Exchange
	for i := range pack.Exchanges {
		ex := &pack.Exchanges[i]
		switch ex.Role {
		case proofcontract.RoleAccessed:
			f.Method = ex.Method
			f.URL = ex.URL
		case proofcontract.RoleOwnerBaseline:
			baseline = ex
		}
	}
	// The baseline status only describes the owner positive
	// control when the baseline used the same method; a GET
	// fetch baseline must not set the expected DELETE status.
	if baseline != nil && f.Method != "" &&
		strings.EqualFold(strings.TrimSpace(baseline.Method), strings.TrimSpace(f.Method)) {
		f.OwnerStatus = baseline.Status
	}
	return f
}

// FromPack maps one evidence.Pack (its contract core) to
// adapter form. The Markdown/HTML/replay artefacts carry
// no additional machine-readable finding fields.
func FromPack(pack evidence.Pack) PackFinding {
	return FromContract(pack.Contract)
}

// FromPacks maps a slice of evidence packs, preserving
// order (Convert re-sorts converted findings itself).
func FromPacks(packs []evidence.Pack) []PackFinding {
	out := make([]PackFinding, 0, len(packs))
	for _, p := range packs {
		out = append(out, FromPack(p))
	}
	return out
}

// candidate is a converted finding plus its input position,
// so duplicate/collision skips can still name the input.
type candidate struct {
	index   int
	input   PackFinding
	finding negtest.Finding
}

// Convert turns pack findings into negtest.Finding inputs.
// Only CONFIRMED, reportable, non-shared-downgraded findings
// with a method, a path and two distinct identities
// convert; everything else lands in Result.Skipped with a
// reason. Convert never fails and never mutates its input.
func Convert(inputs []PackFinding) Result {
	var skipped []Skipped
	var candidates []candidate
	skip := func(i int, in PackFinding, reason string) {
		skipped = append(skipped, Skipped{
			Index: i, ID: in.ID, Title: in.Title,
			Verdict: in.Verdict, Reason: reason,
		})
	}
	for i, in := range inputs {
		f, reason := convertOne(in)
		if reason != "" {
			skip(i, in, reason)
			continue
		}
		candidates = append(candidates, candidate{index: i, input: in, finding: f})
	}

	// Deterministic order before duplicate/collision checks,
	// so which copy is kept never depends on input order.
	sort.Slice(candidates, func(a, b int) bool {
		return findingKey(candidates[a].finding) < findingKey(candidates[b].finding)
	})

	var findings []negtest.Finding
	seenCase := map[string]bool{}
	seenID := map[string]bool{}
	envIdentity := map[string]string{}
	for _, c := range candidates {
		f := c.finding
		caseKey := strings.Join([]string{
			strings.ToUpper(f.Method), f.URLTemplate, f.ObjectID,
			f.Owner, f.Attacker,
		}, "\x00")
		if seenCase[caseKey] {
			skip(c.index, c.input, fmt.Sprintf(
				"duplicate of an already converted finding (%s %s, owner %q, attacker %q)",
				strings.ToUpper(f.Method), f.URLTemplate, f.Owner, f.Attacker))
			continue
		}
		if f.ID != "" && seenID[f.ID] {
			skip(c.index, c.input, fmt.Sprintf(
				"duplicate finding id %q", f.ID))
			continue
		}
		// negtest folds identity labels into token env var
		// names; "alice-b" and "alice_b" would read the same
		// token and test one identity against itself.
		collision := ""
		for _, name := range []string{f.Owner, f.Attacker} {
			env := "BOLA_NEGTEST_TOKEN_" + envSuffix(name)
			if prev, ok := envIdentity[env]; ok && prev != name {
				collision = fmt.Sprintf(
					"identity %q maps to the same token env var %s as identity %q",
					name, env, prev)
				break
			}
		}
		if collision != "" {
			skip(c.index, c.input, collision)
			continue
		}
		seenCase[caseKey] = true
		if f.ID != "" {
			seenID[f.ID] = true
		}
		for _, name := range []string{f.Owner, f.Attacker} {
			envIdentity["BOLA_NEGTEST_TOKEN_"+envSuffix(name)] = name
		}
		findings = append(findings, f)
	}

	sort.Slice(skipped, func(a, b int) bool {
		return skipped[a].Index < skipped[b].Index
	})
	return Result{Findings: findings, Skipped: skipped}
}

// Generate converts pack findings and generates the negtest
// suite from those that converted. The Result (including
// every skip reason) is returned even on error. When no
// finding converts, Generate returns an error rather than
// an empty suite: a zero-case suite would pass vacuously
// in CI, which is the failure negtest exists to prevent.
func Generate(inputs []PackFinding, opts negtest.Options) (negtest.Suite, Result, error) {
	res := Convert(inputs)
	if len(res.Findings) == 0 {
		return negtest.Suite{}, res, fmt.Errorf(
			"packnegtest: no finding converted (%d skipped); refusing to generate an empty suite that would pass vacuously",
			len(res.Skipped))
	}
	suite, err := negtest.Generate(res.Findings, opts)
	if err != nil {
		return negtest.Suite{}, res, fmt.Errorf("packnegtest: %w", err)
	}
	return suite, res, nil
}

// GenerateFromPacks is Generate over evidence packs.
func GenerateFromPacks(packs []evidence.Pack, opts negtest.Options) (negtest.Suite, Result, error) {
	return Generate(FromPacks(packs), opts)
}

// convertOne converts a single finding, returning a skip
// reason ("" on success) instead of an error: one bad
// finding must not block the rest.
func convertOne(in PackFinding) (negtest.Finding, string) {
	verdict := normalizeVerdict(in.Verdict)
	switch {
	case verdict == "":
		return negtest.Finding{}, "missing verdict: only CONFIRMED reportable findings convert"
	case verdict == string(oracle.NotConfirmed):
		return negtest.Finding{}, skipReason("verdict NOT_CONFIRMED: access was not proven, so there is no hole to pin", in.Rule)
	case verdict == string(oracle.Inconclusive):
		return negtest.Finding{}, skipReason("verdict INCONCLUSIVE: the finding was not proven, so there is no hole to pin", in.Rule)
	case verdict != string(oracle.Confirmed):
		return negtest.Finding{}, fmt.Sprintf(
			"unknown verdict %q: only CONFIRMED reportable findings convert", in.Verdict)
	}
	if in.SharedDowngraded || in.Rule == oracle.RuleSharedBaseline {
		return negtest.Finding{}, skipReason(
			"shared-downgraded: the canary also appeared in the accessed-as baseline, so shared-by-design access was not ruled out",
			in.Rule)
	}
	if !in.Reportable {
		return negtest.Finding{}, skipReason(
			"CONFIRMED but not reportable: no second clean reproduction, so the finding is not proven to the pack bar",
			in.Rule)
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		return negtest.Finding{}, "missing method: the accessed exchange method is required and is never guessed"
	}
	owner := strings.TrimSpace(in.Owner)
	attacker := strings.TrimSpace(in.Attacker)
	if owner == "" {
		return negtest.Finding{}, "missing owner identity: identities are never guessed"
	}
	if attacker == "" {
		return negtest.Finding{}, "missing attacker (accessed-as) identity: identities are never guessed"
	}
	if strings.EqualFold(owner, attacker) {
		return negtest.Finding{}, fmt.Sprintf(
			"owner and attacker are the same identity %q: a cross-identity check needs two distinct identities", owner)
	}

	template := strings.TrimSpace(in.URLTemplate)
	objectID := strings.TrimSpace(in.ObjectID)
	if template == "" {
		path, reason := pathFromURL(in.URL)
		if reason != "" {
			return negtest.Finding{}, reason
		}
		template = path
		if objectID != "" {
			return negtest.Finding{},
				"object id supplied without a URL template containing {id}: which path segment is the object id is never guessed"
		}
	}

	f := negtest.Finding{
		ID:                      strings.TrimSpace(in.ID),
		Method:                  method,
		URLTemplate:             template,
		ObjectID:                objectID,
		Owner:                   owner,
		Attacker:                attacker,
		CanaryEnv:               strings.TrimSpace(in.CanaryEnv),
		EnforcedStatuses:        append([]int(nil), in.EnforcedStatuses...),
		UnauthenticatedStatuses: append([]int(nil), in.UnauthenticatedStatuses...),
		RequestBody:             in.RequestBody,
		ContentType:             strings.TrimSpace(in.ContentType),
	}
	if in.OwnerStatus != 0 {
		if in.OwnerStatus < 200 || in.OwnerStatus > 299 {
			return negtest.Finding{}, fmt.Sprintf(
				"owner baseline status %d is not 2xx: no owner positive control can be formed from it",
				in.OwnerStatus)
		}
		f.OwnerStatuses = []int{in.OwnerStatus}
	}

	// Trial-generate this one finding so every negtest
	// validation rule (method allowlist, identity/path/id
	// shape, status sets, body limits) becomes a per-finding
	// skip reason instead of failing the whole suite later.
	if _, err := negtest.Generate([]negtest.Finding{f}, negtest.Options{}); err != nil {
		return negtest.Finding{}, "negtest validation: " + err.Error()
	}
	return f, ""
}

// normalizeVerdict folds the oracle and proofcontract
// verdict spellings to the oracle form. Unknown spellings
// pass through upper-cased so the caller can name them.
func normalizeVerdict(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "":
		return ""
	case string(oracle.Confirmed):
		return string(oracle.Confirmed)
	case string(oracle.NotConfirmed), "REFUSED":
		return string(oracle.NotConfirmed)
	case string(oracle.Inconclusive):
		return string(oracle.Inconclusive)
	default:
		return strings.ToUpper(strings.TrimSpace(v))
	}
}

func skipReason(reason, rule string) string {
	if rule = strings.TrimSpace(rule); rule != "" {
		return reason + " (rule: " + rule + ")"
	}
	return reason
}

// pathFromURL extracts the bare path negtest requires from
// an accessed-exchange URL. Host is dropped (the generated
// suite reads its base URL from the environment); a query
// string or fragment is a skip, never a silent drop.
func pathFromURL(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "missing path: the accessed exchange URL is required and is never guessed"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Sprintf("unparseable accessed URL %q: %v", raw, err)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Sprintf(
			"accessed URL %q carries a query string: it is never silently dropped (supply URLTemplate explicitly if the query is not load-bearing)", raw)
	}
	if u.Fragment != "" {
		return "", fmt.Sprintf(
			"accessed URL %q carries a fragment: it is never silently dropped (supply URLTemplate explicitly)", raw)
	}
	path := u.EscapedPath()
	if path == "" {
		return "", fmt.Sprintf(
			"accessed URL %q has no path: the path is never guessed", raw)
	}
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Sprintf(
			"accessed URL %q is not an absolute path: the path is never guessed", raw)
	}
	return path, ""
}

// findingKey is the deterministic sort key for converted
// findings, mirroring negtest's own case ordering.
func findingKey(f negtest.Finding) string {
	return strings.Join([]string{
		strings.ToUpper(f.Method), f.URLTemplate, f.ObjectID,
		f.Owner, f.Attacker, f.ID, f.RequestBody,
	}, "\x00")
}

// envSuffix mirrors negtest's identity-to-env-var fold
// (upper case, non-alphanumerics become underscores) so
// token-env collisions are caught per finding.
func envSuffix(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
