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
//     regression tests for every other finding. The same
//     holds across findings: a canary env squatting on
//     another finding's token env, and findings beyond
//     negtest's 500-case suite cap, are per-finding skips.
//   - A record that contradicts itself never converts: a
//     CONFIRMED verdict beside a known refusal/downgrade
//     rule (shared_baseline in any spelling included), an
//     accessed exchange not made as the attacker, two
//     different accessed exchanges, or a reproduction of a
//     different request. Ambiguity is a skip, never
//     last-wins.
//   - Skip reasons are safe to log: they never quote the
//     accessed URL (query, fragment, userinfo and matrix
//     parameters are where credentials ride), a free-text
//     rule, or an oversized descriptor value.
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
//	                                 it is unambiguous, made
//	                                 as the owner, for the
//	                                 same path, and its
//	                                 method equals the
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
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Bounds mirroring negtest's descriptor limits, checked
// in the adapter so an oversized value is skipped with a
// bounded generic reason instead of a trial-validation
// error quoting the whole value into logs (wave13C).
const (
	maxSuiteCases   = 500 // negtest's suite cap
	maxTemplateLen  = 512
	maxBodyLen      = 8192
	maxIdentityLen  = 64
	maxIDLen        = 64
	maxObjectIDLen  = 128
	maxCanaryEnvLen = 128
	maxContentType  = 255
	maxMethodLen    = 32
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

	// invalid is a pack-level inconsistency found by
	// FromContract (ambiguous or misattributed exchanges).
	// Convert skips the finding with this reason. It is
	// unexported: a caller who wants to override a pack's
	// exchanges builds a PackFinding directly instead of
	// editing the mapped one back into convertibility.
	invalid string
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
// Convert then skips with a reason, and a pack whose
// exchanges are ambiguous or misattributed yields a
// finding Convert skips as inconsistent (wave13C: the
// exchanges are the provenance of the proof, so two
// different accessed exchanges must not resolve
// last-wins, and an accessed exchange not made as the
// attacker proves no cross-identity hole).
func FromContract(pack proofcontract.Pack) PackFinding {
	f := PackFinding{
		Title:    pack.Finding.Title,
		Rule:     pack.Oracle.Rule,
		Owner:    pack.Identities.Owner,
		Attacker: pack.Identities.AccessedAs,
	}
	// Verdict spellings are read as Convert reads them
	// (case/space-insensitive), so a case-variant
	// "Confirmed" pack still gets the reproduction gate
	// instead of a false "not reportable" skip.
	switch strings.ToLower(strings.TrimSpace(pack.Oracle.Verdict)) {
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
	if normalizeRule(pack.Oracle.Rule) == oracle.RuleSharedBaseline {
		f.SharedDowngraded = true
	}

	var accessed, baselines, reproductions []proofcontract.Exchange
	for _, ex := range pack.Exchanges {
		switch strings.ToLower(strings.TrimSpace(ex.Role)) {
		case proofcontract.RoleAccessed:
			accessed = append(accessed, ex)
		case proofcontract.RoleOwnerBaseline:
			baselines = append(baselines, ex)
		case proofcontract.RoleReproduction:
			reproductions = append(reproductions, ex)
		}
	}

	// The accessed exchange is the request the suite will
	// pin. Identical duplicates are one exchange recorded
	// twice; different ones are ambiguous provenance.
	// Status counts (lane M 2026-12-25): two accessed
	// records of one request answering 200 and 403 do
	// not agree on what the cross-identity leg proved,
	// and collapsing them pinned the hole on whichever
	// record the reader happened to believe.
	distinctAccessed := distinctExchanges(accessed, true)
	if len(distinctAccessed) > 1 {
		f.invalid = "ambiguous pack: multiple different accessed exchanges, so which request proved the finding is never guessed"
		return f
	}
	if len(distinctAccessed) == 1 {
		ex := distinctAccessed[0]
		if ex.Status == 0 || (ex.Status >= 300 && ex.Status < 400) || ex.Status >= 500 {
			// Implausible proof status (review
			// 2026-12-27): redirect/5xx/unrecorded
			// cannot pin a confirmed regression test.
			f.invalid = "inconsistent pack: the accessed exchange status is a redirect, server error or unrecorded, so it cannot pin a confirmed finding"
			return f
		}
		f.Method = ex.Method
		f.URL = ex.URL
		if strings.TrimSpace(ex.Identity) != strings.TrimSpace(pack.Identities.AccessedAs) {
			f.invalid = "inconsistent pack: the accessed exchange was not made as the attacker (accessed-as) identity, so it proves no cross-identity hole"
			return f
		}
		if len(reproductions) == 0 {
			// The counters alone are not a reproduction
			// (lane M 2026-12-25): a pack claiming
			// runs>=2/second-confirmed with no
			// reproduction exchange converted on the
			// strength of two integers. The contract
			// requires the exchange; conversion must
			// not be weaker than the pack bar.
			f.invalid = "inconsistent pack: no reproduction exchange is recorded, so the second confirmed run the counters claim is not in evidence"
			return f
		}
		if len(distinctExchanges(reproductions, true)) > 1 {
			f.invalid = "ambiguous pack: multiple different reproduction exchanges, so which run reproduced the finding is never guessed"
			return f
		}
		// A reproduction of a different request does not
		// reproduce this finding, whatever the
		// reproduction counters claim.
		for _, rep := range reproductions {
			if strings.TrimSpace(rep.Identity) != strings.TrimSpace(pack.Identities.AccessedAs) ||
				!strings.EqualFold(strings.TrimSpace(rep.Method), strings.TrimSpace(ex.Method)) ||
				strings.TrimSpace(rep.URL) != strings.TrimSpace(ex.URL) {
				f.invalid = "inconsistent pack: the reproduction exchange is a different request from the accessed exchange, so the finding was not reproduced"
				return f
			}
			// Same request, different outcome is not a
			// reproduction either (review 2026-12-26):
			// an accessed 200 beside a reproduction 403
			// converted on the counters' claim alone,
			// though the second run was refused.
			if ex.RequestSHA256 != "" && rep.RequestSHA256 != "" &&
				ex.RequestSHA256 != rep.RequestSHA256 {
				f.invalid = "inconsistent pack: the reproduction request hash differs from the accessed request hash, so a different request was reproduced"
				return f
			}
			if rep.Status != ex.Status {
				f.invalid = "inconsistent pack: the reproduction exchange answered a different status than the accessed exchange, so the finding was not reproduced"
				return f
			}
		}
	}

	// The baseline status only describes the owner positive
	// control when the baseline is unambiguous, was made
	// as the owner, fetched the same path, and used the
	// same method; a GET fetch baseline must not set the
	// expected DELETE status, and another object's status
	// must not be borrowed either. Baseline ambiguity
	// drops the status, not the finding.
	if distinct := distinctExchanges(baselines, true); len(distinct) == 1 && f.Method != "" {
		baseline := distinct[0]
		accessedPath, accessedReason := pathFromURL(f.URL)
		baselinePath, baselineReason := pathFromURL(baseline.URL)
		if strings.TrimSpace(baseline.Identity) == strings.TrimSpace(pack.Identities.Owner) &&
			strings.EqualFold(strings.TrimSpace(baseline.Method), strings.TrimSpace(f.Method)) &&
			accessedReason == "" && baselineReason == "" && accessedPath == baselinePath &&
			sameOriginURLs(baseline.URL, f.URL) {
			// Origin binds too (lane M 2026-12-25): the
			// same path on a different host is a
			// different service, and its status (say a
			// 201 from a create endpoint elsewhere)
			// must not become this finding's owner
			// positive-control expectation.
			f.OwnerStatus = baseline.Status
		}
	}
	return f
}

// distinctExchanges collapses exchanges that agree on the
// fields the adapter reads. Status counts only for
// baselines, whose whole contribution is their status;
// hashes and redaction flags are provenance the adapter
// does not read and do not create ambiguity here.
func distinctExchanges(exchanges []proofcontract.Exchange, statusMatters bool) []proofcontract.Exchange {
	var out []proofcontract.Exchange
	seen := map[string]bool{}
	for _, ex := range exchanges {
		key := strings.Join([]string{
			strings.TrimSpace(ex.Identity),
			strings.ToUpper(strings.TrimSpace(ex.Method)),
			strings.TrimSpace(ex.URL),
		}, "\x00")
		if statusMatters {
			key += "\x00" + strconv.Itoa(ex.Status)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, ex)
		}
	}
	return out
}

// sameOriginURLs reports whether two exchange URLs
// name the same origin. Two bare paths share the
// (unknown) origin; a bare path beside an absolute URL
// does not — the host is unrecorded on one side, so
// sameness is never guessed. Default ports normalise.
func sameOriginURLs(a, b string) bool {
	origin := func(raw string) (string, bool) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return "", false
		}
		if u.Scheme == "" && u.Host == "" {
			return "", true // bare path
		}
		scheme := strings.ToLower(u.Scheme)
		port := u.Port()
		if (scheme == "https" && port == "443") ||
			(scheme == "http" && port == "80") {
			port = ""
		}
		return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port, true
	}
	oa, okA := origin(a)
	ob, okB := origin(b)
	return okA && okB && oa == ob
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
			Index: i, ID: strings.TrimSpace(in.ID), Title: in.Title,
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

	// Every candidate's token envs, so a canary env
	// squatting on another finding's token env is caught
	// here as a per-finding skip. Trial-generating one
	// finding cannot see it, and negtest.Generate would
	// otherwise reject the whole suite for it (wave13C).
	tokenEnvs := map[string]bool{}
	for _, c := range candidates {
		tokenEnvs["BOLA_NEGTEST_TOKEN_"+envSuffix(c.finding.Owner)] = true
		tokenEnvs["BOLA_NEGTEST_TOKEN_"+envSuffix(c.finding.Attacker)] = true
	}

	var findings []negtest.Finding
	seenCase := map[string]bool{}
	seenID := map[string]bool{}
	envIdentity := map[string]string{}
	for _, c := range candidates {
		f := c.finding
		// The request body is part of case identity
		// (review 2026-12-26): two GraphQL operations
		// on POST /graphql differing only in body are
		// distinct proven findings negtest accepts
		// (lane G), not duplicates. Status sets and
		// canary env stay out: those are operator
		// expectations for the same hole, and two
		// records of it resolve to one deterministic
		// kept copy (wave13C).
		caseKey := strings.Join([]string{
			strings.ToUpper(f.Method), f.URLTemplate, f.ObjectID,
			f.Owner, f.Attacker, f.RequestBody,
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
		// A canary env equal to a token env would make
		// the suite compare bodies against a bearer token
		// instead of the planted marker. Sharing one
		// canary env across cases stays allowed.
		if f.CanaryEnv != "" && tokenEnvs[f.CanaryEnv] {
			skip(c.index, c.input, fmt.Sprintf(
				"canary env var %q is also an identity token env var in this batch: the canary check would read a token, not the marker",
				f.CanaryEnv))
			continue
		}
		// negtest caps a suite at 500 cases; excess
		// findings (in deterministic order) are skipped
		// with a reason instead of failing Generate whole.
		if len(findings) >= maxSuiteCases {
			skip(c.index, c.input, fmt.Sprintf(
				"over the %d-case suite limit: split the batch so every converted finding is pinned",
				maxSuiteCases))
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
		// Quote the verdict only in plain enum shape; a
		// free-text verdict is withheld, never echoed
		// into a log-bound reason verbatim (wave13C).
		if plainEnumShape(strings.TrimSpace(in.Verdict)) {
			return negtest.Finding{}, fmt.Sprintf(
				"unknown verdict %q: only CONFIRMED reportable findings convert", strings.TrimSpace(in.Verdict))
		}
		return negtest.Finding{},
			"unknown verdict [withheld: not a plain verdict name]: only CONFIRMED reportable findings convert"
	}
	rule := normalizeRule(in.Rule)
	if in.SharedDowngraded || rule == oracle.RuleSharedBaseline {
		return negtest.Finding{}, skipReason(
			"shared-downgraded: the canary also appeared in the accessed-as baseline, so shared-by-design access was not ruled out",
			in.Rule)
	}
	// A known refusal/downgrade rule beside CONFIRMED is
	// a contradictory record, not a proven hole: the rule
	// says access was refused, shared, reflected or
	// otherwise unproven, whatever the verdict claims.
	if proofcontract.IsNonConfirmingRule(rule) {
		return negtest.Finding{}, skipReason(
			"inconsistent record: verdict CONFIRMED beside a refusal/downgrade rule, so the finding was not proven",
			in.Rule)
	}
	if !in.Reportable {
		return negtest.Finding{}, skipReason(
			"CONFIRMED but not reportable: no second clean reproduction, so the finding is not proven to the pack bar",
			in.Rule)
	}
	if in.invalid != "" {
		return negtest.Finding{}, in.invalid
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		return negtest.Finding{}, "missing method: the accessed exchange method is required and is never guessed"
	}
	if len(method) > maxMethodLen {
		return negtest.Finding{}, fmt.Sprintf(
			"method is %d bytes, over the %d-byte limit", len(method), maxMethodLen)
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
		// The label is not quoted: at this point it has
		// not passed any identity-shape check, and a
		// crafted label must not reach a log-bound reason.
		return negtest.Finding{},
			"owner and attacker are the same identity: a cross-identity check needs two distinct identities"
	}
	if len(owner) > maxIdentityLen || len(attacker) > maxIdentityLen {
		return negtest.Finding{}, fmt.Sprintf(
			"identity label is over the %d-byte limit", maxIdentityLen)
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

	// Oversized fields skip with a bounded generic reason
	// here, rather than a trial-validation error quoting
	// the whole value (wave13C).
	id := strings.TrimSpace(in.ID)
	canaryEnv := strings.TrimSpace(in.CanaryEnv)
	contentType := strings.ToLower(strings.TrimSpace(in.ContentType))
	for _, bound := range []struct {
		what string
		n    int
		max  int
	}{
		{"finding id", len(id), maxIDLen},
		{"url template", len(template), maxTemplateLen},
		{"object id", len(objectID), maxObjectIDLen},
		{"canary env var", len(canaryEnv), maxCanaryEnvLen},
		{"content type", len(contentType), maxContentType},
		{"request body", len(in.RequestBody), maxBodyLen},
	} {
		if bound.n > bound.max {
			return negtest.Finding{}, fmt.Sprintf(
				"%s is %d bytes, over the %d-byte limit", bound.what, bound.n, bound.max)
		}
	}
	// A credential matrix parameter (;jsessionid=...) is
	// a session riding in the path; pinning the concrete
	// path would embed it in every artefact. The query
	// string is already refused for the same reason.
	if name := matrixCredentialParam(template); name != "" {
		return negtest.Finding{}, fmt.Sprintf(
			"url template carries credential matrix parameter %q: credentials are never embedded in the generated suite (supply a clean URLTemplate)",
			name)
	}
	// A supplied template generalises the proven request;
	// it must not replace it (lane M 2026-12-25: with
	// the accessed URL present, URLTemplate pointing at
	// an unrelated, properly-authorized endpoint
	// converted cleanly — the generated suite then
	// passed in CI while the proven hole stayed open,
	// the exact vacuous pass negtest exists to prevent).
	// When both are present the substituted template
	// must be the accessed path; an operator pinning a
	// genuinely different request clears URL and stands
	// behind the template as a direct finding.
	if strings.TrimSpace(in.URL) != "" && strings.TrimSpace(in.URLTemplate) != "" {
		accessedPath, reason := accessedPathForBinding(in.URL)
		if reason != "" {
			return negtest.Finding{}, reason
		}
		if strings.Replace(template, "{id}", objectID, 1) != accessedPath {
			return negtest.Finding{},
				"url template does not generalise the accessed path: the substituted template must equal the proven request path, or the suite would pin a different request than the finding proved"
		}
	}

	f := negtest.Finding{
		ID:                      id,
		Method:                  method,
		URLTemplate:             template,
		ObjectID:                objectID,
		Owner:                   owner,
		Attacker:                attacker,
		CanaryEnv:               canaryEnv,
		EnforcedStatuses:        canonicalStatuses(in.EnforcedStatuses),
		UnauthenticatedStatuses: canonicalStatuses(in.UnauthenticatedStatuses),
		RequestBody:             in.RequestBody,
		ContentType:             contentType,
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
		return negtest.Finding{}, "negtest validation: " +
			withholdQuotedValues(err.Error())
	}
	return f, ""
}

// withholdQuotedValues replaces every double-quoted
// span in a negtest validation error with [withheld]
// (2026-12-29): negtest's validators quote the
// offending descriptor value (%q), so a generic secret
// riding in a template or identity label reached the
// log-bound skip reason verbatim. The diagnostic shape
// (which field, which rule) survives; the value does
// not. Escaped quotes inside a span do not end it.
func withholdQuotedValues(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			b.WriteByte(s[i])
			continue
		}
		b.WriteString(`"[withheld]"`)
		i++
		for i < len(s) && s[i] != '"' {
			if s[i] == '\\' {
				i++
			}
			i++
		}
	}
	return b.String()
}

// normalizeVerdict folds the oracle and proofcontract
// verdict spellings to the oracle form. Unknown spellings
// pass through upper-cased so the caller can name them.
func normalizeVerdict(v string) string {
	if len(strings.TrimSpace(v)) > 32 {
		return "\x00unknown"
	}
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

// normalizeRule folds rule spellings the way verdict
// spellings are folded (case, surrounding space, hyphen
// or space separators), so "Shared-Baseline" cannot slip
// a shared downgrade past the exact oracle spelling.
// It delegates to proofcontract.NormalizeRuleName — the
// single shared copy (lane M 2026-12-25: this package's
// hand copy had drifted again, missing the format-char/
// fullwidth/lookalike folding, so a disguised
// shared_baseline converted here while the contract
// rejected it) — after the same punctuation fold
// bolataxonomy and negtest apply (review 2026-12-26:
// NormalizeRuleName alone folds only - . space tab, so
// "shared/baseline" and "access+refused" converted here
// while both sibling surfaces refused them, and the
// trial negtest.Generate could not catch it because the
// converted finding does not carry the rule).
func normalizeRule(rule string) string {
	sep := proofcontract.NormalizeRuleName(foldRuleDisguise(rule))
	dropped := proofcontract.NormalizeRuleName(
		foldRuleDisguiseDroppingInvisible(rule))
	if dropped == sep {
		return sep
	}
	known := func(name string) bool {
		return proofcontract.IsConfirmingRule(name) ||
			proofcontract.IsNonConfirmingRule(name)
	}
	if proofcontract.IsNonConfirmingRule(dropped) &&
		!proofcontract.IsNonConfirmingRule(sep) {
		return dropped
	}
	if known(sep) {
		return sep
	}
	if known(dropped) {
		return dropped
	}
	return sep
}

// foldRuleDisguise canonicalises separator spellings of
// an oracle rule name before normalizeRule: every rune
// that is not a letter or digit becomes a plain
// separator, so punctuation, Unicode spaces/dashes and
// zero-width / bidi format characters between the words
// cannot disguise a known name. Combining marks are
// dropped and enclosed letters pass through, so
// proofcontract's own folding of those spellings still
// applies; free-text prose keeps its extra words and
// binds nothing. Mirrors negtest/bolataxonomy.
func foldRuleDisguise(rule string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		if isInvisibleRune(r) {
			return ' '
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) ||
			isEnclosedLetter(r) {
			return r
		}
		return ' '
	}, rule)
}

// isInvisibleRune reports whether r renders as nothing:
// format characters (zero-width space/joiner, soft hyphen,
// bidi controls, BOM, tag characters) and the invisible
// specials.
func isInvisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		(r >= '\ufff0' && r <= '\ufff8') || r == '\u180e' ||
		// Blank fillers render with no glyph but are
		// letters/symbols by category, not Cf: Hangul
		// fillers and the braille blank (review
		// 2026-12-28 second pass).
		r == '\u115f' || r == '\u1160' || r == '\u3164' ||
		r == '\uffa0' || r == '\u2800'
}

// foldRuleDisguiseDroppingInvisible is foldRuleDisguise
// with invisible runes dropped instead of separator-folded:
// the other reading of a disguised name. Between words an
// invisible rune stands where a separator belongs
// ("shared\u200bbaseline"); inside a word it stands for
// nothing ("acce\u200bss_refused" reads access_refused).
// Separator-folding alone split the second spelling into
// an unknown name, converting a downgraded pack (review
// 2026-12-28). Visible punctuation still folds to a
// separator in both readings, so free-text prose binds
// nothing. Mirrors negtest/bolataxonomy.
func foldRuleDisguiseDroppingInvisible(rule string) string {
	return strings.Map(func(r rune) rune {
		if isInvisibleRune(r) {
			return -1
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) ||
			isEnclosedLetter(r) {
			return r
		}
		return ' '
	}, rule)
}

// isEnclosedLetter reports whether r is an enclosed or
// decorated letter spelling proofcontract folds to the
// ASCII letter it displays (circled, parenthesised,
// squared, regional-indicator forms).
func isEnclosedLetter(r rune) bool {
	switch {
	case r >= '\u249c' && r <= '\u24e9':
		return true
	case r >= '\U0001f130' && r <= '\U0001f189':
		return true
	case r >= '\U0001f1e6' && r <= '\U0001f1ff':
		return true
	}
	return false
}

// skipReason names the rule only when it is a known rule
// name (proofcontract's shared confirming/non-confirming
// sets, which include shared_baseline): a rule is free
// text in a crafted pack, and a reason is log-bound, so
// an unknown rule (newline injection, a pasted token) is
// withheld rather than echoed (wave13C).
func skipReason(reason, rule string) string {
	normalized := normalizeRule(rule)
	switch {
	case normalized == "":
		return reason
	case proofcontract.IsConfirmingRule(normalized) ||
		proofcontract.IsNonConfirmingRule(normalized):
		return reason + " (rule: " + normalized + ")"
	default:
		return reason + " (rule: [withheld: not a known rule name])"
	}
}

// plainEnumShape reports whether v is a short plain enum
// name safe to quote in a skip reason.
func plainEnumShape(v string) bool {
	if v == "" || len(v) > 32 {
		return false
	}
	for i := 0; i < len(v); i++ {
		ch := v[i]
		switch {
		case ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z':
		case i > 0 && (ch >= '0' && ch <= '9' || ch == '_' || ch == '-'):
		default:
			return false
		}
	}
	return true
}

// canonicalStatuses copies a status set into sorted,
// de-duplicated form (nil when empty), so spelling
// variants of one finding convert identically and the
// input slice is never mutated or aliased.
func canonicalStatuses(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	out := append([]int(nil), in...)
	sort.Ints(out)
	kept := out[:1]
	for _, status := range out[1:] {
		if status != kept[len(kept)-1] {
			kept = append(kept, status)
		}
	}
	return kept
}

// matrixCredentialParam returns the normalised name of
// the first credential-bearing matrix parameter
// (;jsessionid=...) in a path template, or "". Names
// mirror proofcontract's credential query/fragment
// names; a redacted or empty value is not a leak.
func matrixCredentialParam(template string) string {
	for _, seg := range strings.Split(template, "/") {
		_, params, found := strings.Cut(seg, ";")
		if !found {
			continue
		}
		for _, pair := range strings.Split(pctDecode(params), ";") {
			name, value, _ := strings.Cut(pair, "=")
			name = normalizeParamName(name)
			if !isCredentialName(name) {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(pctDecode(value))) {
			case "", "redacted", "<redacted>", "[redacted]", "***":
				continue
			}
			return name
		}
	}
	return ""
}

func normalizeParamName(name string) string {
	name = strings.ToLower(pctDecode(strings.ReplaceAll(name, "+", " ")))
	return strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(name)
}

func isCredentialName(name string) bool {
	switch name {
	case "token", "password", "passwd", "pwd", "secret",
		"session", "session_id", "sessionid", "sid",
		"phpsessid", "jsessionid", "auth", "authorization",
		"cookie", "credential", "credentials", "signature",
		"apikey", "x_amz_signature", "x_amz_credential",
		// Framework session cookies and bearer labels
		// (2026-12-29 second pass).
		"connect_sid", "asp_net_sessionid", "bearer", "jwt",
		// One-time-code / CSRF carriers
		// (2026-12-29 third pass).
		"otp", "totp", "passcode", "passphrase",
		"csrf", "xsrf", "mfa":
		return true
	}
	return strings.HasSuffix(name, "_token") ||
		strings.HasSuffix(name, "_key") ||
		strings.HasSuffix(name, "_secret") ||
		strings.HasSuffix(name, "_password") ||
		strings.HasSuffix(name, "_session") ||
		strings.HasSuffix(name, "_sessionid")
}

// pctDecode decodes well-formed %XX escapes and leaves
// anything else untouched; it exists so an encoded
// parameter name (%6asessionid) is recognised.
func pctDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexDigit(s[i+1]); ok1 {
				if lo, ok2 := hexDigit(s[i+2]); ok2 {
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

func hexDigit(ch byte) (byte, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return ch - '0', true
	case ch >= 'a' && ch <= 'f':
		return ch - 'a' + 10, true
	case ch >= 'A' && ch <= 'F':
		return ch - 'A' + 10, true
	}
	return 0, false
}

// pathFromURL extracts the bare path negtest requires from
// an accessed-exchange URL. Host is dropped (the generated
// suite reads its base URL from the environment); a query
// string or fragment is a skip, never a silent drop. Only
// an http/https URL or a bare absolute path converts: a
// file/ftp/ws URL, a scheme-relative or opaque form,
// userinfo, and literal whitespace/backslash are
// ambiguous records, not HTTP paths (wave13C). Reasons
// never quote the URL — its query, fragment and userinfo
// are where credentials ride, and even url.Parse errors
// embed the raw string.
func pathFromURL(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "missing path: the accessed exchange URL is required and is never guessed"
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] == 0x7f || raw[i] == '\\' {
			return "", "accessed URL contains whitespace, a control character or a backslash: it is not a well-formed HTTP URL and is never reinterpreted"
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "unparseable accessed URL: the path is never guessed"
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", "accessed URL carries a query string: it is never silently dropped (supply URLTemplate explicitly if the query is not load-bearing)"
	}
	if u.Fragment != "" || u.RawFragment != "" || strings.Contains(raw, "#") {
		return "", "accessed URL carries a fragment: it is never silently dropped (supply URLTemplate explicitly)"
	}
	if u.User != nil {
		return "", "accessed URL carries userinfo/credentials: credentials are never silently dropped or embedded"
	}
	switch {
	case u.Scheme != "":
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", "accessed URL scheme is not http or https: only an HTTP(S) accessed exchange or a bare absolute path converts"
		}
		if u.Opaque != "" {
			return "", "accessed URL is in opaque form with no host/path structure: the path is never guessed"
		}
		if u.Host == "" {
			return "", "accessed URL has a scheme but no host: the target is ambiguous and is never guessed"
		}
	case u.Host != "" || u.Opaque != "":
		return "", "accessed URL is scheme-relative or opaque: the scheme is never guessed (supply an http/https URL or a bare absolute path)"
	}
	path := u.EscapedPath()
	if path == "" {
		return "", "accessed URL has no path: the path is never guessed"
	}
	if !strings.HasPrefix(path, "/") {
		return "", "accessed URL is not an absolute path: the path is never guessed"
	}
	return path, ""
}

// accessedPathForBinding extracts just the escaped path
// of the accessed URL for the template binding check.
// Unlike pathFromURL it tolerates a query/fragment:
// supplying a template is the documented way to state
// the query is not load-bearing, but the path must
// still be the proven one. Every other pathFromURL
// shape check still applies (review 2026-12-28: binding
// tolerated a file/ftp scheme, a scheme-relative host
// and userinfo credentials, so supplying a template
// bypassed the wave13C accessed-URL checks entirely).
// Reasons never quote the URL.
func accessedPathForBinding(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] == 0x7f || raw[i] == '\\' {
			return "", "accessed URL contains whitespace, a control character or a backslash: the template cannot be bound to it"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "", "unparseable accessed URL: the template cannot be bound to it"
	}
	if u.User != nil {
		return "", "accessed URL carries userinfo/credentials: the template cannot be bound to it"
	}
	switch {
	case u.Scheme != "":
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", "accessed URL scheme is not http or https: the template cannot be bound to it"
		}
		if u.Host == "" {
			return "", "accessed URL has a scheme but no host: the template cannot be bound to it"
		}
	case u.Host != "":
		return "", "accessed URL is scheme-relative: the template cannot be bound to it"
	}
	path := u.EscapedPath()
	if path == "" || !strings.HasPrefix(path, "/") {
		return "", "accessed URL has no absolute path: the template cannot be bound to it"
	}
	return path, ""
}

// findingKey is the total deterministic sort key for
// converted findings. It covers every suite-affecting
// field, so which copy of a duplicate case is kept never
// depends on input order (wave13C: the old key omitted
// owner statuses, status sets, canary env and content
// type, and the unstable sort kept whichever came
// first). Candidate fields have all passed negtest
// validation, so none contains the NUL separator.
func findingKey(f negtest.Finding) string {
	return strings.Join([]string{
		strings.ToUpper(f.Method), f.URLTemplate, f.ObjectID,
		f.Owner, f.Attacker, f.ID, f.CanaryEnv, f.ContentType,
		f.RequestBody,
		statusKey(f.EnforcedStatuses),
		statusKey(f.UnauthenticatedStatuses),
		statusKey(f.OwnerStatuses),
	}, "\x00")
}

func statusKey(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, status := range statuses {
		parts[i] = strconv.Itoa(status)
	}
	return strings.Join(parts, ",")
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
