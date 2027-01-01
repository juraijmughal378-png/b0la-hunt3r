// Package clientreport aggregates evidence packs
// (proofcontract.Pack JSON, as written by replay /
// verify-write / verify-action) and optionally an
// authorization-matrix result (matrixreport.Row JSON,
// as written by authz-matrix --json-out) into one
// client-grade report, Markdown or standalone HTML.
//
// Commercial bar, stated on the face of the report:
// only CONFIRMED packs that pass the proof contract
// are findings. Non-confirmed packs, matrix candidates
// and inconclusive rows are triage, never counted.
// Matrix reportable rows are NOT added to the finding
// count — a row and a pack may describe the same issue,
// and a row without a pack has no replayable proof in
// this report; any gap is flagged, not papered over.
//
// Redaction discipline: proof is hash-only. Every
// operator-supplied string is scrubbed before emission
// (canary markers, bearer/JWT/labelled-secret values,
// email addresses), and URLs are rendered through
// models.RedactURL (query, fragment and userinfo
// dropped, token-shaped path segments folded), so a
// hand-edited pack cannot smuggle a raw marker, token
// or private value into a client deliverable.
//
// Pack integrity/authenticity (2026-12-24): this
// package receives packs in memory, never pack
// directories, so it cannot see a manifest.json or a
// signature file and must not imply it checked either.
// Callers that did check (e.g. packverify.VerifyDir on
// the pack directory) may pass the outcome per pack via
// Input.PackIntegrity; it is rendered verbatim as a
// caller-supplied fact. When nothing is supplied the
// report says so. There is deliberately no
// "signature verified" state: no key reaches this
// package, so pack authenticity is never claimed — a
// verified manifest proves hash-chain integrity of the
// pack files, not who produced them, and a present
// signature file is labelled present-but-not-verified.
// Pack generated_at / run_timestamps are surfaced as
// what they are: timestamps recorded inside an unsigned
// pack, i.e. the generating tool's attestation.
//
// Pure and offline: deterministic for the same inputs
// (no wall clock — the report date is operator-supplied
// or omitted), no network I/O, inputs never mutated.
package clientreport

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Input is everything one client report aggregates.
type Input struct {
	Title  string // default "Access-control security assessment"
	Client string // optional; omitted when empty
	Date   string // optional operator-supplied date, verbatim (scrubbed)
	// Owner/AccessedAs label the matrix run; derived
	// from the first pack when empty.
	Owner      string
	AccessedAs string
	Packs      []proofcontract.Pack
	// PackIntegrity, when non-nil, is parallel to Packs:
	// the caller's manifest/signature check outcome for
	// each pack (see PackIntegrity). Nil (the CLI today)
	// renders every pack as "status not supplied".
	PackIntegrity []PackIntegrity
	Matrix        []matrixreport.Row
	MLRanking     *MLRankingSummary // optional; synthetic-labelled ranking summary
	// IncludeTaxonomy opts in to the finding-taxonomy
	// section (Markdown and HTML): confirmed findings
	// grouped by the shape of the broken check. Off by
	// default so existing reports are unchanged.
	// Descriptors are completed only from what each pack
	// proves (see CompleteTaxonomyDescriptor);
	// identifier location and shared-by-design are never
	// guessed, so a horizontal finding with no location
	// in its pack renders unclassified with the reason
	// shown rather than forced into a family. Callers
	// who ran the test and know the shape can render
	// RenderTaxonomySection/HTML directly with full
	// descriptors, or classify with the taxonomy CLI.
	IncludeTaxonomy bool
	// Coverage, when non-nil, renders the permutation
	// coverage section (tested vs untested, CLI 200
	// accounting). Nil renders no section.
	Coverage *CoverageSummary
	// CoverageDiff, when non-nil, renders the
	// baseline-vs-current coverage change section
	// (perm-diff CLI 201 accounting). Nil renders no
	// section.
	CoverageDiff *CoverageDiffSummary
	// CoverageTrend renders perm-trend CLI 202 section.
	CoverageTrend *CoverageTrendSummary
	// Telemetry renders telemetry-bola CLI 203 section.
	Telemetry *TelemetrySummary
	// FPTriage renders fp-triage CLI 204 section.
	FPTriage *FPTriageSummary
	// NormAudit renders norm-audit CLI 205 section.
	NormAudit *NormAuditSummary
	// MutationAudit renders mutation-audit CLI 206 section.
	MutationAudit *MutationAuditSummary
}

// ManifestStatus is what the caller established about
// a pack directory's manifest.json (packverify). The
// zero value means the caller supplied nothing, which
// is rendered as exactly that — never as verified.
type ManifestStatus string

const (
	ManifestNotSupplied ManifestStatus = ""
	// ManifestAbsent: no manifest.json beside the pack.
	ManifestAbsent ManifestStatus = "absent"
	// ManifestVerified: caller verified the hash-chain
	// manifest (integrity of the files, not authenticity
	// of the producer — the manifest is unsigned).
	ManifestVerified ManifestStatus = "verified"
	// ManifestInvalid: a manifest was present and failed
	// verification; pack contents are untrusted.
	ManifestInvalid ManifestStatus = "invalid"
	// ManifestConflicting is set only by Build, when
	// duplicate copies of one pack disagreed. Callers
	// may not supply it.
	ManifestConflicting ManifestStatus = "conflicting"
)

// SignatureStatus is what the caller established about
// a signature file beside the pack. There is no
// "verified" value by design: this package holds no
// key, so it cannot verify a signature and never
// claims pack authenticity.
type SignatureStatus string

const (
	SignatureNotSupplied SignatureStatus = ""
	// SignatureAbsent: no signature file beside the pack.
	SignatureAbsent SignatureStatus = "absent"
	// SignaturePresentUnverified: a signature file exists
	// but was not verified against any key.
	SignaturePresentUnverified SignatureStatus = "present_unverified"
	// SignatureConflicting is set only by Build (see
	// ManifestConflicting). Callers may not supply it.
	SignatureConflicting SignatureStatus = "conflicting"
)

// PackIntegrity is the caller-supplied integrity
// labelling for one pack. It is a statement about what
// the caller checked, rendered as such; Build validates
// the enum values and refuses anything else rather than
// printing caller free text as an integrity claim.
type PackIntegrity struct {
	Manifest  ManifestStatus
	Signature SignatureStatus
}

func (pi PackIntegrity) validate() error {
	switch pi.Manifest {
	case ManifestNotSupplied, ManifestAbsent, ManifestVerified, ManifestInvalid:
	default:
		return fmt.Errorf("unknown manifest status %q", string(pi.Manifest))
	}
	switch pi.Signature {
	case SignatureNotSupplied, SignatureAbsent, SignaturePresentUnverified:
	default:
		return fmt.Errorf("unknown signature status %q", string(pi.Signature))
	}
	return nil
}

// mergeIntegrity folds a duplicate copy's labelling
// into the kept one: not-supplied yields to a supplied
// fact, equal facts stay, and two different supplied
// facts become conflicting — the report must not pick
// the more flattering copy.
func mergeIntegrity(a, b PackIntegrity) PackIntegrity {
	mergeManifest := func(x, y ManifestStatus) ManifestStatus {
		switch {
		case x == ManifestNotSupplied:
			return y
		case y == ManifestNotSupplied || x == y:
			return x
		default:
			return ManifestConflicting
		}
	}
	mergeSignature := func(x, y SignatureStatus) SignatureStatus {
		switch {
		case x == SignatureNotSupplied:
			return y
		case y == SignatureNotSupplied || x == y:
			return x
		default:
			return SignatureConflicting
		}
	}
	return PackIntegrity{
		Manifest:  mergeManifest(a.Manifest, b.Manifest),
		Signature: mergeSignature(a.Signature, b.Signature),
	}
}

// integrityLabel is the one honest sentence rendered
// per pack in both formats. It always ends by denying
// an authenticity claim: nothing in this package can
// establish who produced a pack.
func integrityLabel(pi PackIntegrity) string {
	var manifest string
	switch pi.Manifest {
	case ManifestAbsent:
		manifest = "no manifest.json supplied with the pack"
	case ManifestVerified:
		manifest = "manifest verified by the caller (hash-chain integrity of the pack files only; the manifest is unsigned)"
	case ManifestInvalid:
		manifest = "manifest supplied but FAILED verification — treat the pack contents as untrusted"
	case ManifestConflicting:
		manifest = "duplicate copies disagreed on manifest status"
	default: // not supplied, or a hand-built Report value
		manifest = "manifest status not supplied to this report"
	}
	var signature string
	switch pi.Signature {
	case SignatureAbsent:
		signature = "no signature file"
	case SignaturePresentUnverified:
		signature = "signature file present but NOT verified (no key supplied to this report)"
	case SignatureConflicting:
		signature = "duplicate copies disagreed on signature status"
	default:
		signature = "signature status not supplied to this report"
	}
	return "Pack integrity: " + manifest + "; " + signature +
		"; pack authenticity is not verified by this report."
}

// packTimingLabel surfaces the pack's own timestamps
// as the unsigned attestation they are.
func packTimingLabel(p proofcontract.Pack) string {
	generated := strings.TrimSpace(p.GeneratedAt)
	if generated == "" {
		generated = "not recorded in the pack"
	}
	label := "Pack generated_at (as recorded in the pack): " + generated
	if len(p.Reproduction.RunTimestamps) > 0 {
		label += "; per-run timestamps (as recorded in the pack): " +
			strings.Join(p.Reproduction.RunTimestamps, ", ")
	} else {
		label += "; per-run timestamps not recorded in the pack"
	}
	return label + ". Timestamps are the generating tool's attestation inside an unsigned pack, not independently verified."
}

// Finding is one confirmed, contract-valid pack,
// normalised for rendering.
type Finding struct {
	Pack  proofcontract.Pack
	Class string // derived: see deriveClass
	// Integrity is the merged caller-supplied labelling
	// for this finding's pack (zero = not supplied).
	Integrity PackIntegrity
}

// Report is the aggregated, validated result.
type Report struct {
	Title      string
	Client     string
	Date       string
	Owner      string
	AccessedAs string
	Findings   []Finding // confirmed only, severity-sorted
	Excluded   []proofcontract.Pack
	// ExcludedIntegrity is parallel to Excluded.
	ExcludedIntegrity []PackIntegrity
	Duplicates        int
	Matrix            []matrixreport.Row
	MLRanking         *MLRankingSummary
	// IncludeTaxonomy mirrors Input.IncludeTaxonomy:
	// when true, Markdown and HTML both carry the
	// finding-taxonomy section over Findings.
	IncludeTaxonomy bool
	Coverage        *CoverageSummary
	CoverageDiff    *CoverageDiffSummary
	CoverageTrend   *CoverageTrendSummary
	Telemetry       *TelemetrySummary
	FPTriage        *FPTriageSummary
	NormAudit       *NormAuditSummary
	MutationAudit   *MutationAuditSummary

	BySeverity map[string]int
	ByClass    map[string]int
	Hosts      []string
	Methods    []string
	WritesUsed bool

	// demoted carries hand-built Findings renderable()
	// moved to Triage, so the taxonomy section still
	// lists them as excluded rather than silently
	// dropping them (lane H 2026-12-25).
	demoted []Finding
}

var severityRank = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
}

var severityOrder = []string{"critical", "high", "medium", "low", "info"}

// Build validates and aggregates. A pack that fails the
// proof contract is an error (never silently dropped or
// shipped); a valid but non-confirmed pack is excluded
// from findings and listed as triage. Exact duplicate
// packs (same proof hash, title, identities and accessed
// request) are counted once.
func Build(in Input) (Report, error) {
	if len(in.Packs) == 0 && len(in.Matrix) == 0 {
		return Report{}, fmt.Errorf("client report needs at least one evidence pack or matrix row")
	}
	if in.PackIntegrity != nil && len(in.PackIntegrity) != len(in.Packs) {
		return Report{}, fmt.Errorf("pack integrity labelling has %d entries for %d packs; supply one per pack or none",
			len(in.PackIntegrity), len(in.Packs))
	}
	for i, pi := range in.PackIntegrity {
		if err := pi.validate(); err != nil {
			return Report{}, fmt.Errorf("evidence pack %d integrity labelling: %w", i+1, err)
		}
	}
	// Validate every summary as supplied, before the
	// scrubbing copy below (lane G 2027-01-01): scrub
	// can shorten an over-long raw line into validity,
	// which made Build accept what hand-built rendering
	// omitted, and copying first meant scrubbing an
	// unbounded summary before its size was ever
	// checked. The stored copies are re-validated after
	// scrubbing below, since scrub can also create
	// duplicates.
	if in.MLRanking != nil {
		if err := in.MLRanking.Validate(); err != nil {
			return Report{}, err
		}
	}
	for _, validate := range []func() error{
		in.Coverage.validate, in.CoverageDiff.validate,
		in.CoverageTrend.validate, in.Telemetry.validate,
		in.FPTriage.validate, in.NormAudit.validate,
		in.MutationAudit.validate,
	} {
		if err := validate(); err != nil {
			return Report{}, err
		}
	}
	// Scrub stored header/matrix fields, not only at
	// render time, so the Report value itself never
	// carries a raw secret to another consumer
	// (reviewer second pass, 2026-12-20).
	r := Report{
		Title:           scrub(strings.TrimSpace(in.Title)),
		Client:          scrub(strings.TrimSpace(in.Client)),
		Date:            scrub(strings.TrimSpace(in.Date)),
		Owner:           scrub(strings.TrimSpace(in.Owner)),
		AccessedAs:      scrub(strings.TrimSpace(in.AccessedAs)),
		Matrix:          sanitizeMatrix(in.Matrix),
		MLRanking:       copyMLRanking(in.MLRanking),
		Coverage:        copyCoverage(in.Coverage),
		CoverageDiff:    copyCoverageDiff(in.CoverageDiff),
		CoverageTrend:   copyCoverageTrend(in.CoverageTrend),
		Telemetry:       copyTelemetry(in.Telemetry),
		FPTriage:        copyFPTriage(in.FPTriage),
		NormAudit:       copyNormAudit(in.NormAudit),
		MutationAudit:   copyMutationAudit(in.MutationAudit),
		IncludeTaxonomy: in.IncludeTaxonomy,
		BySeverity:      map[string]int{},
		ByClass:         map[string]int{},
	}
	if r.Title == "" {
		r.Title = "Access-control security assessment"
	}
	if r.MLRanking != nil {
		if err := r.MLRanking.Validate(); err != nil {
			return Report{}, err
		}
	}
	if err := r.Coverage.validate(); err != nil {
		return Report{}, err
	}
	if err := r.CoverageDiff.validate(); err != nil {
		return Report{}, err
	}
	if err := r.CoverageTrend.validate(); err != nil {
		return Report{}, err
	}
	if err := r.Telemetry.validate(); err != nil {
		return Report{}, err
	}
	if err := r.FPTriage.validate(); err != nil {
		return Report{}, err
	}
	if err := r.NormAudit.validate(); err != nil {
		return Report{}, err
	}
	if err := r.MutationAudit.validate(); err != nil {
		return Report{}, err
	}
	hosts := map[string]bool{}
	methods := map[string]bool{}
	// duplicate key -> index in Findings, or -(index+1)
	// into Excluded for a non-confirmed pack.
	seen := map[string]int{}
	addScope := func(pack proofcontract.Pack) {
		for _, h := range pack.Safety.ScopeHosts {
			hosts[strings.ToLower(strings.TrimSpace(h))] = true
		}
		for _, m := range pack.Safety.Methods {
			methods[strings.ToUpper(strings.TrimSpace(m))] = true
		}
		if !pack.Safety.WritesExcluded {
			r.WritesUsed = true
		}
	}
	for i, rawPack := range in.Packs {
		var integrity PackIntegrity
		if in.PackIntegrity != nil {
			integrity = in.PackIntegrity[i]
		}
		// Sanitise before validating (2026-12-17): the
		// proof contract is fail-closed on a raw canary
		// marker anywhere in a pack, but a hand-edited
		// pack carrying one in free text is still a real
		// finding — scrub the copy (marker to its hash,
		// secrets/emails redacted, URLs made safe) so the
		// report preserves the finding without ever
		// emitting the secret. A pack that still fails
		// after scrubbing is rejected as before.
		pack := sanitizePack(rawPack)
		if res := proofcontract.Validate(pack); !res.Valid {
			return Report{}, fmt.Errorf("evidence pack %d (%q) fails proof contract: %s",
				i+1, scrub(pack.Finding.Title), strings.Join(res.Problems, "; "))
		}
		// Lane H 2026-12-25: the contract binds known
		// rules under ASCII separator folding only, so a
		// disguised spelling (NBSP/fullwidth/slash/...)
		// of a non-confirming rule beside a confirmed
		// verdict — or of a confirming rule beside a
		// refusal — validated and counted. It reads as
		// that rule, so it binds like that rule.
		if pack.Oracle.Verdict == proofcontract.VerdictConfirmed &&
			disguisedNonConfirmingRule(pack.Oracle.Rule) {
			return Report{}, fmt.Errorf("evidence pack %d (%q) fails proof contract: "+
				"oracle.rule %s does not confirm a finding but oracle.verdict is confirmed",
				i+1, scrub(pack.Finding.Title), foldIdent(pack.Oracle.Rule))
		}
		if pack.Oracle.Verdict != proofcontract.VerdictConfirmed &&
			disguisedConfirmingRule(pack.Oracle.Rule) {
			return Report{}, fmt.Errorf("evidence pack %d (%q) fails proof contract: "+
				"oracle.rule %s confirms a finding but oracle.verdict is %q",
				i+1, scrub(pack.Finding.Title), foldIdent(pack.Oracle.Rule),
				pack.Oracle.Verdict)
		}
		key := duplicateKey(pack)
		if idx, dup := seen[key]; dup {
			r.Duplicates++
			// A duplicate copy is still evidence about the
			// same finding: union its scope/write facts so
			// the report never understates what was
			// exercised.
			addScope(pack)
			// Integrity labelling merges across copies
			// (2026-12-24): a supplied fact fills a
			// not-supplied one, disagreement is labelled
			// conflicting rather than resolved flatteringly.
			if idx >= 0 {
				r.Findings[idx].Integrity = mergeIntegrity(r.Findings[idx].Integrity, integrity)
			} else {
				ex := -idx - 1
				r.ExcludedIntegrity[ex] = mergeIntegrity(r.ExcludedIntegrity[ex], integrity)
			}
			// A duplicate copy carrying a higher severity
			// must not be silently downgraded by whichever
			// copy arrived first: keep the graver pack.
			if idx >= 0 && severityRank[canonicalSeverity(pack.Finding.Severity)] <
				severityRank[canonicalSeverity(r.Findings[idx].Pack.Finding.Severity)] {
				old := r.Findings[idx]
				r.BySeverity[canonicalSeverity(old.Pack.Finding.Severity)]--
				r.ByClass[old.Class]--
				f := Finding{Pack: pack, Class: deriveClass(pack), Integrity: old.Integrity}
				r.Findings[idx] = f
				r.BySeverity[canonicalSeverity(pack.Finding.Severity)]++
				r.ByClass[f.Class]++
				addScope(pack)
			}
			continue
		}
		// Review 2026-12-26: a confirmed pack that does
		// not meet the confirmation bar (downgrade class
		// derived from its title, failed manifest
		// labelling) is triage in Build's Findings too,
		// not only at render time — API consumers count
		// Findings directly.
		if !findingRenderable(Finding{Pack: pack, Class: deriveClass(pack), Integrity: integrity}) {
			seen[key] = -(len(r.Excluded) + 1)
			r.Excluded = append(r.Excluded, pack)
			r.ExcludedIntegrity = append(r.ExcludedIntegrity, integrity)
			// Lane G 2026-12-23: an excluded pack was
			// still exercised against the target, so its
			// hosts/methods/writes belong in the scope
			// section; previously an excluded-only report
			// claimed no hosts, no methods and no writes.
			// It still never counts as a finding.
			addScope(pack)
			if r.Owner == "" {
				r.Owner = pack.Identities.Owner
			}
			if r.AccessedAs == "" {
				r.AccessedAs = pack.Identities.AccessedAs
			}
			continue
		}
		seen[key] = len(r.Findings)
		f := Finding{Pack: pack, Class: deriveClass(pack), Integrity: integrity}
		r.Findings = append(r.Findings, f)
		r.BySeverity[canonicalSeverity(pack.Finding.Severity)]++
		r.ByClass[f.Class]++
		addScope(pack)
		if r.Owner == "" {
			r.Owner = pack.Identities.Owner
		}
		if r.AccessedAs == "" {
			r.AccessedAs = pack.Identities.AccessedAs
		}
	}
	// Wave D 2026-12-28: a duplicate copy's integrity
	// labelling merges after the first copy passed the
	// confirmation bar, and the merge can land on
	// invalid/conflicting (verified vs invalid, or
	// not-supplied vs invalid). Such a finding is
	// triage in Build's Findings too, not only at
	// render time — API consumers count Findings
	// directly (review 2026-12-26).
	kept := r.Findings[:0]
	for _, f := range r.Findings {
		if findingRenderable(f) {
			kept = append(kept, f)
			continue
		}
		if sev := canonicalSeverity(f.Pack.Finding.Severity); r.BySeverity[sev] <= 1 {
			delete(r.BySeverity, sev)
		} else {
			r.BySeverity[sev]--
		}
		if r.ByClass[f.Class] <= 1 {
			delete(r.ByClass, f.Class)
		} else {
			r.ByClass[f.Class]--
		}
		r.Excluded = append(r.Excluded, f.Pack)
		r.ExcludedIntegrity = append(r.ExcludedIntegrity, f.Integrity)
	}
	r.Findings = kept
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		ra := severityRank[canonicalSeverity(a.Pack.Finding.Severity)]
		rb := severityRank[canonicalSeverity(b.Pack.Finding.Severity)]
		if ra != rb {
			return ra < rb
		}
		return a.Pack.Finding.Title < b.Pack.Finding.Title
	})
	r.Hosts = sortedKeys(hosts)
	r.Methods = sortedKeys(methods)
	return r, nil
}

// canonicalSeverity normalises a pack severity the way
// the proof contract accepts it (case/space tolerant), so
// a padded " Low " still counts and sorts as low instead
// of vanishing from the table and sorting as critical.
func canonicalSeverity(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// duplicateKey identifies the same proof re-supplied:
// proof hash, verdict, normalised title/identities and
// the accessed request set (method + safe URL, host
// case/default-port/query cosmetics folded). Cosmetic
// re-exports must not double-count a confirmed finding.
func duplicateKey(pack proofcontract.Pack) string {
	norm := func(s string) string {
		return strings.Join(strings.Fields(strings.ToLower(s)), " ")
	}
	accessed := map[string]bool{}
	for _, ex := range pack.Exchanges {
		if ex.Role == proofcontract.RoleAccessed {
			accessed[strings.ToUpper(strings.TrimSpace(ex.Method))+" "+normaliseDupURL(ex.URL)] = true
		}
	}
	reqs := make([]string, 0, len(accessed))
	for req := range accessed {
		reqs = append(reqs, req)
	}
	sort.Strings(reqs)
	return strings.Join([]string{
		pack.Canary.MarkerSHA256, pack.Oracle.Verdict,
		norm(pack.Finding.Title), norm(pack.Identities.Owner),
		norm(pack.Identities.AccessedAs), strings.Join(reqs, "\x00"),
	}, "\x00")
}

func normaliseDupURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (strings.ToLower(u.Scheme) == "https" && port == "443") ||
		(strings.ToLower(u.Scheme) == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return strings.ToLower(u.Scheme) + "://" + host + u.Path
}

// deriveClass recovers the finding class a pack carries
// implicitly: the contract has no class field, so the
// OWASP mapping and the class-aware title verb decide.
// The report labels this as derived (see Limitations).
func deriveClass(pack proofcontract.Pack) string {
	title := strings.Join(strings.Fields(strings.ToLower(pack.Finding.Title)), " ")
	owasp := strings.ToUpper(strings.TrimSpace(pack.Finding.OWASP))
	// The contract allows an OWASP suffix ("API5:2023
	// Broken Function Level Authorization"); equality
	// alone mislabelled those packs access_control.
	if strings.HasPrefix(title, "bfla:") || owasp == "API5:2023" ||
		strings.HasPrefix(owasp, "API5:2023 ") {
		return "function_level"
	}
	// Anchor the verb to the accessed identity when the
	// title follows the producer format
	// "BOLA: <accessed> <verb> <owner>'s private object":
	// a read of a "deleted"-named object is not a delete.
	rest := strings.TrimSpace(strings.TrimPrefix(title, "bola:"))
	accessed := strings.Join(strings.Fields(strings.ToLower(pack.Identities.AccessedAs)), " ")
	anchored := false
	if accessed != "" && strings.HasPrefix(rest, accessed+" ") {
		rest = strings.TrimSpace(strings.TrimPrefix(rest, accessed))
		anchored = true
	}
	verbClass := func(text string) string {
		switch {
		case strings.HasPrefix(text, "deleted "):
			return "object_delete"
		case strings.HasPrefix(text, "modified "):
			return "object_write"
		case strings.HasPrefix(text, "transitioned state of"):
			return "state_transition"
		case strings.HasPrefix(text, "received a cached copy of"):
			return "cache_leak"
		case strings.HasPrefix(text, "accessed "):
			return "object_read"
		}
		return ""
	}
	if anchored {
		if class := verbClass(rest); class != "" && class != "object_read" {
			return class
		}
	} else {
		// Legacy/hand-written titles: substring verbs,
		// including a leading verb ("Deleted alice's ...").
		switch {
		case strings.Contains(title, " deleted ") || strings.HasPrefix(title, "deleted "):
			return "object_delete"
		case strings.Contains(title, " modified ") || strings.HasPrefix(title, "modified "):
			return "object_write"
		case strings.Contains(title, "transitioned state of"):
			return "state_transition"
		case strings.Contains(title, "cached copy of"):
			return "cache_leak"
		}
	}
	// A DELETE accessed exchange is concrete evidence of
	// a delete even under a generic "accessed" title.
	// (POST is not promoted: GraphQL/search reads ride it.)
	for _, ex := range pack.Exchanges {
		if ex.Role == proofcontract.RoleAccessed &&
			strings.EqualFold(strings.TrimSpace(ex.Method), "DELETE") {
			return "object_delete"
		}
	}
	if anchored {
		if class := verbClass(rest); class != "" {
			return class
		}
	}
	if strings.HasPrefix(title, "bola:") {
		return "object_read"
	}
	return "access_control"
}

// matrixCounts buckets matrix rows without double
// counting: reportable, then candidate, then verdict.
// Reportable/candidate are the effective flags
// (matrixreport.EffectiveReportable/Candidate): a
// hand-edited row claiming reportable beside a
// non-confirming verdict, a downgrade class or a known
// non-confirming rule is demoted to its verdict bucket,
// never counted as a finding (lane AY 2026-12-24).
func (r Report) matrixCounts() (reportable, candidates, inconclusive, notConfirmed, other int) {
	for _, row := range r.Matrix {
		switch {
		case matrixEffectiveReportable(row):
			reportable++
		case matrixEffectiveCandidate(row):
			candidates++
		case verdictIs(row.Verdict, "INCONCLUSIVE"):
			inconclusive++
		case verdictIs(row.Verdict, "NOT_CONFIRMED"):
			notConfirmed++
		default:
			// INDETERMINATE / ERROR / unknown / confirmed-
			// but-unclassified: counted, never vanished,
			// and never promoted to a finding.
			other++
		}
	}
	return
}

// matrixOtherSuffix keeps the summary buckets summing to
// the total checks run; omitted when zero so the common
// wording is unchanged.
func matrixOtherSuffix(other int) string {
	if other == 0 {
		return ""
	}
	return fmt.Sprintf(", %d other (indeterminate/unclassified)", other)
}

// Constant replacers, built once (wave 4C benchmarks:
// strings.NewReplacer inside mdEscape/cell/inline rebuilt
// its trie per call and was ~75% of Markdown's allocated
// bytes for a 100-finding report). Replacer is safe for
// concurrent use.
var (
	verdictFoldReplacer = strings.NewReplacer(" ", "_", "-", "_")
	mdEscapeReplacer    = strings.NewReplacer(
		"|", `\|`, "<", "&lt;", ">", "&gt;",
		"`", "\\`", "[", `\[`, "]", `\]`,
		// Emphasis/strikethrough in operator text must
		// render as text, not markup (reviewer second
		// pass). Single underscores stay: intraword "_"
		// is not emphasis and identities/roles carry it.
		"*", `\*`, "~", `\~`,
	)
	cellBreakReplacer  = strings.NewReplacer("\n", "<br>", "\r", "<br>")
	inlineFoldReplacer = strings.NewReplacer("\n", " ", "\r", " ")
	mdUnescapeReplacer = strings.NewReplacer(
		"&amp;", "&", "&lt;", "<", "&gt;", ">",
		`\|`, "|", `\[`, "[", `\]`, "]", "\\`", "`",
		`\*`, "*", `\~`, "~", `\_\_`, "__", `\_`, "_",
	)
)

func verdictIs(verdict, canonical string) bool {
	n := strings.ToUpper(strings.TrimSpace(verdict))
	return verdictFoldReplacer.Replace(n) == canonical
}

var (
	// Bearer credentials and JWTs anywhere in free text.
	bearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	// Case-variant canary markers MaskCanaries (exact
	// lowercase form) leaves behind.
	markerVariantRe = regexp.MustCompile(`(?i)b0la-canary-[0-9a-f]{32}`)
	// Authorization/Cookie header values run to end of
	// line: "Basic <b64>", "session=a; theme=b" and
	// Digest parameter lists must not leak past the
	// first token.
	headerRe = regexp.MustCompile(`(?i)\b(authorization|cookie)(\s*[:=]\s*)[^\r\n]+`)
	// JSON/quoted labelled secrets: {"password": "..."}.
	jsonLabelRe = regexp.MustCompile("(?i)([\"'](?:authorization|cookie|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|auth[-_ ]?token|token|password|passwd|pwd|client[-_ ]?secret|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?key|secret|session[-_ ]?id|private[-_ ]?key|reset[-_ ]?code|two[-_ ]?factor[-_ ]?code|security[-_ ]?code|mnemonic(?:[-_ ]?phrase)?|private[-_ ]?exponent|pin[-_ ]?code|set[-_ ]?cookie|passphrase|passcode|recovery[-_ ]?codes?|backup[-_ ]?codes?|confirmation[-_ ]?code|verification[-_ ]?code|otp[-_ ]?code|seed[-_ ]?phrase|access[-_ ]?code|activation[-_ ]?code|unlock[-_ ]?code|invite[-_ ]?code|pairing[-_ ]?code|totp[-_ ]?code|authenticator[-_ ]?code|derived[-_ ]?key|root[-_ ]?key|backup[-_ ]?key|vault[-_ ]?key|connection[-_ ]?string)[\"']\\s*:\\s*)(\"[^\"]*\"|'[^']*'|[^\\s,}]+)")
	// Labelled secrets, including underscore-prefixed
	// labels (client_secret, aws_secret_access_key)
	// where a word boundary before the label fails.
	labelledRe = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])(authorization|cookie|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|auth[-_ ]?token|token|password|passwd|pwd|client[-_ ]?secret|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?key|secret|session[-_ ]?id|private[-_ ]?key|reset[-_ ]?code|two[-_ ]?factor[-_ ]?code|security[-_ ]?code|mnemonic(?:[-_ ]?phrase)?|private[-_ ]?exponent|pin[-_ ]?code|set[-_ ]?cookie|passphrase|passcode|recovery[-_ ]?codes?|backup[-_ ]?codes?|confirmation[-_ ]?code|verification[-_ ]?code|otp[-_ ]?code|seed[-_ ]?phrase|access[-_ ]?code|activation[-_ ]?code|unlock[-_ ]?code|invite[-_ ]?code|pairing[-_ ]?code|totp[-_ ]?code|authenticator[-_ ]?code|derived[-_ ]?key|root[-_ ]?key|backup[-_ ]?key|vault[-_ ]?key|connection[-_ ]?string)(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;|]+)`)
	// Lane J 2026-12-31: the prose form "password is
	// <value>". labelledRe's whitespace separator
	// redacted the word "is" and left the value standing.
	labelIsRe = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])(password|passwd|pwd|passphrase|passcode|secret|token|api[-_ ]?key|client[-_ ]?secret|access[-_ ]?token|auth[-_ ]?token|session[-_ ]?id|private[-_ ]?key|credentials?)(\s+is\s+)("[^"]*"|'[^']*'|[^\s,;|]+)`)
	// Credentials embedded in a free-text URL, and
	// secret-shaped query parameters in one.
	urlCredRe     = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	querySecretRe = regexp.MustCompile(`(?i)([?&](?:session|auth|key|sig|signature|access_token|token|api_key|password|secret)=)[^\s&]+`)
	// Well-known token shapes pasted bare into free text.
	// Lane G 2026-12-23: parity with reportlint's shape
	// list — stripe/gitlab/npm/google/ASIA/xapp/sendgrid/
	// twilio shapes and slack/discord webhook URLs shipped
	// verbatim in client deliverables before.
	tokenShapeRe = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{30,}|(?:xox[baprs]|xapp)-[A-Za-z0-9-]{10,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|SK[0-9a-f]{32}|whsec_[A-Za-z0-9]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,})\b|(?i)hooks\.slack\.com/services/[A-Za-z0-9/]{20,}|(?i)(?:discord|discordapp)\.com/api/webhooks/[0-9]{10,}/[A-Za-z0-9_-]{20,}`)
	basicRe      = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})`)
	emailRe      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	// PEM private-key blocks, whole block or truncated
	// (no END line): the base64 body is the secret.
	pemRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	// Short bearer values the {8,} bearerRe misses.
	bearerShortRe = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{4,7})\b`)
)

// containsFoldAny reports whether s may contain any needle
// (lowercase ASCII) under Unicode simple case folding, as
// the (?i) scrub regexes see it. Any non-ASCII byte
// answers true (fold equivalents like ſ~s exist), so a
// false answer proves every needle absent and the gated
// regex cannot match. Wave 4C: scrub runs per rendered
// string and its ungated regex chain was ~92% of the
// allocation objects in a 100-finding Markdown render.
func containsFoldAny(s string, needles ...string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	for _, needle := range needles {
		if len(needle) > len(s) {
			continue
		}
		for i := 0; i+len(needle) <= len(s); i++ {
			match := true
			for j := 0; j < len(needle); j++ {
				c := s[i+j]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				if c != needle[j] {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// scrub masks raw markers, tokens and private values in
// an operator-supplied string. Hashes the report itself
// inserts never pass through here, so proof hashes stay
// readable while anything secret-shaped in free text is
// replaced by a fixed placeholder (never a partial echo).
// ANSI/control and bidi/zero-width format characters are
// stripped so free text cannot spoof the rendered report.
func scrub(s string) string {
	if needsStrip(s) {
		s = strings.Map(func(r rune) rune {
			if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f ||
				r == 0x00ad || r == 0x061c || r == 0x180e ||
				(r >= 0x200b && r <= 0x200f) || r == 0x2028 || r == 0x2029 ||
				(r >= 0x202a && r <= 0x202e) || (r >= 0x2060 && r <= 0x2064) ||
				(r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
				return -1
			}
			return r
		}, s)
	}
	// Each regex below is gated on an exact necessary
	// condition for it to change the string (lane BS
	// scans in scrub_gates_20261224.go), so redaction
	// is unchanged.
	if strings.Contains(s, "PRIVATE KEY") {
		s = pemRe.ReplaceAllString(s, "[redacted-private-key]")
	}
	// MaskCanaries gate (2026-12-24, lane AU): it was
	// ~63% of Build's allocation objects for 100 packs,
	// mostly per-call lowercasing inside the encoded-
	// marker scan, and scrub runs on every short field
	// (severity, CWE, method, identity, ...). Skipping
	// is exact, not heuristic: without '%', '&' or '\'
	// and without "canary" under case folding (the
	// fold check also answers true for any non-ASCII,
	// covering homoglyph/fullwidth spellings), no plain
	// or encoded-character marker spelling can match,
	// leaving only a base64/hex echo of the whole
	// marker. A marker is 44 chars ("b0la-canary-" +
	// 32 hex), so its shortest echo is a 59-char base64
	// token (88 hex); a shorter string cannot contain
	// one and MaskCanaries would return it unchanged.
	if len(s) >= 59 || strings.ContainsAny(s, "%&\\") ||
		containsFoldAny(s, "canary") {
		s = replay.MaskCanaries(s)
	}
	if markerVariantGate(s) {
		s = markerVariantRe.ReplaceAllString(s, "[redacted-marker]")
	}
	if headerGate(s) {
		s = headerRe.ReplaceAllString(s, "$1$2[redacted]")
	}
	if bearerGate(s) {
		s = bearerRe.ReplaceAllString(s, "Bearer [redacted]")
		s = bearerShortRe.ReplaceAllStringFunc(s, func(m string) string {
			// Short values redact only when credential-shaped
			// (digit/symbol), so "bearer bonds" stays prose.
			parts := strings.Fields(m)
			if len(parts) == 2 && credentialShaped(parts[1]) {
				return "Bearer [redacted]"
			}
			return m
		})
	}
	if basicGate(s) {
		s = basicRe.ReplaceAllStringFunc(s, func(m string) string {
			// Only redact credential-shaped values, not the
			// prose phrase "basic authentication". A letters-
			// only base64 credential (user:pass with no digit
			// or padding) is still a credential: known prose
			// words after "basic" are the exception, not the
			// rule (reviewer second pass, 2026-12-20).
			parts := strings.Fields(m)
			if len(parts) != 2 {
				return m
			}
			switch strings.ToLower(parts[1]) {
			case "authentication", "auth", "authorization":
				return m
			}
			// Base64 credentials mix case or carry digits/
			// symbols; a plain lowercase word ("basic
			// validation") is prose.
			v := parts[1]
			if strings.ContainsAny(v, "0123456789+/=") ||
				(strings.ToLower(v) != v && strings.ToUpper(v) != v) {
				return "Basic [redacted]"
			}
			return m
		})
	}
	if jwtGate(s) {
		s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	}
	if tokenShapeGate(s) {
		s = tokenShapeRe.ReplaceAllString(s, "[redacted-token]")
	}
	// Both label regexes are gated on a redactable label
	// occurrence (scrub_gates_20261224.go), not merely a
	// label word appearing in prose.
	if jsonLabelGate(s) {
		s = jsonLabelRe.ReplaceAllString(s, "$1\"[redacted]\"")
	}
	if containsFoldAny(s, " is ") {
		s = labelIsRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := labelIsRe.FindStringSubmatch(m)
			if len(parts) != 5 {
				return m
			}
			label := strings.ToLower(parts[2])
			value := parts[4]
			// "the token is never stored" is prose; a
			// credential-shaped value, or a password-family
			// label with a non-prose value, is a disclosure.
			switch strings.ToLower(strings.Trim(value, `"'`)) {
			case "required", "never", "not", "missing", "empty",
				"stored", "hashed", "encrypted", "reset",
				"changed", "valid", "invalid", "correct",
				"incorrect", "weak", "strong", "expired":
				return m
			}
			if credentialShaped(value) || label == "password" ||
				label == "passwd" || label == "pwd" ||
				label == "passphrase" || label == "passcode" {
				return parts[1] + parts[2] + parts[3] + "[redacted]"
			}
			return m
		})
	}
	if labelledGate(s) {
		s = labelledRe.ReplaceAllStringFunc(s, func(m string) string {
			parts := labelledRe.FindStringSubmatch(m)
			if len(parts) != 5 {
				return m
			}
			sep, value := parts[3], parts[4]
			label := strings.ToLower(parts[2])
			// Explicit label syntax (authorization: X,
			// token=X) always redacts. A bare whitespace
			// separator is usually prose — "object-level
			// authorization in the data layer", "token
			// never stored" — and redacting the next word
			// mangled client-report remediation text
			// (found 2026-12-20 generating a report from
			// live packs). Whitespace-labelled values
			// redact only when credential-shaped.
			// Password-family labels always redact: in
			// free text "password <word>" is far more
			// likely a credential than prose (third
			// review, 2026-12-20); the cost is prose
			// like "password policy" losing one word.
			passwordLabel := label == "password" || label == "passwd" || label == "pwd"
			if strings.ContainsAny(sep, ":=") || passwordLabel || credentialShaped(value) {
				return parts[1] + parts[2] + sep + "[redacted]"
			}
			return m
		})
	}
	if urlCredGate(s) {
		s = urlCredRe.ReplaceAllString(s, "$1[redacted]@")
	}
	if querySecretGate(s) {
		s = querySecretRe.ReplaceAllString(s, "$1[redacted]")
	}
	if emailGate(s) {
		s = emailRe.ReplaceAllString(s, "[redacted-email]")
	}
	// Review 2026-12-26: a secret label spelled in
	// fullwidth letters or separated by a Unicode space
	// ("ｐａｓｓｗｏｒｄ：…", "Bearer\u00a0…") matched no
	// pattern above. Fold that disguise and re-scrub;
	// only when the folded view actually redacts does
	// the folded text replace the original, so ordinary
	// fullwidth/NBSP prose — and a fullwidth severity
	// the contract must still reject — is untouched.
	if hasNonASCIIByte(s) {
		if folded := foldScrubDisguise(s); folded != s {
			if rescanned := scrub(folded); rescanned != folded {
				return rescanned
			}
		}
	} else if strings.ContainsAny(s, "0@$13457") || separatedPassFold(s) != s {
		// Leetspeak / separated label ("passw0rd=…",
		// "pass-word=…"): pure ASCII, so the disguise
		// fold above never ran. The token scan is
		// allocation-free when nothing qualifies.
		if folded := separatedPassFold(leetFoldTokens(s)); folded != s {
			if rescanned := scrub(folded); rescanned != folded {
				return rescanned
			}
		}
	}
	return s
}

// dupLineKey is the duplicate-line comparison key for
// summary sections (2026-12-29d): scrubbed (lines
// differing only in a credential value print identically,
// 2026-12-29c) and newline-folded exactly as inline
// renders, so "row one" beside "row\none" is one row
// listed twice, not two rows.
func dupLineKey(line string) string {
	s := scrub(strings.TrimSpace(line))
	s = strings.ReplaceAll(s, "\r\n", " ")
	return inlineFoldReplacer.Replace(s)
}

// maxSummaryListedBytes bounds the aggregate listed
// lines (rows plus gate reasons) of one summary section
// (lane G 2027-01-01). The per-line 4096 cap alone let a
// summary list 10000 lines — ~41MB rendered per section,
// ~123MB across fp-triage/norm-audit/mutation-audit,
// more after HTML escaping — while the fp-triage
// producer lists at most 50 rows and the sibling
// sections mirror that shape. 256KiB leaves headroom
// over it (50 rows even at the per-line cap) without
// admitting a render blow-up.
const maxSummaryListedBytes = 256 << 10

// checkSummaryLines validates the listed lines of a
// summary section: per-line and aggregate size, UTF-8,
// and empty/duplicate rows under the scrubbed key. Both
// the raw line and its scrubbed form must fit the caps
// (lane G 2027-01-01): scrub can shorten an over-long
// raw line into validity (zero-width padding stripped,
// a long credential redacted) and can lengthen a line
// at the cap (short emails become [redacted-email]), so
// checking only one form made Build and hand-built
// rendering disagree. The raw pass runs before any
// scrubbing, so a hostile oversized summary is refused
// without scrubbing megabytes first.
func checkSummaryLines(label string, groups ...[]string) error {
	rawTotal := 0
	for _, group := range groups {
		for _, line := range group {
			if len(line) > 4096 || !utf8.ValidString(line) {
				return fmt.Errorf("%s line too long or not UTF-8", label)
			}
			rawTotal += len(line)
			if rawTotal > maxSummaryListedBytes {
				return fmt.Errorf("%s listed lines exceed size bound", label)
			}
		}
	}
	seen := map[string]bool{}
	scrubbedTotal := 0
	for _, group := range groups {
		for _, line := range group {
			scrubbed := scrub(strings.TrimSpace(line))
			if len(scrubbed) > 4096 {
				return fmt.Errorf("%s line too long or not UTF-8", label)
			}
			scrubbedTotal += len(scrubbed)
			if scrubbedTotal > maxSummaryListedBytes {
				return fmt.Errorf("%s listed lines exceed size bound", label)
			}
			key := strings.Join(strings.Fields(
				inlineFoldReplacer.Replace(
					strings.ReplaceAll(scrubbed, "\r\n", " "))), " ")
			if key == "" || seen[key] {
				return fmt.Errorf("%s empty or duplicated line", label)
			}
			seen[key] = true
		}
	}
	return nil
}

func hasNonASCIIByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// credentialShaped reports whether a bare
// whitespace-labelled value looks like a credential
// rather than the next word of a sentence: quoted
// values, digit-bearing tokens, symbol-bearing
// tokens, or long unbroken strings. Short plain
// words ("in", "never", "is") are prose.
func credentialShaped(v string) bool {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		return true // quoted value after a label
	}
	v = strings.Trim(v, `"'`)
	if len(v) >= 16 {
		return true
	}
	hasDigit, hasSymbol := false, false
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
		default:
			hasSymbol = true
		}
	}
	if hasDigit && len(v) >= 5 {
		return true
	}
	return hasSymbol && len(v) >= 6
}

// sanitizePack returns a copy of pack with every
// free-text field scrubbed and exchange URLs made safe,
// so a raw marker or secret hand-edited into a pack
// cannot reach validation, the report, or an error
// string. A raw marker in marker_sha256 is NOT
// converted: scrubbing makes it a non-hash and the
// contract rejects the pack (proof binding is never
// fabricated).
func sanitizePack(pack proofcontract.Pack) proofcontract.Pack {
	// Lane G 2026-12-23: GeneratedAt, the Proof/Write
	// sections and exchange hashes were neither scrubbed
	// nor copied — a secret in proof.field shipped in the
	// stored Report (and validation errors echoed
	// generated_at verbatim), and the Report aliased the
	// caller's Proof/Write pointers.
	pack.GeneratedAt = scrub(pack.GeneratedAt)
	// Run timestamps are rendered (2026-12-24), so they
	// get the same copy+scrub as generated_at: a secret
	// hand-edited into one must not reach the report or
	// a validation error, and the Report must not alias
	// the caller's slice.
	pack.Reproduction.RunTimestamps = scrubAll(pack.Reproduction.RunTimestamps)
	if pack.Proof != nil {
		proof := *pack.Proof
		proof.Kind = scrub(proof.Kind)
		proof.Field = scrub(proof.Field)
		proof.ValueSHA256 = scrub(proof.ValueSHA256)
		pack.Proof = &proof
	}
	if pack.Write != nil {
		write := *pack.Write
		write.Method = scrub(write.Method)
		write.PreStateSHA256 = scrub(write.PreStateSHA256)
		write.PostStateSHA256 = scrub(write.PostStateSHA256)
		write.CleanupDetail = scrub(write.CleanupDetail)
		pack.Write = &write
	}
	pack.Tool.Name = scrub(pack.Tool.Name)
	pack.Tool.Version = scrub(pack.Tool.Version)
	pack.Finding.Title = scrub(pack.Finding.Title)
	pack.Finding.Severity = scrub(pack.Finding.Severity)
	pack.Finding.OWASP = scrub(pack.Finding.OWASP)
	pack.Finding.CWE = scrub(pack.Finding.CWE)
	pack.Identities.Owner = scrub(pack.Identities.Owner)
	pack.Identities.AccessedAs = scrub(pack.Identities.AccessedAs)
	// marker_sha256 is the proof binding, not free text:
	// a raw marker there is scrubbed to hash form, which
	// the contract then rejects as a non-hash — the pack
	// is refused, never silently re-bound to a proof it
	// did not carry.
	pack.Canary.MarkerSHA256 = scrub(pack.Canary.MarkerSHA256)
	pack.Oracle.Verdict = scrub(pack.Oracle.Verdict)
	pack.Oracle.Rule = scrub(pack.Oracle.Rule)
	pack.Oracle.Detail = scrub(pack.Oracle.Detail)
	pack.Remediation = scrub(pack.Remediation)
	pack.Exchanges = append([]proofcontract.Exchange(nil), pack.Exchanges...)
	for i := range pack.Exchanges {
		pack.Exchanges[i].Role = scrub(pack.Exchanges[i].Role)
		pack.Exchanges[i].Identity = scrub(pack.Exchanges[i].Identity)
		pack.Exchanges[i].Method = scrub(pack.Exchanges[i].Method)
		pack.Exchanges[i].URL = safeURL(pack.Exchanges[i].URL)
		pack.Exchanges[i].RequestSHA256 = scrub(pack.Exchanges[i].RequestSHA256)
		pack.Exchanges[i].ResponseSHA256 = scrub(pack.Exchanges[i].ResponseSHA256)
	}
	pack.Safety.ScopeHosts = scrubAll(pack.Safety.ScopeHosts)
	pack.Safety.Methods = scrubAll(pack.Safety.Methods)
	pack.Redaction.Fields = scrubAll(pack.Redaction.Fields)
	return pack
}

// sanitizeMatrix scrubs every free-text row field for
// storage in the Report, mirroring sanitizePack.
func sanitizeMatrix(in []matrixreport.Row) []matrixreport.Row {
	if in == nil {
		return nil
	}
	out := make([]matrixreport.Row, len(in))
	for i, row := range in {
		row.Name = scrub(row.Name)
		// Wave3 lane C: Owner/AccessedAs/Path (added
		// 2026-12-26) were not scrubbed, so the stored
		// Report carried raw credential-shaped text in
		// those fields to any other consumer even though
		// the renderers do not print them.
		row.Owner = scrub(row.Owner)
		row.AccessedAs = scrub(row.AccessedAs)
		row.Path = scrub(row.Path)
		row.Kind = scrub(row.Kind)
		row.Method = scrub(row.Method)
		row.Verdict = scrub(row.Verdict)
		row.Class = scrub(row.Class)
		row.Rule = scrub(row.Rule)
		row.Detail = scrub(row.Detail)
		out[i] = row
	}
	return out
}

// copyMLRanking deep-copies the summary (including its
// optional float pointers) so later caller mutation
// cannot rewrite a built report.
func copyMLRanking(in *MLRankingSummary) *MLRankingSummary {
	if in == nil {
		return nil
	}
	out := *in
	// Scrub stored text like every other Report field, so
	// the Report value itself never carries a raw secret
	// to another consumer (wave 10B).
	out.Model = scrub(out.Model)
	out.DataLabel = scrub(out.DataLabel)
	out.Notes = scrub(out.Notes)
	out.CalibrationMethod = scrub(out.CalibrationMethod)
	for _, p := range []**float64{
		&out.CalibrationECE, &out.ConformalAlpha, &out.ConformalAbstainRate,
	} {
		if *p != nil {
			v := **p
			*p = &v
		}
	}
	return &out
}

var hashShapeRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// safeHash renders a proof/response hash only when it is
// hash-shaped. Build-validated packs always are; a
// hand-built Report carrying a raw marker or markup in a
// hash field renders a placeholder, never the value
// (reviewer second pass, 2026-12-20).
func safeHash(s string) string {
	if hashShapeRe.MatchString(s) {
		return s
	}
	return "[redacted-hash]"
}

// knownClasses are the derived class labels renderers may
// print verbatim; anything else (hand-built Report) is
// escaped like operator text, and an empty class falls
// back to the generic label.
var knownClasses = map[string]bool{
	"object_read": true, "object_write": true, "object_delete": true,
	"function_level": true, "state_transition": true,
	"cache_leak": true, "access_control": true,
}

func classOf(f Finding) string {
	if knownClasses[f.Class] {
		return f.Class
	}
	// Empty or unknown (hand-built Report): the generic
	// label, never the operator-supplied string verbatim.
	return "access_control"
}

// classLabel is the Markdown-safe class text: known
// classes as plain English plus the machine code
// (classDisplay; underscores are not emphasis
// intraword), unknown labels escaped.
func classLabel(class string) string {
	if knownClasses[class] {
		return classDisplay(class)
	}
	return inline(class)
}

// severityCounts/classCounts derive the summary tables
// from the findings actually rendered, so stale or
// hand-built BySeverity/ByClass aggregates can never
// contradict the finding list. Build populates those
// fields identically for API consumers.
func (r Report) severityCounts() map[string]int {
	out := map[string]int{}
	for _, f := range r.Findings {
		out[canonicalSeverity(f.Pack.Finding.Severity)]++
	}
	return out
}

func (r Report) classCounts() map[string]int {
	out := map[string]int{}
	for _, f := range r.Findings {
		out[classOf(f)]++
	}
	return out
}

func scrubAll(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = scrub(s)
	}
	return out
}

// safeURL renders an exchange URL for the report:
// scrubbed, then query/fragment/userinfo dropped and
// token-shaped path segments folded.
func safeURL(raw string) string {
	return models.RedactURL(scrub(raw))
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func sortedClassKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// cell/inline escape operator text for Markdown after
// scrubbing: raw HTML, links/images, code spans and
// table pipes in pack/matrix text must render as text,
// never as markup, a tracker or a broken table. The
// backslash is escaped first so an input "\|" cannot
// smuggle a live cell separator past the pipe escape.

// mdEntityRe matches an HTML entity reference in operator
// text. Left alone, "&#35;" / "&lt;script&gt;" render as
// the decoded character, spoofing report structure or
// markup the escaper just removed (wave 10B). Escaping
// the ampersand renders the entity literally. A bare
// "&" ("R&D") is not an entity and stays readable.
var mdEntityRe = regexp.MustCompile(`&(#\d+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);`)

func mdEscape(s string) string {
	s = scrub(s)
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = mdEntityRe.ReplaceAllString(s, "&amp;$1;")
	s = mdEscapeReplacer.Replace(s)
	return escapeUnderscores(s)
}

// escapeUnderscores escapes "_" wherever it could open or
// close emphasis ("_CONFIRMED_"), while keeping intraword
// underscores readable ("object_read", "a_b_c"): CommonMark
// does not treat an underscore flanked by letters/digits
// on both sides as emphasis (wave 10B; previously only
// "__" was escaped, so single-underscore emphasis in
// operator text rendered as markup).
func escapeUnderscores(s string) string {
	if !strings.Contains(s, "_") {
		return s
	}
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i, r := range runes {
		if r == '_' {
			intraword := i > 0 && i+1 < len(runes) &&
				(unicode.IsLetter(runes[i-1]) || unicode.IsDigit(runes[i-1])) &&
				(unicode.IsLetter(runes[i+1]) || unicode.IsDigit(runes[i+1]))
			if !intraword {
				b.WriteByte('\\')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

func cell(s string) string {
	s = mdEscape(s)
	s = strings.ReplaceAll(s, "\r\n", "<br>")
	return cellBreakReplacer.Replace(s)
}

func inline(s string) string {
	s = mdEscape(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = inlineFoldReplacer.Replace(s)
	// Leading indent has no meaning in a report field and
	// must not become an indented code block (wave 10B).
	s = strings.TrimLeft(s, " \t")
	// A value starting a paragraph must not become a
	// heading/list/quote structure of its own, nor an
	// ordered list, thematic break or setext underline.
	trimmed := s
	// A lone "-" is the empty-scope placeholder and stays
	// unescaped; a lone "#" would be an empty heading.
	structure := trimmed == "#" ||
		(len(trimmed) > 1 &&
			(trimmed[0] == '#' ||
				(strings.ContainsRune("-+>", rune(trimmed[0])) && trimmed[1] == ' ') ||
				strings.HasPrefix(trimmed, "---") ||
				strings.HasPrefix(trimmed, "===")))
	if !structure {
		// "1. item" / "1) item" ordered-list opener, and a
		// bare "1." / "1)" empty ordered item.
		i := 0
		for i < len(trimmed) && trimmed[i] >= '0' && trimmed[i] <= '9' {
			i++
		}
		structure = i > 0 && i+1 < len(trimmed) &&
			(trimmed[i] == '.' || trimmed[i] == ')') &&
			(i+2 == len(trimmed) || trimmed[i+1] == ' ')
	}
	if structure {
		s = "\\" + s
	}
	return s
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// yesNo renders a boolean in plain English. A client
// report is not a debug dump: "second clean run
// confirmed: true" / "Cleanup verified | false" made a
// non-technical reader (and a screen reader) translate
// programmer literals, and the accessibility audit
// listed raw true/false as a residual (Lane G
// 2026-12-23). Both renderers use this for every
// boolean they print.
func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// retestInstructions is the per-finding retest recipe:
// same identities, same request, fixed behaviour, and
// the second clean run that made it reportable.
func retestInstructions(f Finding) []string {
	p := f.Pack
	fixed := "the cross-identity request is refused (404 for a non-owned object, identical to a nonexistent one; 401/403/404 for a privileged function) and the proof value is absent"
	if classOf(f) == "function_level" {
		fixed = "the low-privilege and unauthenticated requests are refused (401/403/404), no proof value is served and no privileged effect occurs, while the admin identity still succeeds"
	}
	return []string{
		fmt.Sprintf("Re-plant a fresh canary object as %s (or use a disposable test object); never retest against real user data.", inline(p.Identities.Owner)),
		fmt.Sprintf("Replay the accessed request below as %s — the evidence pack's replay.sh does this with the credential supplied via environment placeholder, never stored in the pack.", inline(p.Identities.AccessedAs)),
		"Fixed behaviour: " + fixed + ".",
		"Run it twice (second clean run, cache-busted where applicable) and re-run the unauthenticated and reflection controls; a single pass is a candidate, not a closure.",
		"Add the two-identity regression test from the remediation to CI so the fix cannot silently regress.",
	}
}

// Markdown renders the full client report.
func Markdown(r Report) string {
	r = r.renderable()
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", inline(r.Title))
	if r.Client != "" {
		fmt.Fprintf(&b, "- Client: %s\n", inline(r.Client))
	}
	if r.Date != "" {
		fmt.Fprintf(&b, "- Date: %s\n", inline(r.Date))
	}
	b.WriteString("- Tool: B0LA-HUNT3R (verification-first access-control testing)\n")
	b.WriteString("- Proof standard: confirmed findings only — see Methodology\n\n")

	b.WriteString("## Executive summary\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No confirmed findings. Nothing in the supplied evidence met the " +
			"confirmation bar (deterministic proof, controls clean, second clean run); " +
			"candidates and inconclusive checks, if any, are listed for triage below " +
			"and are not confirmed issues.\n\n")
	} else {
		fmt.Fprintf(&b, "**%d confirmed finding(s).** Every finding below was proven with a "+
			"planted canary / private-value proof under a second identity, with "+
			"unauthenticated and reflection controls clean, and reproduced on a "+
			"second clean run. Status, size or timing similarity never confirms a finding.\n\n",
			len(r.Findings))
	}
	b.WriteString("| Severity | Confirmed |\n|---|---:|\n")
	for _, sev := range severityOrder {
		fmt.Fprintf(&b, "| %s | %d |\n", sev, r.severityCounts()[sev])
	}
	// Lane G 2026-12-23: unrecognised severities (hand-built
	// Report) vanished from the table, so its rows summed
	// to less than the confirmed count above it.
	if n := r.unrecognisedSeverityCount(); n > 0 {
		fmt.Fprintf(&b, "| unrecognised | %d |\n", n)
	}
	b.WriteString("\n| Class (derived from pack) | Confirmed |\n|---|---:|\n")
	classCounts := r.classCounts()
	if len(classCounts) == 0 {
		b.WriteString("| - | 0 |\n")
	}
	for _, class := range sortedClassKeys(classCounts) {
		fmt.Fprintf(&b, "| %s | %d |\n", classLabel(class), classCounts[class])
	}
	b.WriteString("\n")
	if len(r.Matrix) > 0 {
		rep, cand, inc, notConf, other := r.matrixCounts()
		fmt.Fprintf(&b, "Authorization matrix: %d check(s) run — %d reportable, %d candidate(s), "+
			"%d inconclusive, %d not confirmed%s. Matrix rows are coverage/triage evidence and "+
			"are not added to the confirmed count above (a row and a pack may describe the "+
			"same issue).\n\n", len(r.Matrix), rep, cand, inc, notConf, matrixOtherSuffix(other))
		if rep > len(r.Findings) {
			fmt.Fprintf(&b, "**Gap flagged:** %d reportable matrix row(s) but %d confirmed pack(s) "+
				"supplied — reportable rows without an evidence pack are not counted as "+
				"findings here. Supply their packs or treat them as unproven.\n\n", rep, len(r.Findings))
		}
	}
	if r.Duplicates > 0 {
		fmt.Fprintf(&b, "%d duplicate evidence pack(s) were supplied and counted once.\n\n", r.Duplicates)
	}
	if len(r.Excluded) > 0 {
		fmt.Fprintf(&b, "%d non-confirmed pack(s) were supplied and excluded from findings "+
			"(listed under Triage).\n\n", len(r.Excluded))
	}
	for _, line := range r.executiveLines() {
		fmt.Fprintf(&b, "%s\n\n", inline(line))
	}

	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("None confirmed.\n\n")
	}
	for i, f := range r.Findings {
		p := f.Pack
		fmt.Fprintf(&b, "### F%d. %s\n\n", i+1, inline(p.Finding.Title))
		fmt.Fprintf(&b, "- Severity: %s\n", inline(severityLabel(f)))
		fmt.Fprintf(&b, "- OWASP: %s\n", inline(dash(p.Finding.OWASP)))
		fmt.Fprintf(&b, "- CWE: %s\n", inline(dash(p.Finding.CWE)))
		fmt.Fprintf(&b, "- Class: %s (derived from pack title/OWASP mapping)\n", classLabel(classOf(f)))
		fmt.Fprintf(&b, "- Owner identity: %s\n", inline(p.Identities.Owner))
		fmt.Fprintf(&b, "- Accessed as: %s\n\n", inline(p.Identities.AccessedAs))
		b.WriteString("#### Proof summary (hash-only)\n\n")
		fmt.Fprintf(&b, "- Oracle verdict: %s (rule: %s)\n", inline(p.Oracle.Verdict), inline(p.Oracle.Rule))
		if strings.TrimSpace(p.Oracle.Detail) != "" {
			fmt.Fprintf(&b, "- Oracle detail: %s\n", inline(p.Oracle.Detail))
		}
		fmt.Fprintf(&b, "- Proof value SHA-256: `%s` (raw marker/private value never stored or printed)\n",
			safeHash(p.Canary.MarkerSHA256))
		fmt.Fprintf(&b, "- Reproductions: %d (second clean run confirmed: %s)\n",
			p.Reproduction.Runs, yesNo(p.Reproduction.SecondRunConfirmed))
		fmt.Fprintf(&b, "- %s\n", inline(packTimingLabel(p)))
		fmt.Fprintf(&b, "- %s\n", inline(integrityLabel(f.Integrity)))
		if line := cleanupLine(f); line != "" {
			fmt.Fprintf(&b, "- %s\n", inline(line))
		}
		b.WriteString("\n")
		b.WriteString("#### Comparison matrix\n\n")
		b.WriteString("| Leg | Identity | Request | Status | Response SHA-256 |\n|---|---|---|---|---|\n")
		for _, ex := range p.Exchanges {
			fmt.Fprintf(&b, "| %s | %s | %s %s | %d | `%s` |\n",
				cell(ex.Role), cell(ex.Identity), cell(strings.ToUpper(ex.Method)),
				cell(safeURL(ex.URL)), ex.Status, safeHash(ex.ResponseSHA256))
		}
		b.WriteString("\nRequest/response hashes bind this report to the redacted captures in " +
			"the evidence pack; auth values and raw proof values are never in either artefact.\n\n")
		b.WriteString("#### Remediation\n\n")
		switch remediationState(p) {
		case "missing":
			b.WriteString("No finding-specific remediation was supplied in the " +
				"evidence pack.\n\n")
		case "generic":
			fmt.Fprintf(&b, "%s\n\n", inline(p.Remediation))
			b.WriteString("⚠ The pack remediation above is generic — it does not " +
				"name the authorisation check to change. Follow the standard " +
				"pattern below:\n\n")
		default:
			fmt.Fprintf(&b, "%s\n\n", inline(p.Remediation))
		}
		b.WriteString("#### Recommended fix (standard pattern)\n\n")
		if remediationState(p) == "specific" {
			b.WriteString("The pack remediation above is finding-specific and governs if " +
				"it ever conflicts with this standard pattern for the class:\n\n")
		} else {
			b.WriteString("The standard pattern for the class is the actionable " +
				"guidance for this finding:\n\n")
		}
		for _, rec := range fixRecommendations(classOf(f)) {
			fmt.Fprintf(&b, "- %s\n", inline(rec))
		}
		b.WriteString("\n")
		b.WriteString("#### Retest instructions\n\n")
		for n, step := range retestInstructions(f) {
			fmt.Fprintf(&b, "%d. %s\n", n+1, step)
		}
		b.WriteString("\n")
	}

	if len(r.Findings) > 0 {
		b.WriteString("## Fix recommendations (priority order)\n\n")
		b.WriteString("Fix in finding order (severity first). Each row's first action " +
			"is the class-specific standard pattern; the full pattern and the " +
			"finding-specific pack remediation are under each finding.\n\n")
		b.WriteString("| Priority | Severity | Class | First action |\n|---|---|---|---|\n")
		for _, i := range r.priorityIndices() {
			f := r.Findings[i]
			fmt.Fprintf(&b, "| F%d | %s | %s | %s |\n", i+1,
				inline(severityLabel(f)), classLabel(classOf(f)),
				cell(firstFixAction(f)))
		}
		b.WriteString("\nClosure rule: a finding closes only after its retest " +
			"instructions pass twice under clean controls — a code change alone, " +
			"a single pass, or an ML score never closes it.\n\n")
	}

	if r.IncludeTaxonomy {
		sec := RenderTaxonomySection(r.taxonomyInputs())
		b.WriteString(sec)
		if !strings.HasSuffix(sec, "\n\n") {
			b.WriteString("\n")
		}
	}

	b.WriteString(methodologyMD)
	b.WriteString("## Scope and guardrails\n\n")
	fmt.Fprintf(&b, "- Owner identity: %s\n", inline(dash(r.Owner)))
	fmt.Fprintf(&b, "- Accessed as: %s\n", inline(dash(r.AccessedAs)))
	fmt.Fprintf(&b, "- In-scope hosts (from packs): %s\n", inline(dash(strings.Join(r.Hosts, ", "))))
	fmt.Fprintf(&b, "- Methods used: %s\n", inline(dash(strings.Join(r.Methods, ", "))))
	fmt.Fprintf(&b, "- State-changing writes used: %s (canary/disposable objects only, explicit opt-in)\n", yesNo(r.WritesUsed))
	b.WriteString("- Redirects were not followed out of scope; scope allowlist was checked before traffic.\n")
	b.WriteString("- Credentials, raw canary markers and private values are redacted from every artefact; proof is hash-only.\n\n")

	if len(r.Matrix) > 0 {
		b.WriteString("## Authorization matrix (coverage and triage)\n\n")
		b.WriteString("| Check | Kind | Method | Verdict | Class | Reportable | Candidate | Cleanup verified | Detail |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
		for _, row := range r.Matrix {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				cell(row.Name), cell(dash(row.Kind)), cell(row.Method), cell(row.Verdict),
				cell(matrixClassDisplay(row.Class)), yesNo(matrixEffectiveReportable(row)), yesNo(matrixEffectiveCandidate(row)), yesNo(row.CleanupVerified),
				cell(row.Detail))
		}
		b.WriteString("\n")
		for _, row := range r.Matrix {
			if !row.CleanupVerified {
				fmt.Fprintf(&b, "- ⚠ Cleanup not verified for **%s** (%s): the test object may "+
					"not have been restored; verify or restore it manually before retesting "+
					"or handing the target back.\n", inline(row.Name), inline(row.Method))
			}
		}
		b.WriteString("Matrix rows are rendered as supplied; no manifest or " +
			"signature was checked for them and their authenticity is not " +
			"verified by this report.\n\n")
	}

	if len(r.Excluded) > 0 {
		b.WriteString("## Triage (not findings)\n\n")
		for i, p := range r.Excluded {
			var integrity PackIntegrity
			if i < len(r.ExcludedIntegrity) {
				integrity = r.ExcludedIntegrity[i]
			}
			fmt.Fprintf(&b, "- %s — verdict %s; not counted.%s A clean confirming run is "+
				"required before this can be reported as an issue. %s\n",
				inline(p.Finding.Title), inline(p.Oracle.Verdict),
				demotedConfirmedNote(p, integrity),
				inline(integrityLabel(integrity)))
		}
		b.WriteString("\n")
	}

	if r.Coverage != nil {
		b.WriteString(renderCoverageMD(r.Coverage))
	}
	if r.CoverageDiff != nil {
		b.WriteString(renderCoverageDiffMD(r.CoverageDiff))
	}
	if r.CoverageTrend != nil {
		b.WriteString(renderCoverageTrendMD(r.CoverageTrend))
	}
	if r.Telemetry != nil {
		b.WriteString(renderTelemetryMD(r.Telemetry))
	}
	if r.FPTriage != nil {
		b.WriteString(renderFPTriageMD(r.FPTriage))
	}
	if r.NormAudit != nil {
		b.WriteString(renderNormAuditMD(r.NormAudit))
	}
	if r.MutationAudit != nil {
		b.WriteString(renderMutationAuditMD(r.MutationAudit))
	}
	if r.MLRanking != nil {
		sec, err := RenderMLRankingSection(r.MLRanking)
		if err != nil {
			// Never silently drop: a hand-built Report
			// bypassing Build must show the omission.
			b.WriteString("## Candidate ranking (ML, test-order only)\n\n")
			b.WriteString("ML ranking summary omitted: it failed validation " +
				"and was not rendered. No ranking claim is made.\n\n")
		} else {
			b.WriteString(sec)
			b.WriteString("\n")
		}
	}
	b.WriteString(glossaryMD)
	b.WriteString(limitationsMD)
	return b.String()
}

const methodologyMD = `## Methodology

Verification-first: signals are cheap, findings need proof.

- Two (or more) provisioned test identities: an owner/victim identity plants a
  canary object carrying an unguessable marker; a second identity replays the
  owner's request with its own credentials (auth swap).
- Deterministic oracle: CONFIRMED only when the owner's canary marker or an
  owner-only private value (or, for write/function findings, the verified state
  effect) is observed under the second identity. HTTP status, body size,
  similarity or timing never confirm.
- Controls: an unauthenticated replay rules out public access, a reflection
  (junk-parameter) control rules out echo, and a fresh-conditions replay
  separates cache leaks from missing authorization. A dirty control downgrades
  the verdict to INCONCLUSIVE.
- Second clean run: every reportable finding reproduced on an independent
  second run. Confirmed-once results are candidates, not findings.
- Evidence: each finding ships a proof-contract evidence pack (hashes,
  comparison matrix, redacted traces, curl replay script with credential
  placeholder) that a reviewer can verify offline.

`

const limitationsMD = `## Limitations (honest)

- This report aggregates only the evidence packs and matrix rows supplied to
  it. Absence of a finding means "not confirmed in the supplied evidence",
  never "the application is secure".
- Coverage is bounded by the checks actually run (see the matrix table when
  supplied): endpoints, methods, roles or object types not exercised were not
  tested, and field-stripped or encoded leaks can leave the oracle
  INCONCLUSIVE rather than confirmed.
- Finding class is derived from each pack's title/OWASP mapping because the
  proof contract carries no class field; severity is the pack's recorded
  severity, not an independent CVSS assessment.
- Proof is hash-only by design: hashes bind the report to redacted captures
  but do not show response content. Reviewers who need content should re-run
  the pack's replay script against an authorised target.
- Matrix reportable rows without a supplied evidence pack are flagged as a
  gap, not counted; duplicate packs are counted once.
- Evidence packs are unsigned. Per finding, the pack-integrity line states
  what was actually established about the pack's manifest/signature (or that
  nothing was supplied to this report): a verified manifest proves the pack
  files match their hash chain, not who produced them, and a signature file
  labelled present-but-not-verified was not checked against any key. Pack
  authenticity is not verified by this report, and pack timestamps are the
  generating tool's attestation, not independently verified.
- Results describe the target as tested, with the test identities used;
  production data, other tenants and later deployments may behave differently.
  Retest after remediation (instructions per finding) before closure.
`
