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
// Pure and offline: deterministic for the same inputs
// (no wall clock — the report date is operator-supplied
// or omitted), no network I/O, inputs never mutated.
package clientreport

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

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
	Matrix     []matrixreport.Row
}

// Finding is one confirmed, contract-valid pack,
// normalised for rendering.
type Finding struct {
	Pack  proofcontract.Pack
	Class string // derived: see deriveClass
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
	Duplicates int
	Matrix     []matrixreport.Row

	BySeverity map[string]int
	ByClass    map[string]int
	Hosts      []string
	Methods    []string
	WritesUsed bool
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
	r := Report{
		Title:      strings.TrimSpace(in.Title),
		Client:     strings.TrimSpace(in.Client),
		Date:       strings.TrimSpace(in.Date),
		Owner:      strings.TrimSpace(in.Owner),
		AccessedAs: strings.TrimSpace(in.AccessedAs),
		Matrix:     append([]matrixreport.Row(nil), in.Matrix...),
		BySeverity: map[string]int{},
		ByClass:    map[string]int{},
	}
	if r.Title == "" {
		r.Title = "Access-control security assessment"
	}
	hosts := map[string]bool{}
	methods := map[string]bool{}
	seen := map[string]bool{}
	for i, rawPack := range in.Packs {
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
		if pack.Oracle.Verdict != proofcontract.VerdictConfirmed {
			r.Excluded = append(r.Excluded, pack)
			continue
		}
		key := pack.Canary.MarkerSHA256 + "\x00" + pack.Finding.Title + "\x00" +
			pack.Identities.Owner + "\x00" + pack.Identities.AccessedAs
		for _, ex := range pack.Exchanges {
			if ex.Role == proofcontract.RoleAccessed {
				key += "\x00" + strings.ToUpper(ex.Method) + " " + ex.URL
			}
		}
		if seen[key] {
			r.Duplicates++
			continue
		}
		seen[key] = true
		f := Finding{Pack: pack, Class: deriveClass(pack)}
		r.Findings = append(r.Findings, f)
		r.BySeverity[strings.ToLower(pack.Finding.Severity)]++
		r.ByClass[f.Class]++
		for _, h := range pack.Safety.ScopeHosts {
			hosts[strings.ToLower(strings.TrimSpace(h))] = true
		}
		for _, m := range pack.Safety.Methods {
			methods[strings.ToUpper(strings.TrimSpace(m))] = true
		}
		if !pack.Safety.WritesExcluded {
			r.WritesUsed = true
		}
		if r.Owner == "" {
			r.Owner = pack.Identities.Owner
		}
		if r.AccessedAs == "" {
			r.AccessedAs = pack.Identities.AccessedAs
		}
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		ra := severityRank[strings.ToLower(a.Pack.Finding.Severity)]
		rb := severityRank[strings.ToLower(b.Pack.Finding.Severity)]
		if ra != rb {
			return ra < rb
		}
		return a.Pack.Finding.Title < b.Pack.Finding.Title
	})
	r.Hosts = sortedKeys(hosts)
	r.Methods = sortedKeys(methods)
	return r, nil
}

// deriveClass recovers the finding class a pack carries
// implicitly: the contract has no class field, so the
// OWASP mapping and the class-aware title verb decide.
// The report labels this as derived (see Limitations).
func deriveClass(pack proofcontract.Pack) string {
	title := strings.ToLower(pack.Finding.Title)
	switch {
	case strings.HasPrefix(title, "bfla:") || pack.Finding.OWASP == "API5:2023":
		return "function_level"
	case strings.Contains(title, " deleted "):
		return "object_delete"
	case strings.Contains(title, " modified "):
		return "object_write"
	case strings.Contains(title, "transitioned state of"):
		return "state_transition"
	case strings.Contains(title, "cached copy of"):
		return "cache_leak"
	case strings.HasPrefix(title, "bola:"):
		return "object_read"
	default:
		return "access_control"
	}
}

// matrixCounts buckets matrix rows without double
// counting: reportable, then candidate, then verdict.
func (r Report) matrixCounts() (reportable, candidates, inconclusive, notConfirmed int) {
	for _, row := range r.Matrix {
		switch {
		case row.Reportable:
			reportable++
		case row.Candidate:
			candidates++
		case verdictIs(row.Verdict, "INCONCLUSIVE"):
			inconclusive++
		case verdictIs(row.Verdict, "NOT_CONFIRMED"):
			notConfirmed++
		}
	}
	return
}

func verdictIs(verdict, canonical string) bool {
	n := strings.ToUpper(strings.TrimSpace(verdict))
	return strings.NewReplacer(" ", "_", "-", "_").Replace(n) == canonical
}

var (
	// Bearer credentials and JWTs anywhere in free text.
	bearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	// Labelled secrets: authorization/cookie/api-key/
	// token/password/secret followed by a value.
	labelledRe = regexp.MustCompile(`(?i)\b(authorization|cookie|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|token|password|passwd|secret|session[-_ ]?id)\b(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;|]+)`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// scrub masks raw markers, tokens and private values in
// an operator-supplied string. Hashes the report itself
// inserts never pass through here, so proof hashes stay
// readable while anything secret-shaped in free text is
// replaced by a fixed placeholder (never a partial echo).
func scrub(s string) string {
	s = replay.MaskCanaries(s)
	s = bearerRe.ReplaceAllString(s, "Bearer [redacted]")
	s = jwtRe.ReplaceAllString(s, "[redacted-jwt]")
	s = labelledRe.ReplaceAllString(s, "$1$2[redacted]")
	s = emailRe.ReplaceAllString(s, "[redacted-email]")
	return s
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
	pack.Tool.Name = scrub(pack.Tool.Name)
	pack.Tool.Version = scrub(pack.Tool.Version)
	pack.Finding.Title = scrub(pack.Finding.Title)
	pack.Identities.Owner = scrub(pack.Identities.Owner)
	pack.Identities.AccessedAs = scrub(pack.Identities.AccessedAs)
	// marker_sha256 is the proof binding, not free text:
	// a raw marker there is scrubbed to hash form, which
	// the contract then rejects as a non-hash — the pack
	// is refused, never silently re-bound to a proof it
	// did not carry.
	pack.Canary.MarkerSHA256 = scrub(pack.Canary.MarkerSHA256)
	pack.Oracle.Rule = scrub(pack.Oracle.Rule)
	pack.Oracle.Detail = scrub(pack.Oracle.Detail)
	pack.Remediation = scrub(pack.Remediation)
	pack.Exchanges = append([]proofcontract.Exchange(nil), pack.Exchanges...)
	for i := range pack.Exchanges {
		pack.Exchanges[i].Identity = scrub(pack.Exchanges[i].Identity)
		pack.Exchanges[i].URL = safeURL(pack.Exchanges[i].URL)
	}
	pack.Safety.ScopeHosts = scrubAll(pack.Safety.ScopeHosts)
	pack.Safety.Methods = scrubAll(pack.Safety.Methods)
	pack.Redaction.Fields = scrubAll(pack.Redaction.Fields)
	return pack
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

// cell/inline mirror matrixreport's Markdown escaping,
// applied after scrubbing.
func cell(s string) string {
	s = scrub(s)
	s = strings.ReplaceAll(s, "\r\n", "<br>")
	return strings.NewReplacer("\n", "<br>", "\r", "<br>", "|", `\|`).Replace(s)
}

func inline(s string) string {
	s = scrub(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	return strings.NewReplacer("\n", " ", "\r", " ", "|", `\|`).Replace(s)
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// retestInstructions is the per-finding retest recipe:
// same identities, same request, fixed behaviour, and
// the second clean run that made it reportable.
func retestInstructions(f Finding) []string {
	p := f.Pack
	fixed := "the cross-identity request is refused (404 for a non-owned object, identical to a nonexistent one; 401/403/404 for a privileged function) and the proof value is absent"
	if f.Class == "function_level" {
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
		fmt.Fprintf(&b, "| %s | %d |\n", sev, r.BySeverity[sev])
	}
	b.WriteString("\n| Class (derived from pack) | Confirmed |\n|---|---:|\n")
	if len(r.ByClass) == 0 {
		b.WriteString("| - | 0 |\n")
	}
	for _, class := range sortedClassKeys(r.ByClass) {
		fmt.Fprintf(&b, "| %s | %d |\n", class, r.ByClass[class])
	}
	b.WriteString("\n")
	if len(r.Matrix) > 0 {
		rep, cand, inc, notConf := r.matrixCounts()
		fmt.Fprintf(&b, "Authorization matrix: %d check(s) run — %d reportable, %d candidate(s), "+
			"%d inconclusive, %d not confirmed. Matrix rows are coverage/triage evidence and "+
			"are not added to the confirmed count above (a row and a pack may describe the "+
			"same issue).\n\n", len(r.Matrix), rep, cand, inc, notConf)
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

	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("None confirmed.\n\n")
	}
	for i, f := range r.Findings {
		p := f.Pack
		fmt.Fprintf(&b, "### F%d. %s\n\n", i+1, inline(p.Finding.Title))
		fmt.Fprintf(&b, "- Severity: %s\n", inline(strings.ToLower(p.Finding.Severity)))
		fmt.Fprintf(&b, "- OWASP: %s\n", inline(dash(p.Finding.OWASP)))
		fmt.Fprintf(&b, "- CWE: %s\n", inline(dash(p.Finding.CWE)))
		fmt.Fprintf(&b, "- Class: %s (derived from pack title/OWASP mapping)\n", f.Class)
		fmt.Fprintf(&b, "- Owner identity: %s\n", inline(p.Identities.Owner))
		fmt.Fprintf(&b, "- Accessed as: %s\n\n", inline(p.Identities.AccessedAs))
		b.WriteString("#### Proof summary (hash-only)\n\n")
		fmt.Fprintf(&b, "- Oracle verdict: %s (rule: %s)\n", inline(p.Oracle.Verdict), inline(p.Oracle.Rule))
		if strings.TrimSpace(p.Oracle.Detail) != "" {
			fmt.Fprintf(&b, "- Oracle detail: %s\n", inline(p.Oracle.Detail))
		}
		fmt.Fprintf(&b, "- Proof value SHA-256: `%s` (raw marker/private value never stored or printed)\n",
			p.Canary.MarkerSHA256)
		fmt.Fprintf(&b, "- Reproductions: %d (second clean run confirmed: %t)\n\n",
			p.Reproduction.Runs, p.Reproduction.SecondRunConfirmed)
		b.WriteString("#### Comparison matrix\n\n")
		b.WriteString("| Leg | Identity | Request | Status | Response SHA-256 |\n|---|---|---|---|---|\n")
		for _, ex := range p.Exchanges {
			fmt.Fprintf(&b, "| %s | %s | %s %s | %d | `%s` |\n",
				cell(ex.Role), cell(ex.Identity), cell(strings.ToUpper(ex.Method)),
				cell(safeURL(ex.URL)), ex.Status, ex.ResponseSHA256)
		}
		b.WriteString("\nRequest/response hashes bind this report to the redacted captures in " +
			"the evidence pack; auth values and raw proof values are never in either artefact.\n\n")
		b.WriteString("#### Remediation\n\n")
		fmt.Fprintf(&b, "%s\n\n", inline(p.Remediation))
		b.WriteString("#### Retest instructions\n\n")
		for n, step := range retestInstructions(f) {
			fmt.Fprintf(&b, "%d. %s\n", n+1, step)
		}
		b.WriteString("\n")
	}

	b.WriteString(methodologyMD)
	b.WriteString("## Scope and guardrails\n\n")
	fmt.Fprintf(&b, "- Owner identity: %s\n", inline(dash(r.Owner)))
	fmt.Fprintf(&b, "- Accessed as: %s\n", inline(dash(r.AccessedAs)))
	fmt.Fprintf(&b, "- In-scope hosts (from packs): %s\n", inline(dash(strings.Join(r.Hosts, ", "))))
	fmt.Fprintf(&b, "- Methods used: %s\n", inline(dash(strings.Join(r.Methods, ", "))))
	fmt.Fprintf(&b, "- State-changing writes used: %t (canary/disposable objects only, explicit opt-in)\n", r.WritesUsed)
	b.WriteString("- Redirects were not followed out of scope; scope allowlist was checked before traffic.\n")
	b.WriteString("- Credentials, raw canary markers and private values are redacted from every artefact; proof is hash-only.\n\n")

	if len(r.Matrix) > 0 {
		b.WriteString("## Authorization matrix (coverage and triage)\n\n")
		b.WriteString("| Check | Kind | Method | Verdict | Class | Reportable | Candidate | Cleanup verified | Detail |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
		for _, row := range r.Matrix {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %t | %t | %t | %s |\n",
				cell(row.Name), cell(dash(row.Kind)), cell(row.Method), cell(row.Verdict),
				cell(dash(row.Class)), row.Reportable, row.Candidate, row.CleanupVerified,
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
		b.WriteString("\n")
	}

	if len(r.Excluded) > 0 {
		b.WriteString("## Triage (not findings)\n\n")
		for _, p := range r.Excluded {
			fmt.Fprintf(&b, "- %s — verdict %s; not counted. A clean confirming run is "+
				"required before this can be reported as an issue.\n",
				inline(p.Finding.Title), inline(p.Oracle.Verdict))
		}
		b.WriteString("\n")
	}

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
- Results describe the target as tested, with the test identities used;
  production data, other tenants and later deployments may behave differently.
  Retest after remediation (instructions per finding) before closure.
`
