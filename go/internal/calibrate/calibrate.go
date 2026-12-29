// Package calibrate scores B0LA-HUNT3R signals against
// seeded lab ground truth.
//
// The multi-AI review on 2026-12-09 identified the same
// gap from two independent models: the tool has breadth
// of signals but no trusted proof surface. Before Week 3
// replay work, the existing signals need calibration.
// This package is that offline scorecard. It compares
// labelled ground-truth cases with observed signals and
// reports true positives, false positives, false
// negatives, true negatives, precision, recall and F1,
// overall and per module.
//
// Signals are signals, not findings. A true positive here
// means only that a signal matched a seeded case that was
// expected to signal. It does not confirm a vulnerability.
// Observed signals with no ground-truth case are reported
// as unlabelled coverage gaps and excluded from the
// confusion matrix, because incomplete truth must not be
// silently treated as a false positive.
//
// Guardrails: pure and offline, JSON inputs only, no
// network I/O, deterministic sorted output, inputs never
// mutated. Conflicting labels are hard errors rather than
// order-dependent guesses.
package calibrate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

const SchemaVersion = 1

const (
	ExpectedSignal = "signal"
	ExpectedQuiet  = "quiet"
)

// Input caps (wave20 hardening). Seeded calibration
// sets are hundreds of cases; caps keep a wrong file
// (a HAR dump, a response body) from being parsed as
// truth/signals, matching benchmanifest's 8 MiB cap.
// The CLI reads these files uncapped, so the bound
// belongs here. Analyze caps are looser than the
// parse cap implies, for direct in-memory callers.
const (
	maxInputBytes = 8 << 20
	maxCases      = 1000000
	maxSignals    = 1000000
	maxFieldLen   = 8192
	maxJSONDepth  = 64
)

// Case is one seeded ground-truth label.
type Case struct {
	ID              string `json:"id"`
	Module          string `json:"module"`
	Subject         string `json:"subject"`
	Expected        string `json:"expected"`
	ExpectedVerdict string `json:"expected_verdict,omitempty"`
	Note            string `json:"note,omitempty"`
}

// Signal is one observed non-quiet signal.
type Signal struct {
	Module  string `json:"module"`
	Verdict string `json:"verdict"`
	Subject string `json:"subject"`
	Loud    *bool  `json:"loud"`
}

// TruthFile is the versioned ground-truth envelope.
type TruthFile struct {
	SchemaVersion int    `json:"schema_version"`
	Cases         []Case `json:"cases"`
}

// SignalsFile is the versioned observed-signal envelope.
type SignalsFile struct {
	SchemaVersion int      `json:"schema_version"`
	Signals       []Signal `json:"signals"`
}

// Metrics is one confusion matrix and its derived scores.
// Precision, Recall and F1 are nil when undefined.
type Metrics struct {
	TruePositives  int
	FalsePositives int
	FalseNegatives int
	TrueNegatives  int
	Precision      *float64
	Recall         *float64
	F1             *float64
	HighNoise      bool
}

// ModuleReport is the scorecard for one module.
type ModuleReport struct {
	Module  string
	Metrics Metrics
}

// Entry identifies one scored or unlabelled item.
type Entry struct {
	CaseID  string
	Module  string
	Subject string
	Verdict string
	Detail  string
}

// ReportNote travels with every Report so the numbers
// cannot be quoted without their scope: seeded signal
// calibration, not findings and not a benchmark claim
// about real targets.
const ReportNote = "seeded calibration only: signals matched " +
	"against labelled ground truth; not findings, not " +
	"oracle-confirmed vulnerabilities, not a real-target benchmark"

// Report is the complete calibration result.
type Report struct {
	Note              string
	Overall           Metrics
	Modules           []ModuleReport
	FalsePositives    []Entry
	FalseNegatives    []Entry
	VerdictMismatches []Entry
	Unlabelled        []Entry
	DuplicateCases    int
	DuplicateSignals  int
}

type key struct {
	module  string
	subject string
}

// foldKey matches module+subject under the shared
// lookalike fold (2026-12-26): a Cyrillic/math-bold twin
// of a labelled subject is the same subject to every
// reviewer, so it must not split into a false negative
// plus an excluded unlabelled signal, nor dodge the
// conflicting-truth check. Rendered entries keep the
// original spelling (scrubbed, see scrubEntry).
// casePattern records the per-letter case pattern of s.
// Case stays significant (pinned): the fold lowercases,
// so the pattern rides along — a lookalike twin in the
// same case matches, a case near-miss still does not.
func casePattern(s string) string {
	var b strings.Builder
	for _, r := range s {
		// Combining marks and format characters carry
		// no case and the fold drops them, so they add
		// no pattern slot: the NFD spelling of an
		// accented letter patterns like its NFC twin
		// (2026-12-29c).
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) ||
			unicode.Is(unicode.Cf, r) {
			continue
		}
		switch {
		case unicode.IsUpper(r):
			b.WriteByte('U')
		case unicode.IsLower(r):
			b.WriteByte('l')
		default:
			b.WriteByte('.')
		}
	}
	return b.String()
}

// verdictFold is verdict sameness: the lookalike fold
// plus the case pattern, so a Cyrillic twin in the same
// case is the same verdict and a case near-miss is not.
// Matching, dedup and the duplicate-case conflict check
// all judge by it (2026-12-29b).
func verdictFold(verdict string) string {
	return proofcontract.FoldIdentityLabel(verdict) +
		"|" + casePattern(verdict)
}

func foldKey(module, subject string) key {
	return key{proofcontract.FoldIdentityLabel(module) + "|" + casePattern(module),
		proofcontract.FoldIdentityLabel(subject) + "|" + casePattern(subject)}
}

// scrubEntryText redacts secret-shaped report text:
// known token prefixes, credential key=value pairs and
// email addresses never reach a calibration report.
func scrubEntryText(s string) string {
	lower := strings.ToLower(s)
	for _, marker := range []string{"whsec_", "sk_live_", "rk_live_",
		"ghp_", "github_pat_", "xoxb-", "xoxp-", "npm_", "hf_",
		"glpat-", "password=", "password:", "token=", "token:",
		"secret=", "api_key=", "apikey=", "authorization:"} {
		if strings.Contains(lower, marker) {
			return "{redacted}"
		}
	}
	if at := strings.Index(s, "@"); at > 0 && strings.Contains(s[at:], ".") {
		return "{redacted}"
	}
	return s
}

// scrubEntryVerdict neutralises claim words in an
// observed/expected verdict: a signal verdict is data,
// never a confirmed finding.
func scrubEntryVerdict(s string) string {
	folded := proofcontract.FoldIdentityLabel(s)
	if strings.Contains(folded, "confirmed") ||
		strings.Contains(folded, "finding") {
		return "{claim}"
	}
	return scrubEntryText(s)
}

func scrubEntry(e Entry) Entry {
	e.CaseID = scrubEntryText(e.CaseID)
	e.Module = scrubEntryText(e.Module)
	e.Subject = scrubEntryText(e.Subject)
	e.Verdict = scrubEntryVerdict(e.Verdict)
	e.Detail = scrubEntryText(e.Detail)
	if strings.HasPrefix(e.Detail, "expected verdict ") {
		e.Detail = "expected verdict " +
			scrubEntryVerdict(strings.TrimPrefix(e.Detail, "expected verdict "))
	}
	return e
}

// sanitiseJSONError strips operator text from decoder
// errors: unknown-field errors echo the field name and
// type errors echo the offending number, either of which
// can carry a planted secret into logs. Only schema
// field paths and byte offsets survive.
func sanitiseJSONError(err error) error {
	if err == nil {
		return nil
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		if typeErr.Field != "" {
			return fmt.Errorf("invalid type for field %s", typeErr.Field)
		}
		return fmt.Errorf("invalid JSON type")
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Errorf("invalid JSON at offset %d", syntaxErr.Offset)
	}
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("empty JSON input")
	}
	if strings.HasPrefix(err.Error(), "json: unknown field") {
		return fmt.Errorf("unknown field")
	}
	return fmt.Errorf("invalid JSON")
}

// rejectDuplicateKeys rejects ambiguous objects: Go's
// decoder silently keeps the last duplicate key, and
// matches keys case-insensitively, so a file a reviewer
// reads as expected=quiet (or id=first) could score as
// signal (or id=second). Exact and case-folded duplicate
// keys are both rejected, without echoing the key.
// Recursion depth is capped (maxJSONDepth).
func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	return scanJSONValue(decoder, 0)
}

func scanJSONValue(decoder *json.Decoder, depth int) error {
	// Schema depth is ~4; cap recursion well below
	// the decoder's own 10000 nesting limit.
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nested too deeply")
	}
	token, err := decoder.Token()
	if err != nil {
		return sanitiseJSONError(err)
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return sanitiseJSONError(err)
			}
			key, _ := keyToken.(string)
			// The decoder also folds long s (ſ) onto s
			// when matching field names, so fold it here
			// too or "caſes" would silently last-win
			// over "cases". (Kelvin sign already
			// lowercases to k.)
			folded := strings.ReplaceAll(strings.ToLower(key), "ſ", "s")
			if _, duplicate := seen[folded]; duplicate {
				return fmt.Errorf("duplicate JSON object key")
			}
			seen[folded] = struct{}{}
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return sanitiseJSONError(err)
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return sanitiseJSONError(err)
	default:
		return fmt.Errorf("invalid JSON")
	}
}

func decodeStrict(data []byte, target any) error {
	if len(data) > maxInputBytes {
		return fmt.Errorf("input exceeds %d byte cap", maxInputBytes)
	}
	// Invalid UTF-8 would be silently rewritten to
	// U+FFFD by the decoder, collapsing distinct
	// subjects onto one identity and manufacturing
	// matches. Reject it before decoding.
	if !utf8.Valid(data) {
		return fmt.Errorf("invalid UTF-8")
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return sanitiseJSONError(err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return sanitiseJSONError(err)
	}
	return nil
}

// ParseTruth parses and validates a ground-truth file.
// Every case is normalised/validated here, not only in
// Analyze: previously a case with expected=
// "confirmed-finding" and empty id/module/subject
// parsed cleanly, so a caller using Parse alone held
// labels that looked like findings. Returned cases are
// the normalised copies Analyze would score.
func ParseTruth(data []byte) ([]Case, error) {
	var file TruthFile
	if err := decodeStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parse ground truth: %w", err)
	}
	if file.SchemaVersion != SchemaVersion {
		// Do not echo the value: a planted numeric
		// secret would leak into logs (see
		// sanitiseJSONError).
		return nil, fmt.Errorf("unsupported ground-truth schema_version")
	}
	if file.Cases == nil {
		return nil, fmt.Errorf("ground truth cases must be an array")
	}
	if len(file.Cases) > maxCases {
		return nil, fmt.Errorf("ground truth exceeds size cap")
	}
	cases := make([]Case, len(file.Cases))
	for i, raw := range file.Cases {
		c, err := normaliseCase(raw)
		if err != nil {
			return nil, err
		}
		cases[i] = c
	}
	return cases, nil
}

// ParseSignals parses and validates an observed-signal
// file, normalising every signal (see ParseTruth).
func ParseSignals(data []byte) ([]Signal, error) {
	var file SignalsFile
	if err := decodeStrict(data, &file); err != nil {
		return nil, fmt.Errorf("parse signals: %w", err)
	}
	if file.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported signals schema_version")
	}
	if file.Signals == nil {
		return nil, fmt.Errorf("signals must be an array")
	}
	if len(file.Signals) > maxSignals {
		return nil, fmt.Errorf("signals exceed size cap")
	}
	signals := make([]Signal, len(file.Signals))
	for i, raw := range file.Signals {
		sig, err := normaliseSignal(raw)
		if err != nil {
			return nil, err
		}
		signals[i] = sig
	}
	return signals, nil
}

// validIdentity rejects identity text that could forge
// log lines or spoof a lookalike identity in output:
// control and format characters (zero-width, bidi
// overrides), non-space whitespace, invalid UTF-8, and
// U+FFFD — the replacement character a lone-surrogate
// escape collapses to, which must not match a literal
// replacement character on the other side.
func validIdentity(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			(unicode.IsSpace(r) && r != ' ') {
			return false
		}
	}
	return true
}

func validNote(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		// No control characters at all, tab/newline
		// included: the note is printed raw as one
		// report line (Entry.Detail), so an embedded
		// newline forges extra report lines. The
		// Unicode line/paragraph separators U+2028/
		// U+2029 forge lines the same way but are
		// neither controls nor format characters, so
		// they are named explicitly. U+FFFD is the
		// lone-surrogate collapse, as in validIdentity.
		if r == utf8.RuneError || unicode.Is(unicode.Cf, r) ||
			unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func normaliseCase(c Case) (Case, error) {
	c.ID = strings.TrimSpace(c.ID)
	c.Module = strings.TrimSpace(c.Module)
	c.Subject = strings.TrimSpace(c.Subject)
	c.Expected = strings.TrimSpace(c.Expected)
	c.ExpectedVerdict = strings.TrimSpace(c.ExpectedVerdict)
	c.Note = strings.TrimSpace(c.Note)
	if c.ID == "" || c.Module == "" || c.Subject == "" {
		return Case{}, fmt.Errorf("ground-truth case requires id, module and subject")
	}
	for _, f := range []string{c.ID, c.Module, c.Subject,
		c.ExpectedVerdict, c.Note} {
		if len(f) > maxFieldLen {
			return Case{}, fmt.Errorf("ground-truth case field exceeds length cap")
		}
	}
	if !validIdentity(c.ID) || !validIdentity(c.Module) ||
		!validIdentity(c.Subject) || !validIdentity(c.ExpectedVerdict) ||
		!validNote(c.Note) {
		return Case{}, fmt.Errorf("ground-truth case contains invalid characters")
	}
	if c.Expected != ExpectedSignal && c.Expected != ExpectedQuiet {
		// Name no operator text: ids, subjects and label
		// values can carry secrets, and errors get logged.
		return Case{}, fmt.Errorf("ground-truth case has invalid expected (want %s or %s)", ExpectedSignal, ExpectedQuiet)
	}
	return c, nil
}

func normaliseSignal(s Signal) (Signal, error) {
	s.Module = strings.TrimSpace(s.Module)
	s.Verdict = strings.TrimSpace(s.Verdict)
	s.Subject = strings.TrimSpace(s.Subject)
	if s.Module == "" || s.Verdict == "" || s.Subject == "" {
		return Signal{}, fmt.Errorf("observed signal requires module, verdict and subject")
	}
	for _, f := range []string{s.Module, s.Verdict, s.Subject} {
		if len(f) > maxFieldLen {
			return Signal{}, fmt.Errorf("observed signal field exceeds length cap")
		}
	}
	if !validIdentity(s.Module) || !validIdentity(s.Verdict) ||
		!validIdentity(s.Subject) {
		return Signal{}, fmt.Errorf("observed signal contains invalid characters")
	}
	if s.Loud == nil {
		// Name no operator text: module names can carry
		// secrets, and errors get logged.
		return Signal{}, fmt.Errorf("observed signal requires loud")
	}
	return s, nil
}

func finishMetrics(m *Metrics) {
	// Convert before adding: int sums of extreme counts
	// could overflow and flip a defined score to
	// undefined (or negative). Float sums cannot.
	if denominator := float64(m.TruePositives) + float64(m.FalsePositives); denominator > 0 {
		value := float64(m.TruePositives) / denominator
		m.Precision = &value
	}
	if denominator := float64(m.TruePositives) + float64(m.FalseNegatives); denominator > 0 {
		value := float64(m.TruePositives) / denominator
		m.Recall = &value
	}
	if m.Precision != nil && m.Recall != nil {
		if *m.Precision+*m.Recall == 0 {
			value := 0.0
			m.F1 = &value
		} else {
			value := 2 * (*m.Precision) * (*m.Recall) / (*m.Precision + *m.Recall)
			m.F1 = &value
		}
	}
	m.HighNoise = m.FalsePositives > m.TruePositives
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Module != entries[j].Module {
			return entries[i].Module < entries[j].Module
		}
		if entries[i].Subject != entries[j].Subject {
			return entries[i].Subject < entries[j].Subject
		}
		if entries[i].CaseID != entries[j].CaseID {
			return entries[i].CaseID < entries[j].CaseID
		}
		if entries[i].Verdict != entries[j].Verdict {
			return entries[i].Verdict < entries[j].Verdict
		}
		// Scrubbing can collapse distinct entries onto
		// one sort key; Detail keeps the order total and
		// deterministic (review 2026-12-28).
		return entries[i].Detail < entries[j].Detail
	})
}

// Analyze scores observed signals against ground truth.
// Matching is exact on module+subject after trimming
// surrounding whitespace. Case sensitivity is preserved.
func Analyze(cases []Case, signals []Signal) (Report, error) {
	if len(cases) > maxCases || len(signals) > maxSignals {
		return Report{}, fmt.Errorf("calibration input exceeds size cap")
	}
	report := Report{
		Note:              ReportNote,
		Modules:           []ModuleReport{},
		FalsePositives:    []Entry{},
		FalseNegatives:    []Entry{},
		VerdictMismatches: []Entry{},
		Unlabelled:        []Entry{},
	}

	truthByKey := map[key]Case{}
	truthByID := map[string]Case{}
	for _, raw := range cases {
		c, err := normaliseCase(raw)
		if err != nil {
			return Report{}, err
		}
		if previous, ok := truthByID[c.ID]; ok {
			if previous == c {
				report.DuplicateCases++
				continue
			}
			return Report{}, fmt.Errorf("ground-truth id is reused with different content")
		}
		k := foldKey(c.Module, c.Subject)
		if previous, ok := truthByKey[k]; ok {
			// Verdict sameness is the fold, as in matching:
			// a lookalike twin of the expected verdict is
			// the same label, not a conflict (2026-12-29b);
			// a case-different spelling still conflicts.
			if previous.Expected != c.Expected ||
				verdictFold(previous.ExpectedVerdict) != verdictFold(c.ExpectedVerdict) {
				// Name no operator text (see above).
				return Report{}, fmt.Errorf("conflicting ground truth")
			}
			report.DuplicateCases++
			truthByID[c.ID] = c
			// Canonical representative: the smallest id
			// wins regardless of input order, so reversed
			// duplicates report the same CaseID/Detail.
			// (Same-id duplicates were handled above, so
			// ids here always differ.)
			if c.ID < previous.ID {
				truthByKey[k] = c
			}
			continue
		}
		truthByID[c.ID] = c
		truthByKey[k] = c
	}

	// One subject can legitimately carry several verdicts
	// from one module (raceguard duplicate-success plus
	// no-idempotency-guard on one endpoint; headerpolicy's
	// hardening set on one page). Observed signals are
	// therefore a set per module+subject, deduplicated on
	// verdict+loudness — not a hard conflict (changed
	// 2026-12-12, when the new modules' calibration set
	// hit the old error on a genuine multi-verdict
	// subject).
	observedByKey := map[key][]Signal{}
	// Set-based dedup: a linear scan per subject is
	// quadratic when one subject carries many verdicts
	// (30k same-key signals took ~1.7s).
	type signalKey struct {
		key
		verdict string
		loud    bool
	}
	seenSignals := map[signalKey]int{}
	for _, raw := range signals {
		s, err := normaliseSignal(raw)
		if err != nil {
			return Report{}, err
		}
		k := foldKey(s.Module, s.Subject)
		// The verdict dedupes under the same lookalike
		// fold as module+subject: a twin spelling of one
		// verdict is that verdict, not a second signal
		// (review 2026-12-28c).
		sk := signalKey{k, verdictFold(s.Verdict), *s.Loud}
		if idx, duplicate := seenSignals[sk]; duplicate {
			report.DuplicateSignals++
			// Canonical representative: the smallest
			// spelling wins regardless of input order,
			// as for duplicate cases and module rows.
			kept := observedByKey[k][idx]
			if s.Module < kept.Module ||
				(s.Module == kept.Module && s.Subject < kept.Subject) ||
				(s.Module == kept.Module && s.Subject == kept.Subject &&
					s.Verdict < kept.Verdict) {
				observedByKey[k][idx] = s
			}
			continue
		}
		seenSignals[sk] = len(observedByKey[k])
		observedByKey[k] = append(observedByKey[k], s)
	}
	// Deterministic verdict order inside each subject;
	// loudness breaks same-verdict ties.
	for k := range observedByKey {
		sort.Slice(observedByKey[k], func(i, j int) bool {
			if observedByKey[k][i].Verdict != observedByKey[k][j].Verdict {
				return observedByKey[k][i].Verdict < observedByKey[k][j].Verdict
			}
			return !*observedByKey[k][i].Loud && *observedByKey[k][j].Loud
		})
	}

	// Module rows aggregate under the same lookalike fold
	// as matching (review 2026-12-28): a Cyrillic twin of
	// a module is that module, not a second visually
	// identical row with split metrics. The display name
	// is the smallest spelling seen, so input order
	// cannot change it; it is scrubbed on output below.
	type moduleAgg struct {
		display string
		metrics Metrics
	}
	metricsByModule := map[string]*moduleAgg{}
	metricsFor := func(module string) *Metrics {
		k := foldKey(module, "").module
		agg := metricsByModule[k]
		if agg == nil {
			agg = &moduleAgg{display: module}
			metricsByModule[k] = agg
		} else if module < agg.display {
			agg.display = module
		}
		return &agg.metrics
	}

	// distinctVerdicts lists a subject's verdicts once
	// each (the set dedupes on verdict+loudness, so one
	// verdict can appear loud and quiet, in twin
	// spellings; the fold decides sameness, as in dedup).
	distinctVerdicts := func(set []Signal) []string {
		verdicts := make([]string, 0, len(set))
		seen := map[string]bool{}
		for _, o := range set {
			folded := verdictFold(o.Verdict)
			if !seen[folded] {
				seen[folded] = true
				verdicts = append(verdicts, o.Verdict)
			}
		}
		return verdicts
	}

	for k, c := range truthByKey {
		observedSet, found := observedByKey[k]
		moduleMetrics := metricsFor(c.Module)
		switch {
		case c.Expected == ExpectedSignal && found:
			report.Overall.TruePositives++
			moduleMetrics.TruePositives++
			if c.ExpectedVerdict != "" {
				matched := false
				verdicts := distinctVerdicts(observedSet)
				for _, o := range observedSet {
					// Case stays significant, as in
					// module/subject matching and verdict
					// dedup: the fold lowercases, so the
					// case pattern must also agree or
					// expected "Open" silently matches
					// observed "open" (2026-12-29).
					if verdictFold(o.Verdict) == verdictFold(c.ExpectedVerdict) {
						matched = true
					}
				}
				if !matched {
					report.VerdictMismatches = append(report.VerdictMismatches, Entry{
						CaseID: c.ID, Module: c.Module, Subject: c.Subject,
						Verdict: strings.Join(verdicts, ","),
						Detail:  "expected verdict " + c.ExpectedVerdict,
					})
				}
			}
		case c.Expected == ExpectedSignal && !found:
			report.Overall.FalseNegatives++
			moduleMetrics.FalseNegatives++
			report.FalseNegatives = append(report.FalseNegatives, Entry{
				CaseID: c.ID, Module: c.Module, Subject: c.Subject, Detail: c.Note,
			})
		case c.Expected == ExpectedQuiet && found:
			report.Overall.FalsePositives++
			moduleMetrics.FalsePositives++
			// Name every verdict observed on the subject,
			// as verdict mismatches do: naming only the
			// first hides the rest of the noise
			// (review 2026-12-28).
			report.FalsePositives = append(report.FalsePositives, Entry{
				CaseID: c.ID, Module: c.Module, Subject: c.Subject,
				Verdict: strings.Join(distinctVerdicts(observedSet), ","), Detail: c.Note,
			})
		default:
			report.Overall.TrueNegatives++
			moduleMetrics.TrueNegatives++
		}
	}

	for k, set := range observedByKey {
		if _, labelled := truthByKey[k]; !labelled {
			for _, s := range set {
				metricsFor(s.Module)
				// Loudness is part of signal identity
				// (the set dedupes on verdict+loudness),
				// so name it: without it, a loud and a
				// quiet variant of one verdict produced
				// two byte-identical entries and the
				// unlabelled count could not be
				// reconciled with the lines shown.
				report.Unlabelled = append(report.Unlabelled, Entry{
					Module: s.Module, Subject: s.Subject, Verdict: s.Verdict,
					Detail: fmt.Sprintf("no ground-truth case; excluded from confusion matrix (loud=%v)", *s.Loud),
				})
			}
		}
	}

	finishMetrics(&report.Overall)
	modules := make([]string, 0, len(metricsByModule))
	for module := range metricsByModule {
		modules = append(modules, module)
	}
	// Order by the scrubbed display name (what the reader
	// sees), fold key breaking ties scrubbing creates.
	sort.Slice(modules, func(i, j int) bool {
		a := scrubEntryText(metricsByModule[modules[i]].display)
		b := scrubEntryText(metricsByModule[modules[j]].display)
		if a != b {
			return a < b
		}
		return modules[i] < modules[j]
	})
	for _, module := range modules {
		agg := metricsByModule[module]
		finishMetrics(&agg.metrics)
		// Module rows are report output: scrub the name
		// as entries are scrubbed, or a secret-shaped
		// module leaks here alone (review 2026-12-28).
		report.Modules = append(report.Modules, ModuleReport{
			Module: scrubEntryText(agg.display), Metrics: agg.metrics})
	}
	for _, entries := range [][]Entry{report.FalsePositives,
		report.FalseNegatives, report.VerdictMismatches,
		report.Unlabelled} {
		for i := range entries {
			entries[i] = scrubEntry(entries[i])
		}
	}
	sortEntries(report.FalsePositives)
	sortEntries(report.FalseNegatives)
	sortEntries(report.VerdictMismatches)
	sortEntries(report.Unlabelled)
	return report, nil
}
