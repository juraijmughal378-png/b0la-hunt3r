package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/reportlint"
)

// cmdReportLint wires internal/reportlint as the
// `report-lint` subcommand: a deterministic quality gate
// over a finished client report document (JSON file)
// before delivery. Every CONFIRMED finding must carry
// deterministic proof and a fix recommendation, summary
// counts must agree with the finding list, and no
// placeholder text or secret-shaped string may ship.
//
// Output is human-readable text by default, the --json
// view, or --sarif: the reportlint SARIF 2.1.0 log
// (Result.MarshalSARIFJSON) for CI / code scanning.
// --json and --sarif are mutually exclusive.
//
// Exit codes: 0 pass (warnings allowed), 1 lint errors
// found, 2 usage/input error. File contents are never
// echoed: parse failures report a fixed message, and
// reportlint itself reports secret-shaped matches by
// redacted location only.
const reportLintUsage = "usage: b0la-hunt3r report-lint [--json|--sarif] <report.json>"

// reportLintDocumentJSON is the on-disk shape. The
// reportlint package structs carry no JSON tags (plain
// input shape), so the snake_case file format is defined
// here and mapped field by field.
type reportLintDocumentJSON struct {
	Title            string                  `json:"title"`
	Client           string                  `json:"client"`
	ExecutiveSummary string                  `json:"executive_summary"`
	Body             string                  `json:"body"`
	Summary          reportLintSummaryJSON   `json:"summary"`
	Findings         []reportLintFindingJSON `json:"findings"`
}

type reportLintSummaryJSON struct {
	TotalFindings     *int           `json:"total_findings"`
	ConfirmedFindings *int           `json:"confirmed_findings"`
	BySeverity        map[string]int `json:"by_severity"`
}

type reportLintFindingJSON struct {
	ID                   string   `json:"id"`
	Title                string   `json:"title"`
	Class                string   `json:"class"`
	Action               string   `json:"action"`
	Verdict              string   `json:"verdict"`
	Rule                 string   `json:"rule"`
	Severity             string   `json:"severity"`
	Endpoint             string   `json:"endpoint"`
	OwnerIdentity        string   `json:"owner_identity"`
	AttackerIdentity     string   `json:"attacker_identity"`
	CanaryProof          bool     `json:"canary_proof"`
	SecondCleanRun       bool     `json:"second_clean_run"`
	UnauthenticatedCtrl  bool     `json:"unauthenticated_control"`
	EvidenceRefs         []string `json:"evidence_refs"`
	FixRecommendation    string   `json:"fix_recommendation"`
	TaxonomyFamily       string   `json:"taxonomy_family"`
	SharedByDesign       bool     `json:"shared_by_design"`
	AnalystDowngradeNote string   `json:"analyst_downgrade_note"`
	Description          string   `json:"description"`
	// CleanupVerified / IntegrityLabel (2026-12-26):
	// pointers so absent (not supplied to the gate)
	// stays distinct from supplied false/empty.
	CleanupVerified *bool   `json:"cleanup_verified"`
	IntegrityLabel  *string `json:"integrity_label"`
}

func (d reportLintDocumentJSON) toDocument() reportlint.Document {
	doc := reportlint.Document{
		Title:            d.Title,
		Client:           d.Client,
		ExecutiveSummary: d.ExecutiveSummary,
		Body:             d.Body,
		Summary: reportlint.SummaryClaim{
			TotalFindings:     d.Summary.TotalFindings,
			ConfirmedFindings: d.Summary.ConfirmedFindings,
			BySeverity:        d.Summary.BySeverity,
		},
	}
	for _, f := range d.Findings {
		doc.Findings = append(doc.Findings, reportlint.Finding{
			ID:                   f.ID,
			Title:                f.Title,
			Class:                f.Class,
			Action:               f.Action,
			Verdict:              f.Verdict,
			Rule:                 f.Rule,
			Severity:             f.Severity,
			Endpoint:             f.Endpoint,
			OwnerIdentity:        f.OwnerIdentity,
			AttackerIdentity:     f.AttackerIdentity,
			CanaryProof:          f.CanaryProof,
			SecondCleanRun:       f.SecondCleanRun,
			UnauthenticatedCtrl:  f.UnauthenticatedCtrl,
			EvidenceRefs:         f.EvidenceRefs,
			FixRecommendation:    f.FixRecommendation,
			TaxonomyFamily:       f.TaxonomyFamily,
			SharedByDesign:       f.SharedByDesign,
			AnalystDowngradeNote: f.AnalystDowngradeNote,
			Description:          f.Description,
			CleanupVerified:      f.CleanupVerified,
			IntegrityLabel:       f.IntegrityLabel,
		})
	}
	return doc
}

// reportLintView is the --json shape: snake_case, issues
// in the package's sorted order (errors first, then
// code, finding id, message).
type reportLintView struct {
	Pass bool `json:"pass"`
	// Lane BD 2026-12-24: lint is a shape gate over the
	// supplied JSON; a pass does not verify authenticity
	// or oracle confirmation (proof fields are claims in
	// the document, not checked evidence).
	AuthenticityVerified bool                  `json:"authenticity_verified"`
	Note                 string                `json:"note"`
	Summary              reportLintSummaryView `json:"summary"`
	Issues               []reportLintIssueView `json:"issues"`
}

// reportLintHonestyNote is stated on the face of both
// formats (lane BD 2026-12-24).
const reportLintHonestyNote = "shape gate over the supplied report JSON only: " +
	"a pass does not verify authenticity (no pack manifest or signature " +
	"was checked) and does not confirm findings; proof fields are claims " +
	"in the document. Authenticated findings travel as evidence packs " +
	"verified with verify-pack (and --signature with an out-of-band " +
	"public key)."

type reportLintSummaryView struct {
	Findings int `json:"findings"`
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Total    int `json:"total"`
}

type reportLintIssueView struct {
	Severity  string `json:"severity"`
	Code      string `json:"code"`
	FindingID string `json:"finding_id"`
	Message   string `json:"message"`
}

func cmdReportLint(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	asJSON := false
	asSARIF := false
	var files []string
	for _, a := range argv {
		switch a {
		case "--json":
			if asJSON || asSARIF {
				fmt.Fprintln(stderr, reportLintUsage)
				return 2
			}
			asJSON = true
		case "--sarif":
			if asSARIF || asJSON {
				fmt.Fprintln(stderr, reportLintUsage)
				return 2
			}
			asSARIF = true
		default:
			if strings.HasPrefix(a, "--") {
				// Never echo the argument: an unknown
				// --flag=value would write the value to
				// stderr/logs.
				fmt.Fprintln(stderr, reportLintUsage)
				return 2
			}
			files = append(files, a)
		}
	}
	if len(files) != 1 {
		fmt.Fprintln(stderr, reportLintUsage)
		return 2
	}
	raw, err := readFileCapped(files[0], 8<<20)
	if err != nil {
		// Generic message only: readFileCapped's error
		// carries the file path, which the sibling
		// commands deliberately never echo to logs
		// (review 2026-12-22).
		fmt.Fprintln(stderr, "ERROR: cannot read input file")
		return 2
	}
	var in reportLintDocumentJSON
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	// Second-decode trailing check: dec.More() is false
	// for a trailing "]"/"}", which was silently accepted
	// before the 2026-12-22 review.
	var extra any
	if err := dec.Decode(&in); err != nil || dec.Decode(&extra) != io.EOF {
		// Fixed message only: decoder errors can quote
		// field names from the file, and file contents
		// (which may carry secrets) are never echoed.
		fmt.Fprintln(stderr, "ERROR: invalid report document JSON")
		return 2
	}
	res := reportlint.Lint(in.toDocument())
	if asSARIF {
		data, err := res.MarshalSARIFJSON()
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		if _, err := stdout.Write(append(data, '\n')); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else if asJSON {
		view := reportLintView{
			Pass:                 res.Pass(),
			AuthenticityVerified: false,
			Note:                 reportLintHonestyNote,
			Summary: reportLintSummaryView{
				Findings: res.Summary.Findings,
				Errors:   res.Summary.Errors,
				Warnings: res.Summary.Warnings,
				Total:    res.Summary.Total,
			},
			Issues: make([]reportLintIssueView, 0, len(res.Issues)),
		}
		for _, is := range res.Issues {
			view.Issues = append(view.Issues, reportLintIssueView{
				Severity:  string(is.Severity),
				Code:      is.Code,
				FindingID: is.FindingID,
				Message:   is.Message,
			})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(view); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		verdict := "PASS"
		if !res.Pass() {
			verdict = "FAIL"
		}
		fmt.Fprintf(stdout, "Report lint: %s\n", verdict)
		fmt.Fprintf(stdout, "  note: %s\n", reportLintHonestyNote)
		fmt.Fprintf(stdout, "  findings=%d errors=%d warnings=%d total=%d\n",
			res.Summary.Findings, res.Summary.Errors,
			res.Summary.Warnings, res.Summary.Total)
		for _, is := range res.Issues {
			finding := is.FindingID
			if finding == "" {
				finding = "-"
			}
			// FindingID and Message can carry input
			// text; control/format characters must not
			// reach the terminal raw (log/escape
			// injection, review 2026-12-22).
			fmt.Fprintf(stdout, "  [%s] %s %s: %s\n",
				is.Severity, is.Code,
				reportLintCell(finding), reportLintCell(is.Message))
		}
	}
	if !res.Pass() {
		return 1
	}
	return 0
}

// reportLintCell replaces control and format characters
// (terminal escapes, newlines, bidi overrides) in text
// bound for the human-readable output and bounds its
// length, so an untrusted report file cannot inject log
// lines or flood the terminal.
func reportLintCell(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 512 {
		s = string(r[:512]) + "..."
	}
	return s
}
