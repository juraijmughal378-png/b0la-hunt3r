// Package matrixreport renders authorization-matrix rows
// (the authz-matrix command's JSON output) as a
// client-grade Markdown summary.
//
// The verification-first rule is stated on the face of
// the report: only reportable rows are findings.
// Candidates (confirmed once, or confirmed without a
// clean second run) and inconclusive rows are shown for
// triage and are never presented as confirmed issues.
//
// Pure and offline: deterministic output for the same
// inputs, no network I/O, inputs never mutated.
package matrixreport

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Row is one authorization-matrix check result. The JSON
// tags match the authz-matrix command's --json-out shape
// exactly, so its output parses straight into []Row.
type Row struct {
	Name string `json:"name"`
	// Kind is read|write|function when the matrix run
	// recorded it (2026-12-16); absent in older JSON.
	Kind            string `json:"kind,omitempty"`
	Method          string `json:"method"`
	Verdict         string `json:"verdict"`
	Class           string `json:"class,omitempty"`
	Reportable      bool   `json:"reportable"`
	Candidate       bool   `json:"candidate,omitempty"`
	CleanupVerified bool   `json:"cleanup_verified"`
	Detail          string `json:"detail"`
	DurationMillis  int64  `json:"duration_ms"`
}

// ParseRows decodes matrix rows from JSON (a JSON array
// of Row, as written by authz-matrix --json-out). An
// empty array or JSON null yields an empty, non-nil
// slice; malformed input is an error, never a partial
// result.
func ParseRows(data []byte) ([]Row, error) {
	var rows []Row
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("parse matrix rows: %w", err)
	}
	if rows == nil {
		rows = []Row{}
	}
	return rows, nil
}

// counts buckets rows the same way the authz-matrix
// command summarises them, so a row is never counted
// twice: reportable first, then candidate, then by
// verdict (inconclusive / not confirmed).
type counts struct {
	reportable   int
	candidates   int
	inconclusive int
	notConfirmed int
}

func countRows(rows []Row) counts {
	var c counts
	for _, row := range rows {
		switch {
		case row.Reportable:
			c.reportable++
		case row.Candidate:
			c.candidates++
		case verdictIs(row.Verdict, "INCONCLUSIVE"):
			c.inconclusive++
		case verdictIs(row.Verdict, "NOT_CONFIRMED"):
			c.notConfirmed++
		}
	}
	return c
}

// verdictIs compares a verdict against a canonical form
// (e.g. NOT_CONFIRMED), tolerating case and space or
// hyphen separators ("not confirmed", "not-confirmed").
func verdictIs(verdict, canonical string) bool {
	normalised := strings.ToUpper(strings.TrimSpace(verdict))
	normalised = strings.NewReplacer(" ", "_", "-", "_").Replace(normalised)
	return normalised == canonical
}

// Markdown renders the client-grade summary: title, the
// two identities the matrix ran under, outcome counts,
// the full table of checks, a findings section (with
// fix guidance) for reportable rows only, and cleanup
// warnings for any row whose cleanup was not verified.
func Markdown(rows []Row, owner, accessedAs string) string {
	c := countRows(rows)
	var b strings.Builder

	b.WriteString("# B0LA-HUNT3R authorization matrix report\n\n")
	b.WriteString("> Verification-first: a check is a **finding** only when it is\n")
	b.WriteString("> reportable — confirmed under the second-run reproduction rule.\n")
	b.WriteString("> Candidates and inconclusive checks are listed for triage and\n")
	b.WriteString("> are not confirmed issues.\n\n")

	b.WriteString("## Scope\n\n")
	fmt.Fprintf(&b, "- Owner identity: %s\n", identityOrUnspecified(owner))
	fmt.Fprintf(&b, "- Accessed as: %s\n", identityOrUnspecified(accessedAs))
	fmt.Fprintf(&b, "- Checks run: %d\n\n", len(rows))

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Reportable findings: %d\n", c.reportable)
	fmt.Fprintf(&b, "- Candidates (not reportable): %d\n", c.candidates)
	fmt.Fprintf(&b, "- Inconclusive: %d\n", c.inconclusive)
	fmt.Fprintf(&b, "- Not confirmed: %d\n", c.notConfirmed)
	fmt.Fprintf(&b, "- Total checks: %d\n\n", len(rows))

	b.WriteString("## Checks\n\n")
	if len(rows) == 0 {
		b.WriteString("No checks were recorded.\n\n")
	} else {
		b.WriteString("| Check | Method | Verdict | Class | Reportable | Candidate | Cleanup verified | Duration (ms) | Detail |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | ---: | --- |\n")
		for _, row := range rows {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %t | %t | %t | %d | %s |\n",
				cell(row.Name), cell(row.Method), cell(row.Verdict),
				cell(classOrDash(row.Class)), row.Reportable, row.Candidate,
				row.CleanupVerified, row.DurationMillis, cell(row.Detail))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings\n\n")
	findings := 0
	for _, row := range rows {
		if !row.Reportable {
			continue
		}
		findings++
		fmt.Fprintf(&b, "### %s — %s\n\n", inline(row.Name), inline(row.Method))
		fmt.Fprintf(&b, "- Verdict: %s\n", inline(row.Verdict))
		fmt.Fprintf(&b, "- Class: %s\n", inline(classOrDash(row.Class)))
		if strings.TrimSpace(row.Detail) != "" {
			fmt.Fprintf(&b, "- Evidence: %s\n", inline(row.Detail))
		}
		b.WriteString("- Fix:\n")
		b.WriteString("  - Enforce ownership in the data layer with a scoped lookup — " +
			"query by object ID **and** the authenticated owner/tenant " +
			"(e.g. `WHERE id = ? AND owner_id = ?`) — rather than fetching " +
			"the object first and checking ownership afterwards in one handler. " +
			"Apply it to every method (read, write and delete), not only the " +
			"handler that was reported.\n")
		b.WriteString("  - Return **404** for another user's object, identical to a " +
			"nonexistent object, so the response cannot be used as an " +
			"existence oracle.\n")
		b.WriteString("  - Add a two-user regression test: the owner creates the " +
			"object, a second user attempts each method against it and is " +
			"refused (404), and the owner still succeeds. Run it in CI so " +
			"the fix cannot silently regress.\n")
		b.WriteString("\n")
	}
	if findings == 0 {
		b.WriteString("No reportable findings. Candidates and inconclusive checks, " +
			"if any, still need a clean confirming run before they can be " +
			"reported as issues.\n\n")
	}

	b.WriteString("## Cleanup\n\n")
	warnings := 0
	for _, row := range rows {
		if row.CleanupVerified {
			continue
		}
		warnings++
		fmt.Fprintf(&b, "- ⚠ Cleanup not verified for **%s** (%s): the test object "+
			"may not have been restored to its original state. Verify or "+
			"restore it manually before retesting or handing the target back.",
			inline(row.Name), inline(row.Method))
		if strings.TrimSpace(row.Detail) != "" {
			fmt.Fprintf(&b, " Detail: %s", inline(row.Detail))
		}
		b.WriteString("\n")
	}
	switch {
	case warnings > 0:
		// Warnings listed above.
	case len(rows) == 0:
		b.WriteString("No checks were recorded, so there is no cleanup to verify.\n")
	default:
		b.WriteString("Cleanup verified for every check.\n")
	}

	return b.String()
}

func classOrDash(class string) string {
	if strings.TrimSpace(class) == "" {
		return "-"
	}
	return class
}

func identityOrUnspecified(identity string) string {
	if strings.TrimSpace(identity) == "" {
		return "(not specified)"
	}
	return inline(identity)
}

// cell escapes a value for a Markdown table cell: pipe
// characters are backslash-escaped so they cannot split
// the cell, and newlines become <br> so a multi-line
// detail cannot break the table row.
func cell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "<br>")
	s = strings.NewReplacer("\n", "<br>", "\r", "<br>", "|", `\|`).Replace(s)
	return s
}

// inline flattens a value for use in a heading or list
// item: newlines collapse to spaces and pipes are
// escaped, so untrusted row text cannot break the
// report structure.
func inline(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.NewReplacer("\n", " ", "\r", " ", "|", `\|`).Replace(s)
	return s
}
