// Package sarif exports B0LA-HUNT3R analysis results as a SARIF
// 2.1.0 log, the format GitHub Code Scanning and most CI systems
// ingest.
//
// Why now (it was Week 7 polish in the plan): the consumers
// already exist. `analyze` verdicts are the flagship output, and
// the companies the commercial bar targets run their tooling in
// CI — AuthProbe gates CI on findings, idotaku exports SARIF,
// and the author's own HTTP Auditor Ultra already emits SARIF
// 2.1.0. A machine-readable findings format is also what Week
// 7's client-grade reports will format; emitting it now means
// that week formats data instead of designing it.
//
// The mapping is conservative, in line with the project's
// discipline:
//
//   - A policy_violation verdict (expected denied, success
//     status, the object's content actually returned) is the one
//     BOLA signal the pipeline stands behind, so it maps to
//     SARIF level "error". It is still NOT a Finding — that word
//     belongs to the Week 4 oracle — and the rule text says so.
//   - An inconclusive verdict maps to "note": worth a human's
//     glance, claimed as nothing more.
//   - Exposure findings map to "warning": they name field paths
//     only, never values, exactly as the exposure scan reports
//     them.
//   - Every result carries machine-readable honesty properties
//     (lane AJ 2026-12-24, matching signals SARIF):
//     isFinding=false and authenticatedFinding=false. Analyze
//     verdicts and exposure observations come from recorded
//     traffic; nothing here has passed the oracle's second-run
//     reproduction rule, and no pack manifest/signature is
//     checked, so no result may be read as an authenticated
//     finding however loud its level.
//
// Locations point at the request that produced the result: the
// URL as the artifact, "METHOD path" as a logical location.
// Results carry a stable partial fingerprint so re-runs of the
// same analysis deduplicate in Code Scanning instead of piling
// up as new alerts.
package sarif

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// ToolVersion mirrors the CLI's version constant (main.go).
const ToolVersion = "0.1.0"

// Rule IDs for the results this package emits.
const (
	RulePolicyViolation    = "BOLA_POLICY_VIOLATION"
	RuleInconclusive       = "BOLA_INCONCLUSIVE"
	RuleExposureUndeclared = "API3_EXPOSURE_UNDECLARED_FIELD"
	RuleExposureSensitive  = "API3_EXPOSURE_SENSITIVE_FIELD"
)

// FlaggedVerdict is one non-as_expected access verdict plus the
// exchange that produced it — the input `analyze` already has in
// hand for its flagged-verdicts section.
type FlaggedVerdict struct {
	Verdict models.AccessVerdict
	Method  string
	URL     string
	Status  int
}

// Log is a SARIF 2.1.0 log: the subset of the schema this
// package emits, with the field order the spec examples use.
type Log struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []Run  `json:"runs"`
}

// Run is one tool run. Properties carries the lane J
// truncation disclosure when a cap omitted results,
// runs or rules (see normalizeLog); absent on a complete
// log, so a consumer can tell partial from whole.
type Run struct {
	Tool       Tool           `json:"tool"`
	Results    []Result       `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Tool is the tool component object.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes the tool that produced the log.
type Driver struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	InformationURI  string `json:"informationUri"`
	Rules           []Rule `json:"rules"`
	FullDescription Text   `json:"fullDescription"`
}

// Rule is one reporting descriptor.
type Rule struct {
	ID                   string        `json:"id"`
	Name                 string        `json:"name"`
	ShortDescription     Text          `json:"shortDescription"`
	FullDescription      Text          `json:"fullDescription"`
	DefaultConfiguration Configuration `json:"defaultConfiguration"`
}

// Configuration is a SARIF reporting configuration object; its
// Level is the result level the rule produces by default.
type Configuration struct {
	Level string `json:"level"`
}

// Text is a SARIF message object in its simplest form.
type Text struct {
	Text string `json:"text"`
}

// Result is one SARIF result. RuleIndex, when set, is
// the index of RuleID in the run's rules array (lane E
// 2026-12-23: code-scanning consumers resolve the rule
// through it, and marshal-time normalisation recomputes
// it after sorting rules, so a stale index cannot ship).
// Kind is "fail" for every result this package emits.
type Result struct {
	RuleID       string            `json:"ruleId"`
	RuleIndex    *int              `json:"ruleIndex,omitempty"`
	Kind         string            `json:"kind,omitempty"`
	Level        string            `json:"level"`
	Message      Text              `json:"message"`
	Locations    []Location        `json:"locations"`
	Fingerprints map[string]string `json:"partialFingerprints"`
	Properties   map[string]any    `json:"properties"`
}

// Location is where the result was observed: the request.
type Location struct {
	PhysicalLocation PhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []LogicalLocation `json:"logicalLocations"`
}

// PhysicalLocation names the request URL as the artifact.
// Region carries startLine >= 1 (lane E 2026-12-23):
// code-scanning ingestion drops or rejects a physical
// location with no region, even when the artifact is a
// request URL rather than a source file.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// Region is the SARIF region subset this package emits.
type Region struct {
	StartLine int `json:"startLine"`
}

// ArtifactLocation is a URI reference.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// LogicalLocation names the endpoint ("METHOD path").
type LogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func rules() []Rule {
	return []Rule{
		{
			ID:   RulePolicyViolation,
			Name: "PolicyViolation",
			ShortDescription: Text{
				"A non-owner identity received an object's content the access matrix expected to be denied."},
			FullDescription: Text{
				"The expected-access matrix (derived from the ownership map) expected this identity to be denied the object, yet the recorded exchange shows a success status with the object's content actually returned. This is the BOLA signal: it classifies one observed access, and becomes a Finding only when the oracle confirms it under the second-run reproduction rule."},
			DefaultConfiguration: Configuration{Level: "error"},
		},
		{
			ID:   RuleInconclusive,
			Name: "InconclusiveVerdict",
			ShortDescription: Text{
				"An observed access the access matrix could not decide."},
			FullDescription: Text{
				"The observation neither matches the expected-access matrix nor violates it: a success status without the object's content, an error or redirect, expected access that was refused, or no expectation for the pair. Recorded for a human's glance; claimed as nothing more."},
			DefaultConfiguration: Configuration{Level: "note"},
		},
		{
			ID:   RuleExposureUndeclared,
			Name: "ExcessiveDataExposureUndeclaredField",
			ShortDescription: Text{
				"A response field the operation's declared schema does not declare."},
			FullDescription: Text{
				"OWASP API3 excessive data exposure, read side: the response carries a field its OpenAPI response schema never declares. The finding names the field path only, never a value."},
			DefaultConfiguration: Configuration{Level: "warning"},
		},
		{
			ID:   RuleExposureSensitive,
			Name: "ExcessiveDataExposureSensitiveField",
			ShortDescription: Text{
				"A response field whose name marks it as a credential or secret."},
			FullDescription: Text{
				"OWASP API3 excessive data exposure, read side: the field's name marks it as credential-like material in a read response. The finding names the field path only, never a value."},
			DefaultConfiguration: Configuration{Level: "warning"},
		},
	}
}

// BuildLog builds the SARIF log for a set of flagged verdicts
// and exposure findings. Either input may be empty; the log's
// results array is then empty, never null. Results are sorted
// (rule, URL, object/field) so the same analysis always renders
// the same log.
func BuildLog(flagged []FlaggedVerdict, findings []models.ExposureFinding) *Log {
	// Lane J 2026-12-31: the scan cap is disclosed, not
	// silent — omitted input is recorded on the run and
	// normalizeLog carries it into the marshalled log.
	omitted := 0
	if len(flagged) > maxScanResults {
		omitted += len(flagged) - maxScanResults
		flagged = flagged[:maxScanResults]
	}
	if len(findings) > maxScanResults {
		omitted += len(findings) - maxScanResults
		findings = findings[:maxScanResults]
	}
	results := []Result{}
	for _, item := range flagged {
		results = append(results, verdictResult(item))
	}
	for _, finding := range findings {
		results = append(results, exposureResult(finding))
	}
	results = sortAndDedupeResults(results)
	return &Log{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:           "B0LA-HUNT3R",
				Version:        ToolVersion,
				InformationURI: "https://github.com/juraijmughal378-png/b0la-hunt3r",
				Rules:          rules(),
				FullDescription: Text{
					"The verification-first BOLA / access-control testing agent. No finding without proof."},
			}},
			Results:    results,
			Properties: truncationProperties(omitted, 0, 0),
		}},
	}
}

// Marshal renders the log as indented JSON. The log is
// normalised first (wave 53): even a hand-built or nil Log
// marshals to a structurally valid, secret-free SARIF
// document, never "null".
func (l *Log) Marshal() ([]byte, error) {
	if l == nil {
		l = &Log{}
	}
	return json.MarshalIndent(l, "", "  ")
}

// MarshalJSON makes encoding/json itself safe (wave30):
// json.Marshal(log) normalises exactly like Marshal, so
// a hand-built Log cannot bypass the scrub by choosing
// the standard entry point. The alias prevents recursion.
func (l Log) MarshalJSON() ([]byte, error) {
	type logAlias Log
	return json.Marshal((*logAlias)(normalizeLog(&l)))
}

// writeLogFile writes via a same-directory temp file and
// rename at 0600: a SARIF log is client data at rest, a
// crash must not tear it, an existing file's loose mode
// must not survive, and a planted symlink at path must
// not redirect the write onto its target.
func writeLogFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".sarif-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// WriteLog builds the log and writes it to path (0600,
// atomic). The Marshal error branch is unreachable by design:
// json.MarshalIndent of a plain struct of strings/ints
// cannot fail. It is kept as a defensive return, not
// faked with a test.
func WriteLog(path string, flagged []FlaggedVerdict, findings []models.ExposureFinding) error {
	data, err := BuildLog(flagged, findings).Marshal()
	if err != nil {
		return err
	}
	return writeLogFile(path, append(data, '\n'))
}

// ruleIndexPtr is the index of id in rules(), for the
// struct form BuildLog returns; Marshal recomputes it
// after normalisation sorts the rules.
func ruleIndexPtr(id string) *int {
	for i, rule := range rules() {
		if rule.ID == id {
			idx := i
			return &idx
		}
	}
	return nil
}

func verdictResult(item FlaggedVerdict) Result {
	verdict := item.Verdict
	verdictName := cleanEnum(verdict.Verdict, map[string]bool{
		"policy_violation": true, "inconclusive": true, "as_expected": true,
	}, "inconclusive")
	rule, level := RuleInconclusive, "note"
	if verdictName == "policy_violation" {
		rule, level = RulePolicyViolation, "error"
	}
	identity := cleanLabel(verdict.IdentityLabel, "unknown")
	objectID := cleanLabel(verdict.ObjectID, "unknown")
	expected := cleanEnum(verdict.Expected, map[string]bool{
		"allowed": true, "denied": true, "unknown": true,
	}, "unknown")
	detail := cleanFreeText(verdict.Detail, maxDetailLen)
	if strings.TrimSpace(detail) == "" {
		detail = "no detail recorded"
	}
	method := cleanMethod(item.Method)
	uri := artifactURI(item.URL)
	message := fmt.Sprintf("%s -> object %s (expected %s): %s",
		identity, objectID, expected, detail)
	return Result{
		RuleID:    rule,
		RuleIndex: ruleIndexPtr(rule),
		Kind:      "fail",
		Level:     level,
		Message:   Text{message},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: uri},
				Region:           &Region{StartLine: 1}},
			LogicalLocations: []LogicalLocation{{
				Name: endpointName(method, item.URL), Kind: "function"}},
		}},
		Fingerprints: map[string]string{
			"b0la/v1": fingerprint(rule, identity, objectID, method, uri),
		},
		Properties: map[string]any{
			"identity": identity,
			"objectId": objectID,
			"expected": expected,
			"verdict":  verdictName,
			"status":   clampStatus(item.Status),
			// Lane AJ 2026-12-24: an analysis verdict,
			// even policy_violation at error level, is
			// not an oracle-confirmed or authenticated
			// finding.
			"isFinding":            false,
			"authenticatedFinding": false,
		},
	}
}

func exposureResult(finding models.ExposureFinding) Result {
	kind := cleanEnum(finding.Kind, map[string]bool{
		"undeclared_field": true, "sensitive_field": true,
	}, "undeclared_field")
	rule := RuleExposureUndeclared
	if kind == "sensitive_field" {
		rule = RuleExposureSensitive
	}
	declared := "no schema to judge by"
	if finding.Declared != nil {
		if *finding.Declared {
			declared = "declared by the spec (exposed by design)"
		} else {
			declared = "not declared by the spec"
		}
	}
	method := cleanMethod(finding.Method)
	operation := cleanOperation(finding.Operation)
	fieldPath := cleanLabel(finding.FieldPath, "unknown")
	identities, identitiesOmitted := cleanIdentities(finding.Identities)
	occurrences := clampOccurrences(finding.Occurrences)
	uri := artifactURI(finding.URL)
	message := fmt.Sprintf("%s %s: field %s (%s), seen for %s, %d occurrence(s)",
		method, operation, fieldPath, declared,
		strings.Join(identities, ", "), occurrences)
	return Result{
		RuleID:    rule,
		RuleIndex: ruleIndexPtr(rule),
		Kind:      "fail",
		Level:     "warning",
		Message:   Text{message},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: uri},
				Region:           &Region{StartLine: 1}},
			LogicalLocations: []LogicalLocation{{
				Name: endpointName(method, finding.URL), Kind: "function"}},
		}},
		Fingerprints: map[string]string{
			"b0la/v1": fingerprint(rule, operation, fieldPath, method, uri),
		},
		Properties: map[string]any{
			"operation":   operation,
			"fieldPath":   fieldPath,
			"kind":        kind,
			"identities":  identities,
			"occurrences": occurrences,
			// Set below when the identity cap omitted
			// entries; absent on a complete list.
			"identitiesOmitted": identitiesOmitted,
			// Lane AJ 2026-12-24: a field-path exposure
			// observation is not an oracle-confirmed or
			// authenticated finding.
			"isFinding":            false,
			"authenticatedFinding": false,
		},
	}
}
