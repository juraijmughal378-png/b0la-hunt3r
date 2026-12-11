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
//
// Locations point at the request that produced the result: the
// URL as the artifact, "METHOD path" as a logical location.
// Results carry a stable partial fingerprint so re-runs of the
// same analysis deduplicate in Code Scanning instead of piling
// up as new alerts.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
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

// Run is one tool run.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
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

// Result is one SARIF result.
type Result struct {
	RuleID       string            `json:"ruleId"`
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
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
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
	results := []Result{}
	for _, item := range flagged {
		results = append(results, verdictResult(item))
	}
	for _, finding := range findings {
		results = append(results, exposureResult(finding))
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].RuleID != results[j].RuleID {
			return results[i].RuleID < results[j].RuleID
		}
		return fingerprintOf(results[i]) < fingerprintOf(results[j])
	})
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
			Results: results,
		}},
	}
}

// Marshal renders the log as indented JSON.
func (l *Log) Marshal() ([]byte, error) {
	return json.MarshalIndent(l, "", "  ")
}

// WriteLog builds the log and writes it to path (0644).
// The Marshal error branch is unreachable by design:
// json.MarshalIndent of a plain struct of strings/ints
// cannot fail. It is kept as a defensive return, not
// faked with a test.
func WriteLog(path string, flagged []FlaggedVerdict, findings []models.ExposureFinding) error {
	data, err := BuildLog(flagged, findings).Marshal()
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}

func verdictResult(item FlaggedVerdict) Result {
	verdict := item.Verdict
	rule, level := RuleInconclusive, "note"
	if verdict.Verdict == "policy_violation" {
		rule, level = RulePolicyViolation, "error"
	}
	message := fmt.Sprintf("%s -> object %s (expected %s): %s",
		verdict.IdentityLabel, verdict.ObjectID, verdict.Expected, verdict.Detail)
	return Result{
		RuleID:  rule,
		Level:   level,
		Message: Text{message},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: artifactURI(item.URL)}},
			LogicalLocations: []LogicalLocation{{
				Name: endpointName(item.Method, item.URL), Kind: "function"}},
		}},
		Fingerprints: map[string]string{
			"b0la/v1": fingerprint(rule, verdict.IdentityLabel, verdict.ObjectID, item.Method, item.URL),
		},
		Properties: map[string]any{
			"identity": verdict.IdentityLabel,
			"objectId": verdict.ObjectID,
			"expected": verdict.Expected,
			"verdict":  verdict.Verdict,
			"status":   item.Status,
		},
	}
}

func exposureResult(finding models.ExposureFinding) Result {
	rule := RuleExposureUndeclared
	if finding.Kind == "sensitive_field" {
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
	message := fmt.Sprintf("%s %s: field %s (%s), seen for %s, %d occurrence(s)",
		finding.Method, finding.Operation, finding.FieldPath, declared,
		strings.Join(finding.Identities, ", "), finding.Occurrences)
	return Result{
		RuleID:  rule,
		Level:   "warning",
		Message: Text{message},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: artifactURI(finding.URL)}},
			LogicalLocations: []LogicalLocation{{
				Name: endpointName(finding.Method, finding.URL), Kind: "function"}},
		}},
		Fingerprints: map[string]string{
			"b0la/v1": fingerprint(rule, finding.Operation, finding.FieldPath, finding.Method, finding.URL),
		},
		Properties: map[string]any{
			"operation":   finding.Operation,
			"fieldPath":   finding.FieldPath,
			"kind":        finding.Kind,
			"identities":  finding.Identities,
			"occurrences": finding.Occurrences,
		},
	}
}

// artifactURI renders a request URL as a SARIF artifact
// location via models.RedactURL (wave 9): token-shaped
// path segments fold to "{redacted}" and query, fragment
// and userinfo are dropped.
func artifactURI(rawURL string) string {
	return models.RedactURL(rawURL)
}

// endpointName renders "METHOD /path" for a request URL,
// with token-shaped path segments folded to "{redacted}"
// (models.RedactPath, wave 9). An unparseable or pathless
// URL renders "METHOD /" — never the raw URL, which could
// carry userinfo or a credential.
func endpointName(method, rawURL string) string {
	if parsed, err := url.Parse(rawURL); err == nil && parsed.Path != "" {
		return method + " " + models.RedactPath(parsed.Path)
	}
	return method + " /"
}

// fingerprint is the stable dedupe key for one result.
func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func fingerprintOf(r Result) string {
	return r.Fingerprints["b0la/v1"]
}
