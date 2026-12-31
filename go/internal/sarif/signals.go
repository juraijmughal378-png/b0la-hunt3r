package sarif

import (
	"sort"
	"strings"
)

// SignalInput is one unified-roll-up signal, normalised by
// the caller so this package stays free of the signals
// package (which would import-cycle).
type SignalInput struct {
	Module      string
	Verdict     string
	Subject     string
	Detail      string
	Remediation string
	Loud        bool
}

// signalRulePart normalises one module/verdict spelling to
// a rule-ID part: upper-case, non-alphanumerics folded to
// single underscores, bounded, never empty. Spellings that
// differ only in case or separators ("admin-path",
// "admin_path", "ADMIN PATH") share one rule.
func signalRulePart(s string) string {
	cleaned := strings.ToUpper(cleanSingleLine(s, 64))
	var b strings.Builder
	lastUnderscore := true
	for _, r := range cleaned {
		if ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
		} else if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "UNKNOWN"
	}
	return out
}

// signalRuleID derives a stable SARIF rule ID from the
// module and verdict: BOLA_SIGNAL_<MODULE>_<VERDICT>.
func signalRuleID(module, verdict string) string {
	return "BOLA_SIGNAL_" + signalRulePart(module) + "_" + signalRulePart(verdict)
}

// BuildSignalLog builds a SARIF log from roll-up signals.
// Mapping is conservative: a loud signal is "warning", a
// lesser signal is "note", and nothing here is ever
// "error" — signals are not findings, and the rule text
// says so. Rules are generated per module+verdict pair
// actually present, sorted; results carry stable
// fingerprints for Code Scanning deduplication. Every
// input field is scrubbed and canonicalised (wave 53), so
// secret-shaped material, padding and input ordering
// cannot reach or change the output.
func BuildSignalLog(inputs []SignalInput) *Log {
	omitted := 0
	if len(inputs) > maxScanResults {
		omitted = len(inputs) - maxScanResults
		inputs = inputs[:maxScanResults]
	}
	ruleByID := map[string]Rule{}
	results := []Result{}
	for _, in := range inputs {
		module := neutraliseClaimLabel(cleanLabel(in.Module, "unknown"))
		verdict := neutraliseClaimLabel(cleanLabel(in.Verdict, "unknown"))
		ruleID := signalRuleID(module, verdict)
		level := "note"
		if in.Loud {
			level = "warning"
		}
		if existing, ok := ruleByID[ruleID]; !ok {
			// Rule text derives from the normalised parts
			// only, so colliding spellings and input order
			// cannot change it.
			modulePart := strings.ToLower(signalRulePart(module))
			verdictPart := strings.ToLower(signalRulePart(verdict))
			ruleByID[ruleID] = Rule{
				ID:   ruleID,
				Name: "Signal_" + signalRulePart(module) + "_" + signalRulePart(verdict),
				ShortDescription: Text{
					"Access-control signal " + verdictPart + " from the " + modulePart +
						" inventory — a reason to verify, not a finding."},
				FullDescription: Text{
					"B0LA-HUNT3R signals are deterministic shapes in recorded traffic that " +
						"deserve verification. A signal becomes a finding only when the " +
						"oracle confirms it under the second-run reproduction rule."},
				DefaultConfiguration: Configuration{Level: level},
			}
		} else if levelRank(level) > levelRank(existing.DefaultConfiguration.Level) {
			// A rule shared by loud and quiet signals
			// defaults to the louder level, whichever
			// arrived first.
			existing.DefaultConfiguration.Level = level
			ruleByID[ruleID] = existing
		}
		detail := cleanFreeText(in.Detail, maxDetailLen)
		if strings.TrimSpace(detail) == "" {
			detail = "signal recorded; verify before treating as a finding"
		}
		message := detail
		if remediation := cleanFreeText(in.Remediation, maxDetailLen); strings.TrimSpace(remediation) != "" {
			message += " Fix if confirmed: " + remediation
		}
		artifact, logical := subjectParts(in.Subject)
		results = append(results, Result{
			RuleID:  ruleID,
			Kind:    "fail",
			Level:   level,
			Message: Text{message},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: artifact},
					Region:           &Region{StartLine: 1}},
				LogicalLocations: []LogicalLocation{{
					Name: logical, Kind: "function"}},
			}},
			Fingerprints: map[string]string{
				"b0la/v1": fingerprint(ruleID, logical, artifact),
			},
			Properties: map[string]any{
				"module":  module,
				"verdict": verdict,
				"subject": logical,
				"loud":    in.Loud,
				// Lane AG 2026-12-24: machine-readable
				// honesty — a signal is never an
				// authenticated finding.
				"isFinding":            false,
				"authenticatedFinding": false,
			},
		})
	}
	rules := make([]Rule, 0, len(ruleByID))
	for _, rule := range ruleByID {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	results = sortAndDedupeResults(results)
	// Lane E 2026-12-23: ruleIndex against the sorted
	// rules array, matching marshal-time normalisation.
	ruleIndexByID := make(map[string]int, len(rules))
	for i, rule := range rules {
		ruleIndexByID[rule.ID] = i
	}
	for i := range results {
		if idx, ok := ruleIndexByID[results[i].RuleID]; ok {
			results[i].RuleIndex = &idx
		}
	}
	return &Log{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:           "B0LA-HUNT3R",
				Version:        ToolVersion,
				InformationURI: "https://github.com/juraijmughal378-png/b0la-hunt3r",
				Rules:          rules,
				FullDescription: Text{
					"The verification-first BOLA / access-control testing agent. No finding without proof."},
			}},
			Results:    results,
			Properties: truncationProperties(omitted, 0, 0),
		}},
	}
}

// WriteSignalLog builds the signal log and writes it to
// path (0600, atomic). The Marshal error branch is unreachable
// by design: json.MarshalIndent of a plain struct of
// strings/ints cannot fail. It is kept as a defensive
// return, not faked with a test.
func WriteSignalLog(path string, inputs []SignalInput) error {
	data, err := BuildSignalLog(inputs).Marshal()
	if err != nil {
		return err
	}
	return writeLogFile(path, append(data, '\n'))
}
