package sarif

import (
	"os"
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

// signalRuleID derives a stable SARIF rule ID from the
// module and verdict: BOLA_SIGNAL_<MODULE>_<VERDICT>.
func signalRuleID(module, verdict string) string {
	normalise := func(s string) string {
		return strings.ToUpper(strings.NewReplacer("-", "_", " ", "_").Replace(s))
	}
	return "BOLA_SIGNAL_" + normalise(module) + "_" + normalise(verdict)
}

// BuildSignalLog builds a SARIF log from roll-up signals.
// Mapping is conservative: a loud signal is "warning", a
// lesser signal is "note", and nothing here is ever
// "error" — signals are not findings, and the rule text
// says so. Rules are generated per module+verdict pair
// actually present, sorted; results carry stable
// fingerprints for Code Scanning deduplication.
func BuildSignalLog(inputs []SignalInput) *Log {
	ruleByID := map[string]Rule{}
	results := []Result{}
	for _, in := range inputs {
		ruleID := signalRuleID(in.Module, in.Verdict)
		level := "note"
		if in.Loud {
			level = "warning"
		}
		if _, ok := ruleByID[ruleID]; !ok {
			ruleByID[ruleID] = Rule{
				ID:   ruleID,
				Name: "Signal_" + in.Module,
				ShortDescription: Text{
					"Access-control signal " + in.Verdict + " from the " + in.Module +
						" inventory — a reason to verify, not a finding."},
				FullDescription: Text{
					"B0LA-HUNT3R signals are deterministic shapes in recorded traffic that " +
						"deserve verification. A signal becomes a finding only when the " +
						"oracle confirms it under the second-run reproduction rule."},
				DefaultConfiguration: Configuration{Level: level},
			}
		}
		message := in.Detail
		if in.Remediation != "" {
			message += " Fix if confirmed: " + in.Remediation
		}
		results = append(results, Result{
			RuleID:  ruleID,
			Level:   level,
			Message: Text{message},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: in.Subject}},
				LogicalLocations: []LogicalLocation{{
					Name: in.Subject, Kind: "function"}},
			}},
			Fingerprints: map[string]string{
				"b0la/v1": fingerprint(ruleID, in.Module, in.Verdict, in.Subject),
			},
			Properties: map[string]any{
				"module":  in.Module,
				"verdict": in.Verdict,
				"subject": in.Subject,
				"loud":    in.Loud,
			},
		})
	}
	rules := make([]Rule, 0, len(ruleByID))
	for _, rule := range ruleByID {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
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
				Rules:          rules,
				FullDescription: Text{
					"The verification-first BOLA / access-control testing agent. No finding without proof."},
			}},
			Results: results,
		}},
	}
}

// WriteSignalLog builds the signal log and writes it to
// path (0644). The Marshal error branch is unreachable
// by design: json.MarshalIndent of a plain struct of
// strings/ints cannot fail. It is kept as a defensive
// return, not faked with a test.
func WriteSignalLog(path string, inputs []SignalInput) error {
	data, err := BuildSignalLog(inputs).Marshal()
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}
