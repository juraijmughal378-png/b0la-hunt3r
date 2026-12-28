package sarif

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 third pass: empty-message repair
// checked == "" only, so a whitespace-only message,
// rule full description, verdict detail or signal
// detail shipped blank — cleanFreeText preserves
// whitespace, so "   " dodged every fallback.
func TestReview20261228cWhitespaceOnlyTextRepaired(t *testing.T) {
	log := &Log{Runs: []Run{{
		Tool: Tool{Driver: Driver{Rules: []Rule{{
			ID: "CUSTOM_RULE", Name: "CustomRule",
			ShortDescription:     Text{"observed shape"},
			FullDescription:      Text{"  \n\t "},
			DefaultConfiguration: Configuration{Level: "warning"},
		}}}},
		Results: []Result{{
			RuleID: "CUSTOM_RULE", Kind: "fail", Level: "warning",
			Message: Text{"   \n\t"},
		}},
	}}}
	data, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	if !strings.Contains(out, `"text": "result recorded"`) {
		t.Errorf("whitespace-only message not repaired:\n%s", out)
	}
	if !strings.Contains(out, `"text": "observed shape"`) ||
		strings.Contains(out, `"text": "  \n\t "`) {
		t.Errorf("whitespace-only full description not repaired:\n%s", out)
	}

	built := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			Verdict: "inconclusive", IdentityLabel: "bob",
			ObjectID: "1", Expected: "unknown", Detail: "  \t ",
		},
		Method: "GET", URL: "https://lab.example/api/notes/1", Status: 200,
	}}, nil)
	if msg := built.Runs[0].Results[0].Message.Text; !strings.Contains(msg, "no detail recorded") {
		t.Errorf("whitespace-only verdict detail message = %q, want no-detail fallback", msg)
	}

	signals := BuildSignalLog([]SignalInput{{
		Module: "adminpath", Verdict: "privileged_route_open",
		Subject: "GET /admin", Detail: " \n ", Remediation: "  ",
	}})
	if msg := signals.Runs[0].Results[0].Message.Text; msg != "signal recorded; verify before treating as a finding" {
		t.Errorf("whitespace-only signal detail message = %q, want fallback with no blank remediation", msg)
	}

	// Positive controls: real text, including internal
	// whitespace, is preserved.
	good := BuildSignalLog([]SignalInput{{
		Module: "adminpath", Verdict: "privileged_route_open",
		Subject: "GET /admin", Detail: "observed  shape",
		Remediation: "require ownership",
	}})
	if msg := good.Runs[0].Results[0].Message.Text; msg != "observed  shape Fix if confirmed: require ownership" {
		t.Errorf("ordinary signal message changed: %q", msg)
	}
}
