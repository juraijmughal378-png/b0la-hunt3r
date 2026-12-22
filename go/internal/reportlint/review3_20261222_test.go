package reportlint

import (
	"encoding/json"
	"strings"
	"testing"
)

// Review3 2026-12-22: verdict, severity and by_severity
// keys are free text that shipped unscanned — a secret
// pasted there produced no secret_shaped_string error.
func TestReview3EnumFieldsScanned(t *testing.T) {
	secret := "ghp_" + "1234567890ABCDEFGHIJ1234"
	doc := Document{
		Title: "Report",
		Summary: SummaryClaim{
			BySeverity: map[string]int{secret: 1},
		},
		Findings: []Finding{{
			ID: "F-1", Verdict: secret, Severity: secret,
			Endpoint: "/api/orders/1",
		}},
	}
	res := Lint(doc)
	locations := map[string]bool{}
	for _, is := range res.Issues {
		if strings.Contains(is.Message+is.FindingID, secret) {
			t.Errorf("secret republished in issue %+v", is)
		}
		if is.Code == CodeSecretShaped {
			locations[is.Message] = true
		}
	}
	for _, want := range []string{
		"summary.by_severity", "findings[F-1].verdict",
		"findings[F-1].severity",
	} {
		found := false
		for msg := range locations {
			if strings.Contains(msg, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no secret_shaped_string at %s; issues=%+v", want, res.Issues)
		}
	}
}

// A finding id becomes the SARIF artifact URI: traversal,
// absolute-path, URL, control-char and oversized ids must
// not ride into locations/properties verbatim.
func TestReview3SARIFLocationSanitised(t *testing.T) {
	for _, id := range []string{
		"../../etc/passwd", "/etc/passwd",
		"https://evil.example/x", "a\x1b[2Jb",
		"a\u202eb", strings.Repeat("A", 5000),
	} {
		data, err := MarshalIssuesSARIFJSON([]Issue{{
			Severity: SeverityError, Code: CodeMissingEndpoint,
			FindingID: id, Message: "endpoint is empty",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), id) {
			t.Errorf("raw finding id %q in SARIF output", id[:min(20, len(id))])
		}
		var log struct {
			Runs []struct {
				Results []struct {
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &log); err != nil {
			t.Fatal(err)
		}
		uri := log.Runs[0].Results[0].Locations[0].
			PhysicalLocation.ArtifactLocation.URI
		if !strings.HasPrefix(uri, "finding-") || len(uri) > 32 {
			t.Errorf("uri = %q, want bounded finding-<hash>", uri)
		}
	}
	// Normal slug ids pass verbatim, deterministically.
	for range 2 {
		data, err := MarshalIssuesSARIFJSON([]Issue{{
			Severity: SeverityError, Code: CodeMissingEndpoint,
			FindingID: "F-001", Message: "endpoint is empty",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"uri": "F-001"`) {
			t.Errorf("slug id not verbatim in SARIF: %s", data)
		}
	}
}
