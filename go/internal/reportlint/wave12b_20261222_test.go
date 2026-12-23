package reportlint

import (
	"bytes"
	"strings"
	"testing"
)

// Wave12B 2026-12-22 final hardening: encoded/format-split
// secrets, credential pairs outside a query string, new
// provider shapes, control/bidi/invalid-UTF-8 text,
// duplicate canonical severity counts, identity/endpoint
// normalisation, and SARIF hand-built severity/code
// folding. Fixtures are built by concatenation so no
// literal secret shape ships in source.

func TestWave12bEncodedAndSplitSecretsFlagged(t *testing.T) {
	secrets := map[string]string{
		"zw_split_github": "gh" + "p_\u200b" + strings.Repeat("aB3", 12),
		"bom_split_kw":    "pass\ufeffword=hunter2x9",
		"percent_github":  "gh" + "p%5F" + strings.Repeat("aB3", 12),
		"entity_assign":   "pass" + "word&#61;hunter2x9",
		"hex_entity_kw":   "api&#x5f;key=" + strings.Repeat("aB3x", 6),
		"refresh_token":   "refresh_" + "token=" + strings.Repeat("aB3x", 6),
		"id_token":        "id_" + "token=" + strings.Repeat("aB3x", 6),
		"bare_secret":     "sec" + "ret=" + strings.Repeat("aB3x", 6),
		"private_key_kv":  "private_" + "key=" + strings.Repeat("aB3x", 6),
		"fragment_token":  "/cb#tok" + "en=" + strings.Repeat("aB3x", 4),
		"query_secret":    "/cb?sec" + "ret=" + strings.Repeat("aB3x", 4),
		"query_auth":      "/cb?au" + "th=" + strings.Repeat("aB3x", 4),
		"jsessionid":      "/app;jsess" + "ionid=" + strings.Repeat("aB3x", 4),
		"bearer_quoted":   "Authorization: Bear" + "er \"" + strings.Repeat("aB3x.", 4) + "\"",
		"bearer_colon":    "Bear" + "er: " + strings.Repeat("aB3x.", 4),
		"bare_cookie":     "captured session=" + strings.Repeat("aB3x", 6) + " from victim",
		"sendgrid":        "SG" + "." + strings.Repeat("aB3x-_", 4) + "." + strings.Repeat("cD4y-_", 7),
		"slack_xapp":      "xap" + "p-1-" + strings.Repeat("aB3x-", 6),
		"twilio_sk":       "SK" + strings.Repeat("a1b2c3d4", 4),
	}
	for name, secret := range secrets {
		t.Run(name, func(t *testing.T) {
			doc := cleanDoc()
			doc.Body = "captured value: " + secret + " end"
			r := Lint(doc)
			if r.Pass() || !r.HasCode(CodeSecretShaped) {
				t.Fatalf("must error, got %v", codes(r))
			}
			for _, is := range r.Issues {
				if strings.Contains(is.Message, secret) ||
					strings.Contains(is.Message, "hunter2x9") {
					t.Fatalf("secret echoed in message: %q", is.Message)
				}
			}
		})
	}
}

// The prose/redaction forms of the new shapes stay clean.
func TestWave12bProseNotFlagged(t *testing.T) {
	for _, body := range []string{
		"Bearer: authentication is used on every route.",
		"The session=active cookie was not sent by the attacker.",
		"Redirect /cb?auth=basic&token=expired is refused.",
		"The client secret: rotation is required quarterly.",
		"Set ${API_KEY} in the environment; never commit it.",
		"Coverage was 100%25 of the listed routes (entity &#37;).",
		"Family emoji \U0001F468\u200d\U0001F469\u200d\U0001F467 in the client name.",
		"Line one.\r\nLine two.\nLine three.",
	} {
		doc := cleanDoc()
		doc.Body = body
		if r := Lint(doc); !r.Pass() {
			t.Errorf("prose %q false positive: %+v", body, r.Issues)
		}
	}
}

func TestWave12bControlBidiInvalidUTF8Flagged(t *testing.T) {
	for name, body := range map[string]string{
		"esc":          "clean \x1b[2JFAKE report",
		"bidi":         "clean \u202eFAKE report",
		"c1_csi":       "clean \u009b2JFAKE report",
		"invalid_utf8": "clean \xff\xfe report",
		"lone_cr":      "clean\rFAKE report",
		"nul":          "clean\x00report",
	} {
		t.Run(name, func(t *testing.T) {
			doc := cleanDoc()
			doc.Body = body
			r := Lint(doc)
			if r.Pass() || !r.HasCode(CodeControlCharacters) {
				t.Fatalf("must error %s, got %v", CodeControlCharacters, codes(r))
			}
			for _, is := range r.Issues {
				if strings.Contains(is.Message, "FAKE") {
					t.Fatalf("control payload echoed: %q", is.Message)
				}
			}
		})
	}
	// A newline in a single-line field is log injection.
	doc := cleanDoc()
	doc.Title = "Assessment\nFAKE LOG LINE"
	if r := Lint(doc); !r.HasCode(CodeControlCharacters) {
		t.Errorf("newline in title not flagged: %v", codes(r))
	}
}

func TestWave12bPlaceholderFormsFlagged(t *testing.T) {
	for _, body := range []string{
		"Prepared for ${client_name} on ${date}.",
		"Prepared for [YOUR NAME] at [Company].",
		"Prepared for %7B%7Bclient%7D%7D.",
	} {
		doc := cleanDoc()
		doc.Body = body
		if r := Lint(doc); r.Pass() || !r.HasCode(CodePlaceholderText) {
			t.Errorf("placeholder %q not flagged: %v", body, codes(r))
		}
	}
}

func TestWave12bCountsIdentityEndpointNormalisation(t *testing.T) {
	// Duplicate canonical severity keys sum before compare.
	doc := cleanDoc()
	doc.Summary.BySeverity = map[string]int{"high": 1, "HIGH": 1}
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeCountsMismatch) {
		t.Errorf("duplicate canonical counts passed: %v", codes(r))
	}
	doc.Summary.BySeverity = map[string]int{"high": 1, "informational": 0, "info": 0}
	if r := Lint(doc); !r.Pass() {
		t.Errorf("zero duplicate canonical counts false positive: %+v", r.Issues)
	}

	// Same identity behind an invisible format character.
	doc = cleanDoc()
	doc.Findings[0].AttackerIdentity = "user-a\u200b"
	if r := Lint(doc); !r.HasCode(CodeSameIdentity) {
		t.Errorf("format-split same identity passed: %v", codes(r))
	}

	// Protocol-relative endpoint warns; uppercase scheme is fine.
	doc = cleanDoc()
	doc.Findings[0].Endpoint = "//evil.example/api/invoices/1"
	if r := Lint(doc); !r.HasCode(CodeMalformedEndpoint) {
		t.Errorf("protocol-relative endpoint not warned: %v", codes(r))
	}
	doc.Findings[0].Endpoint = "HTTPS://example.com/api/invoices/1"
	if r := Lint(doc); !r.Pass() {
		t.Errorf("uppercase scheme false positive: %+v", r.Issues)
	}

	// Duplicate endpoint across slash/fragment spellings.
	doc = cleanDoc()
	second := cleanFinding()
	second.ID = "F-002"
	second.Endpoint = "/api//invoices/{id}//#detail"
	doc.Findings = append(doc.Findings, second)
	doc.Summary = SummaryClaim{TotalFindings: intp(2),
		ConfirmedFindings: intp(2), BySeverity: map[string]int{"high": 2}}
	if r := Lint(doc); !r.HasCode(CodeDuplicateEndpoint) {
		t.Errorf("slash/fragment duplicate endpoint missed: %v", codes(r))
	}
}

func TestWave12bHandBuiltResultAndSARIF(t *testing.T) {
	// Pass must not trust an unfilled Summary.
	hand := Result{Issues: []Issue{{Severity: SeverityError, Code: "x"}}}
	if hand.Pass() {
		t.Error("hand-built Result with an error issue passed")
	}

	data, err := MarshalIssuesSARIFJSON([]Issue{
		{Severity: "ERROR", Code: "Missing Fix!", FindingID: "F-1", Message: "m1"},
		{Severity: SeverityWarning, Code: "missing_fix", FindingID: "F-1", Message: "m2"},
		{Severity: SeverityError, Code: "c1", FindingID: "F-1",
			Message: "bad \u009b2J and \u200bhidden"},
	})
	if err != nil {
		t.Fatal(err)
	}
	shape := decodeSARIF(t, data)
	run := shape.Runs[0]
	// Distinct codes stay distinct rules; the folded one
	// carries a hash suffix, the real code is verbatim.
	if len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("rules merged: %+v\n%s", run.Tool.Driver.Rules, data)
	}
	levels := map[string]string{}
	for _, rule := range run.Tool.Driver.Rules {
		levels[rule.ID] = rule.DefaultConfiguration.Level
	}
	if levels["missing_fix"] != "warning" {
		t.Errorf("missing_fix rule level = %q, want warning", levels["missing_fix"])
	}
	foundFoldedError := false
	for id, level := range levels {
		if strings.HasPrefix(id, "missing_fix-") && level == "error" {
			foundFoldedError = true
		}
	}
	if !foundFoldedError {
		t.Errorf("folded ERROR code not an error rule: %v", levels)
	}
	// C1/ZWSP message redacted whole, payload not shipped.
	if bytes.Contains(data, []byte("hidden")) ||
		!bytes.Contains(data, []byte("[redacted]")) {
		t.Errorf("C1/ZWSP SARIF message not redacted:\n%s", data)
	}
	// Deterministic across input order.
	again, err := MarshalIssuesSARIFJSON([]Issue{
		{Severity: SeverityError, Code: "c1", FindingID: "F-1",
			Message: "bad \u009b2J and \u200bhidden"},
		{Severity: SeverityWarning, Code: "missing_fix", FindingID: "F-1", Message: "m2"},
		{Severity: "ERROR", Code: "Missing Fix!", FindingID: "F-1", Message: "m1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Errorf("SARIF export not order-independent:\n%s\n---\n%s", data, again)
	}
}
