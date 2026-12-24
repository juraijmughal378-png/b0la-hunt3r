package reportlint

// Lane E 2026-12-23: secret-echo shapes the earlier waves
// missed (connection strings, bare token/passphrase
// assignments, more provider prefixes, signed-URL params,
// encoded/fullwidth spellings) and SARIF correctness
// (PascalCase rule name, ruleIndex, region, kind, dedupe,
// level-stable fingerprint, placeholder-span redaction).
// Fake secrets are assembled at runtime only.

import (
	"encoding/json"
	"strings"
	"testing"
)

func laneESecret() string { return strings.Repeat("aB3x", 8) } // 32 chars

func laneEDoc(body string) Document {
	return Document{Title: "Report", Body: body}
}

func TestLaneEExtraSecretShapes(t *testing.T) {
	secret := laneESecret()
	cases := map[string]string{
		"postgres url":    "db at postgres://svc:" + secret + "@db.example/app",
		"mysql url":       "mysql://svc:" + secret + "@db.example/app",
		"mongodb srv url": "mongodb+srv://svc:" + secret + "@cluster.example/app",
		"redis no user":   "redis://:" + secret + "@cache.example:6379/0",
		"amqp url":        "amqp://svc:" + secret + "@mq.example/vhost",
		"azure account":   "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + secret + "==;EndpointSuffix=core.windows.net",
		"azure sas":       "SharedAccessSignature=sr=x&sig=" + secret,
		"stripe webhook":  "whsec_" + secret,
		"docker pat":      "dckr_pat_" + secret,
		"huggingface":     "hf_" + secret,
		"google oauth":    "ya29." + secret,
		"google oauth cs": "GOCSPX-" + secret,
		"groq":            "gsk_" + secret,
		"supabase":        "sbp_" + secret,
		"shopify":         "shpat_" + secret,
		"digitalocean":    "dop_v1_" + secret,
		"telegram bot":    "123456789:AA" + secret,
		"auth token":      "Authorization: Token " + secret,
		"auth apikey":     "Authorization: ApiKey " + secret,
		"bare token":      "token: " + secret,
		"passphrase":      "passphrase=" + secret,
		"pwd":             "pwd=" + secret,
		"signed url sig":  "https://files.example/x?sig=" + secret,
		"amz signature":   "https://files.example/x?X-Amz-Signature=" + secret,
		"connection str":  "connection_string=" + secret,
		"webhook secret":  "webhook_secret=" + secret,
	}
	for name, body := range cases {
		res := Lint(laneEDoc(body))
		if !res.HasCode(CodeSecretShaped) {
			t.Errorf("%s: no secret_shaped_string issue in %+v", name, res.Issues)
		}
		for _, is := range res.Issues {
			if strings.Contains(is.Message, secret) || strings.Contains(is.FindingID, secret) {
				t.Errorf("%s: issue echoes the secret value", name)
			}
		}
	}
}

func TestLaneEExtraSecretShapesProseStaysClean(t *testing.T) {
	for name, body := range map[string]string{
		"token expired":     "the token: expired sessions were rejected",
		"passphrase policy": "passphrase: required for all operators",
		"example db url":    "postgres://user:password@db.example/app",
		"redacted account":  "AccountKey=[redacted]",
		"short webhook":     "whsec_short",
		"sig state":         "sig=expired",
		"query state words": "Redirect /cb?auth=basic&token=<redacted> is refused.",
	} {
		if res := Lint(laneEDoc(body)); res.HasCode(CodeSecretShaped) {
			t.Errorf("%s: prose flagged as secret: %+v", name, res.Issues)
		}
	}
}

func TestLaneEEncodedSecretSpellings(t *testing.T) {
	secret := laneESecret()
	gh := "ghp_" + secret
	cases := map[string]string{
		"json unicode escape": `\u0067hp_` + secret,
		"hex escape":          `\x67hp_` + secret,
		"percent":             "%67hp_" + secret,
		"double percent":      "%2567hp_" + secret,
		"numeric entity":      "&#103;hp_" + secret,
		"named entity equals": "password&equals;" + secret,
		"fullwidth":           "ｇｈｐ＿" + secret,
		"variation selector":  "ghp_\ufe0f" + secret,
		"tag char split":      "ghp_\U000e0067" + secret,
		"raw control":         gh,
	}
	for name, body := range cases {
		if res := Lint(laneEDoc(body)); !res.HasCode(CodeSecretShaped) {
			t.Errorf("%s: encoded secret not flagged: %+v", name, res.Issues)
		}
	}
}

type laneESARIF struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Kind      string `json:"kind"`
			Level     string `json:"level"`
			Message   struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region *struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			Fingerprints map[string]string `json:"partialFingerprints"`
		} `json:"results"`
	} `json:"runs"`
}

func laneEMarshalSARIF(t *testing.T, issues []Issue) laneESARIF {
	t.Helper()
	raw, err := MarshalIssuesSARIFJSON(issues)
	if err != nil {
		t.Fatal(err)
	}
	var log laneESARIF
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	return log
}

func TestLaneESARIFCorrectness(t *testing.T) {
	issues := []Issue{
		{Severity: SeverityWarning, Code: CodeMissingTaxonomyFamily, FindingID: "F-1", Message: "no taxonomy"},
		{Severity: SeverityError, Code: CodeMissingFix, FindingID: "F-1", Message: "no fix"},
		// Exact duplicate: must collapse to one result.
		{Severity: SeverityError, Code: CodeMissingFix, FindingID: "F-1", Message: "no fix"},
	}
	log := laneEMarshalSARIF(t, issues)
	rules := log.Runs[0].Tool.Driver.Rules
	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2 after dedupe", len(results))
	}
	for _, rule := range rules {
		if strings.Contains(rule.Name, "_") || rule.Name == "" {
			t.Errorf("rule %q name %q is not PascalCase", rule.ID, rule.Name)
		}
	}
	for _, res := range results {
		if res.RuleIndex == nil || *res.RuleIndex < 0 || *res.RuleIndex >= len(rules) ||
			rules[*res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %q ruleIndex %v does not point at its rule", res.RuleID, res.RuleIndex)
		}
		if res.Kind != "fail" {
			t.Errorf("result %q kind = %q, want fail", res.RuleID, res.Kind)
		}
		if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.Region == nil ||
			res.Locations[0].PhysicalLocation.Region.StartLine < 1 {
			t.Errorf("result %q has no region.startLine >= 1", res.RuleID)
		}
	}
}

func TestLaneESARIFFingerprintStableAcrossLevel(t *testing.T) {
	warn := laneEMarshalSARIF(t, []Issue{
		{Severity: SeverityWarning, Code: CodeMissingFix, FindingID: "F-1", Message: "no fix"},
	})
	errLog := laneEMarshalSARIF(t, []Issue{
		{Severity: SeverityError, Code: CodeMissingFix, FindingID: "F-1", Message: "no fix"},
	})
	w := warn.Runs[0].Results[0].Fingerprints["b0la/reportlint/v1"]
	e := errLog.Runs[0].Results[0].Fingerprints["b0la/reportlint/v1"]
	if w == "" || w != e {
		t.Errorf("fingerprint changed with level: %q vs %q", w, e)
	}
}

func TestLaneESARIFPlaceholderSpanRedacted(t *testing.T) {
	secret := laneESecret()
	for _, msg := range []string{
		"[your password is " + secret + "]",
		"<client token " + secret + ">",
		"${client_secret_" + secret + "}",
		"[insert " + secret + "]",
	} {
		log := laneEMarshalSARIF(t, []Issue{
			{Severity: SeverityError, Code: CodePlaceholderText, FindingID: "F-1", Message: msg},
		})
		if got := log.Runs[0].Results[0].Message.Text; strings.Contains(got, secret) {
			t.Errorf("placeholder span message leaked: %q", got)
		}
	}
	// Lint's own placeholder message (bare word, redacted
	// location) must survive.
	log := laneEMarshalSARIF(t, []Issue{
		{Severity: SeverityError, Code: CodePlaceholderText, FindingID: "F-1",
			Message: "placeholder text at findings[F-1].description [redacted]"},
	})
	if got := log.Runs[0].Results[0].Message.Text; !strings.Contains(got, "placeholder text at") {
		t.Errorf("lint placeholder message was over-redacted: %q", got)
	}
}
