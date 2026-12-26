package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// SARIF renders the pack as a SARIF 2.1.0 log with a
// single run and a single result, for ingestion by code
// scanning dashboards (GitHub code scanning, DefectDojo,
// and similar). It is built only from the already-redacted
// proof contract, so the raw canary marker and auth values
// can never appear: the marker is carried as its SHA-256
// hash in the result properties, and the accessed URL is
// scrubbed of userinfo and credential-shaped query values.
//
// SARIF refuses anything that is not a confirmed finding
// with an accessed exchange to point at — an empty or
// unconfirmed pack must not produce a dashboard result.
// Review 2026-12-26: the bar is the whole proof
// contract, not an overclaim subset. Lane M's subset
// still exported a class-mislabelled title/OWASP pair,
// a credential-bearing accessed URL, a v1 label over v2
// fields and an out-of-scope URL as a level=error
// confirmed finding; a dashboard result is a finding
// claim, so it must clear the same contract Build
// enforces. Problems are withheld: they quote pack
// values, and the error lands in logs.
func (p Pack) SARIF() ([]byte, error) {
	c := p.Contract
	if c.Oracle.Verdict != proofcontract.VerdictConfirmed {
		// Lane E 2026-12-23: never echo the verdict — a
		// hand-mutated pack can carry secret-shaped text
		// there, and the error lands in logs.
		return nil, fmt.Errorf("sarif export requires a confirmed finding (verdict withheld)")
	}
	if proofcontract.IsNonConfirmingRule(
		proofcontract.NormalizeRuleName(c.Oracle.Rule)) {
		// Lane AY 2026-12-24: confirmed beside a known
		// non-confirming rule is a relabelled pack — the
		// oracle downgraded or refused, so no dashboard
		// result. The rule is withheld like the verdict.
		return nil, fmt.Errorf("sarif export requires a confirmed finding (rule withheld)")
	}
	if strings.TrimSpace(c.Finding.Title) == "" {
		return nil, fmt.Errorf("sarif export requires a finding title")
	}
	var accessed *proofcontract.Exchange
	for i := range c.Exchanges {
		if c.Exchanges[i].Role == proofcontract.RoleAccessed {
			accessed = &c.Exchanges[i]
			break
		}
	}
	if accessed == nil || strings.TrimSpace(accessed.URL) == "" {
		return nil, fmt.Errorf("sarif export requires an accessed exchange with a URL")
	}
	if err := sarifPackBar(c, accessed); err != nil {
		return nil, err
	}
	if res := proofcontract.Validate(c); !res.Valid {
		return nil, fmt.Errorf("sarif export requires a pack that clears the proof contract (problems withheld)")
	}

	toolName := c.Tool.Name
	if toolName == "" {
		toolName = ToolName
	}
	toolVersion := c.Tool.Version
	if toolVersion == "" {
		toolVersion = ToolVersion
	}
	ruleID := sarifRuleID(c)
	uri := scrubEvidenceURL(accessed.URL)

	message := sarifText(c.Finding.Title)
	if detail := strings.TrimSpace(sarifText(c.Oracle.Detail)); detail != "" && detail != message {
		message += " — " + detail
	}

	ruleName := "BrokenObjectLevelAuthorization"
	if sarifIsFunctionLevel(c) {
		ruleName = "BrokenFunctionLevelAuthorization"
	}
	rule := sarifRule{
		ID:               ruleID,
		Name:             ruleName,
		ShortDescription: sarifMessage{Text: sarifShortDescription(c)},
		DefaultConfig:    sarifDefaultConfiguration{Level: "error"},
		Properties: map[string]any{
			"tags":     sarifTags(c),
			"severity": sarifText(c.Finding.Severity),
			"owasp":    sarifText(c.Finding.OWASP),
			"cwe":      sarifText(c.Finding.CWE),
		},
	}
	if strings.TrimSpace(c.Remediation) != "" {
		rule.Help = &sarifMessage{Text: sarifText(c.Remediation)}
	}
	if detail := strings.TrimSpace(c.Oracle.Detail); detail != "" {
		rule.FullDescription = &sarifMessage{Text: sarifText(detail)}
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:    sarifText(toolName),
				Version: sarifText(toolVersion),
				Rules:   []sarifRule{rule},
			}},
			Results: []sarifResult{{
				RuleID:    ruleID,
				RuleIndex: 0,
				Level:     "error",
				Kind:      "fail",
				Message:   sarifMessage{Text: message},
				Locations: []sarifLocation{{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: uri},
						Region:           &sarifRegion{StartLine: 1},
					},
				}},
				PartialFingerprints: map[string]string{
					"b0la-hunt3r/v1": sarifFingerprint(ruleID, uri, c),
				},
				Properties: sarifProperties(c, accessed),
			}},
		}},
	}
	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// sarifProperties carries the pack's binding facts for
// dashboards: legacy marker hash plus, when the pack
// records them (schema v2), proof kind/field, generated-at,
// actual reproduction count and write cleanup outcome.
// Every string passes sarifText, so a hand-mutated pack
// still cannot leak a marker or credential through SARIF.
func sarifProperties(c proofcontract.Pack, accessed *proofcontract.Exchange) map[string]any {
	props := map[string]any{
		"owner":            sarifText(c.Identities.Owner),
		"accessedAs":       sarifText(c.Identities.AccessedAs),
		"markerSha256":     sarifText(c.Canary.MarkerSHA256),
		"proofValueSha256": sarifText(c.ProofValueSHA256()),
		"verdict":          sarifText(c.Oracle.Verdict),
		"oracleRule":       sarifText(c.Oracle.Rule),
		"severity":         sarifText(c.Finding.Severity),
		"owasp":            sarifText(c.Finding.OWASP),
		"cwe":              sarifText(c.Finding.CWE),
		"method":           sarifText(accessed.Method),
		"status":           accessed.Status,
		"reproductionRuns": c.Reproduction.Runs,
		"schemaVersion":    c.SchemaVersion,
	}
	if c.Proof != nil {
		props["proofKind"] = sarifText(c.Proof.Kind)
		if c.Proof.Field != "" {
			props["proofField"] = sarifText(c.Proof.Field)
		}
	}
	// Lane AG 2026-12-24: this export renders the
	// in-memory contract only — no manifest or signature
	// was checked, so a dashboard must not read the
	// result as an authenticated finding.
	props["packAuthenticity"] = "not verified by this export: rendered from the in-memory proof contract; pack manifest/signature not checked — verify with verify-pack (and --signature with an out-of-band public key) before treating as authenticated"
	if c.GeneratedAt != "" || len(c.Reproduction.RunTimestamps) > 0 {
		props["timestampsAttestation"] = "generatedAt/reproductionRunTimestamps are the generating tool's attestation inside the pack, not independently verified"
	}
	if c.GeneratedAt != "" {
		props["generatedAt"] = sarifText(c.GeneratedAt)
	}
	if len(c.Reproduction.RunTimestamps) > 0 {
		stamps := make([]string, len(c.Reproduction.RunTimestamps))
		for i, ts := range c.Reproduction.RunTimestamps {
			stamps[i] = sarifText(ts)
		}
		props["reproductionRunTimestamps"] = stamps
	}
	if c.Write != nil {
		props["writeMethod"] = sarifText(c.Write.Method)
		props["writePreStateSha256"] = sarifText(c.Write.PreStateSHA256)
		props["writePostStateSha256"] = sarifText(c.Write.PostStateSHA256)
		props["cleanupVerified"] = c.Write.CleanupVerified
	}
	return props
}

var sarifHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// sarifPackBar is the finding bar a hand-assembled or
// mutated pack must still clear before it becomes a
// dashboard result (lane M 2026-12-25: SARIF checked
// only verdict/rule/title/accessed-URL, so a pack
// mutated to one run, second run unconfirmed, owner ==
// accessed-as, bogus severity and a non-hash proof
// still exported as a level=error confirmed finding).
// It is deliberately the overclaim core, not the whole
// proof contract: scope/redaction/remediation shape
// stays Validate's job, and a pack Build produced
// clears this by construction. Reasons never quote
// pack values.
func sarifPackBar(c proofcontract.Pack, accessed *proofcontract.Exchange) error {
	if c.SchemaVersion != proofcontract.LegacySchemaVersion &&
		c.SchemaVersion != proofcontract.SchemaVersion {
		return fmt.Errorf("sarif export requires a schema v1 or v2 pack")
	}
	if c.Reproduction.Runs < 2 || !c.Reproduction.SecondRunConfirmed {
		return fmt.Errorf("sarif export requires a second confirmed reproduction")
	}
	owner := strings.TrimSpace(c.Identities.Owner)
	accessedAs := strings.TrimSpace(c.Identities.AccessedAs)
	if owner == "" || accessedAs == "" ||
		proofcontract.FoldIdentityLabel(owner) ==
			proofcontract.FoldIdentityLabel(accessedAs) {
		return fmt.Errorf("sarif export requires two distinct identities")
	}
	if !strings.EqualFold(strings.TrimSpace(accessed.Identity), accessedAs) {
		return fmt.Errorf("sarif export requires the accessed exchange to be made as the accessed-as identity")
	}
	switch strings.ToLower(strings.TrimSpace(c.Finding.Severity)) {
	case "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("sarif export requires a known severity")
	}
	if !sarifHashRe.MatchString(c.Canary.MarkerSHA256) {
		return fmt.Errorf("sarif export requires the proof value bound by SHA-256 hash")
	}
	if c.Proof != nil {
		switch c.Proof.Kind {
		case proofcontract.ProofKindCanaryMarker,
			proofcontract.ProofKindPrivateValue,
			proofcontract.ProofKindStateChange:
		default:
			return fmt.Errorf("sarif export requires a known proof kind")
		}
		if c.Proof.ValueSHA256 != c.Canary.MarkerSHA256 {
			return fmt.Errorf("sarif export requires one proof binding (proof hash must equal the canary slot)")
		}
	}
	return nil
}

// sarifText masks canary markers and credential-shaped
// text in any contract value before export, so even a
// hand-assembled or mutated Pack cannot leak through
// SARIF properties, help or message text. Format/bidi
// characters and Unicode line separators fold to
// spaces (lane M, parity with the HTML report): a
// dashboard rendering the message must not be visually
// reordered by a label.
func sarifText(s string) string {
	s = scrubCredentialText(replay.MaskCanaries(s))
	return strings.Map(func(r rune) rune {
		if r == 0x85 || r == '\u2028' || r == '\u2029' ||
			isReportInvisibleRune(r) {
			return ' '
		}
		return r
	}, s)
}

// sarifRuleID names the rule after the deterministic
// oracle rule that confirmed the finding, prefixed by
// the proven class: a BFLA pack is never labelled BOLA.
func sarifRuleID(c proofcontract.Pack) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(sarifText(c.Oracle.Rule)) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	suffix := strings.Trim(b.String(), "-_")
	if suffix == "" {
		suffix = proofcontract.VerdictConfirmed
	}
	prefix := "BOLA-"
	if sarifIsFunctionLevel(c) {
		prefix = "BFLA-"
	}
	return prefix + suffix
}

// sarifFingerprint gives dashboards a stable identity for
// the finding across runs without exposing the raw marker.
func sarifFingerprint(ruleID, uri string, c proofcontract.Pack) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		ruleID, uri, c.Identities.Owner, c.Identities.AccessedAs, c.Canary.MarkerSHA256,
	}, "\n")))
	return hex.EncodeToString(sum[:])
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string                    `json:"id"`
	Name             string                    `json:"name,omitempty"`
	ShortDescription sarifMessage              `json:"shortDescription"`
	FullDescription  *sarifMessage             `json:"fullDescription,omitempty"`
	Help             *sarifMessage             `json:"help,omitempty"`
	DefaultConfig    sarifDefaultConfiguration `json:"defaultConfiguration"`
	Properties       map[string]any            `json:"properties,omitempty"`
}

type sarifDefaultConfiguration struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Kind                string            `json:"kind,omitempty"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// sarifIsFunctionLevel reports whether the pack's OWASP
// mapping is the function-level category, in any honest
// spelling the contract accepts (case, padding, free-text
// suffix). Review 2026-12-26: the exact "API5:2023"
// comparison labelled a lowercase/padded/suffixed BFLA
// pack as BOLA in the rule id, name, description and
// tags.
func sarifIsFunctionLevel(c proofcontract.Pack) bool {
	return strings.HasPrefix(
		strings.ToUpper(strings.TrimSpace(c.Finding.OWASP)), "API5:2023")
}

// sarifShortDescription names the proven class: a
// function-level (BFLA) pack must never be described
// as an object-level (BOLA) result in a dashboard.
func sarifShortDescription(c proofcontract.Pack) string {
	if sarifIsFunctionLevel(c) {
		return "Broken function level authorization (BFLA): a low-privilege identity achieved a privileged function"
	}
	return "Broken object level authorization (BOLA): one identity reached another identity's private object"
}

func sarifTags(c proofcontract.Pack) []string {
	if sarifIsFunctionLevel(c) {
		return []string{"security", "bfla", "access-control"}
	}
	return []string{"security", "bola", "access-control"}
}
