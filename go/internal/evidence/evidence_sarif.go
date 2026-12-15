package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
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
func (p Pack) SARIF() ([]byte, error) {
	c := p.Contract
	if c.Oracle.Verdict != proofcontract.VerdictConfirmed {
		return nil, fmt.Errorf("sarif export requires a confirmed finding, got verdict %q", c.Oracle.Verdict)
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

	toolName := c.Tool.Name
	if toolName == "" {
		toolName = ToolName
	}
	toolVersion := c.Tool.Version
	if toolVersion == "" {
		toolVersion = ToolVersion
	}
	ruleID := sarifRuleID(c.Oracle.Rule)
	uri := sarifScrubURL(accessed.URL)

	message := c.Finding.Title
	if detail := strings.TrimSpace(c.Oracle.Detail); detail != "" && detail != message {
		message += " — " + detail
	}

	rule := sarifRule{
		ID:               ruleID,
		ShortDescription: sarifMessage{Text: "Broken object level authorization (BOLA): one identity reached another identity's private object"},
		DefaultConfig:    sarifDefaultConfiguration{Level: "error"},
		Properties: map[string]any{
			"tags":     []string{"security", "bola", "access-control"},
			"severity": c.Finding.Severity,
			"owasp":    c.Finding.OWASP,
			"cwe":      c.Finding.CWE,
		},
	}
	if strings.TrimSpace(c.Remediation) != "" {
		rule.Help = &sarifMessage{Text: c.Remediation}
	}
	if detail := strings.TrimSpace(c.Oracle.Detail); detail != "" {
		rule.FullDescription = &sarifMessage{Text: detail}
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:    toolName,
				Version: toolVersion,
				Rules:   []sarifRule{rule},
			}},
			Results: []sarifResult{{
				RuleID:  ruleID,
				Level:   "error",
				Kind:    "fail",
				Message: sarifMessage{Text: message},
				Locations: []sarifLocation{{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: uri},
						Region:           &sarifRegion{StartLine: 1},
					},
				}},
				PartialFingerprints: map[string]string{
					"b0la-hunt3r/v1": sarifFingerprint(ruleID, uri, c),
				},
				Properties: map[string]any{
					"owner":        c.Identities.Owner,
					"accessedAs":   c.Identities.AccessedAs,
					"markerSha256": c.Canary.MarkerSHA256,
					"verdict":      c.Oracle.Verdict,
					"oracleRule":   c.Oracle.Rule,
					"severity":     c.Finding.Severity,
					"owasp":        c.Finding.OWASP,
					"cwe":          c.Finding.CWE,
					"method":       accessed.Method,
					"status":       accessed.Status,
				},
			}},
		}},
	}
	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// sarifRuleID names the rule after the deterministic oracle
// rule that confirmed the finding (the contract carries no
// separate finding class), e.g. BOLA-canary_marker_match.
func sarifRuleID(oracleRule string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(oracleRule) {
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
	return "BOLA-" + suffix
}

// sarifScrubURL keeps the accessed URL usable as a SARIF
// location while removing anything credential-shaped:
// userinfo, canary markers, and sensitive query values.
func sarifScrubURL(raw string) string {
	raw = replay.MaskCanaries(strings.TrimSpace(raw))
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	if q := u.Query(); len(q) > 0 {
		for key := range q {
			lower := strings.ToLower(key)
			for _, needle := range []string{"token", "auth", "password", "secret", "api_key", "apikey", "key", "canary", "marker", "session", "cookie"} {
				if strings.Contains(lower, needle) {
					q.Set(key, "REDACTED")
					break
				}
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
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
