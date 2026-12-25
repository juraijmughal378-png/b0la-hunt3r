package exposure

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave5zKinds(report ExposureReport) map[[2]string]bool {
	kinds := map[[2]string]bool{}
	for _, f := range report.Findings {
		kinds[[2]string{f.FieldPath, f.Kind}] = true
	}
	return kinds
}

// Wave5 Lane Z (2026-12-25): metadata names and
// empty/null/masked values were reported sensitive_field,
// overclaiming an exposure (the piileak rule). Real
// material under the same names still fires, and
// undeclared_field is unaffected.
func TestWave5ZMetadataAndMaskedNotSensitive(t *testing.T) {
	body := `{"password":null,"token":"","apiKey":"********",
		"secret":"[redacted]","hasPassword":true,
		"passwordChangedAt":"2026-01-01T00:00:00Z",
		"tokenExpiresAt":"2026-01-01","tokenType":"Bearer",
		"passwordHint":"first pet","hashAlgorithm":"sha256",
		"secretQuestion":"city?","apiKeyId":"key-123",
		"ssnLast4":"6789","cookiePolicy":"strict",
		"realPassword":"hunter2","otp":123456,
		"sessionCookie":"abc123session","jwt":"aaa.bbb.ccc",
		"signingKey":"signing-material","passwordResetToken":"reset-material"}`
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/me", 200, body),
	}, nil)
	kinds := wave5zKinds(report)
	for _, quiet := range []string{
		"password", "token", "apiKey", "secret", "hasPassword",
		"passwordChangedAt", "tokenExpiresAt", "tokenType",
		"passwordHint", "hashAlgorithm", "secretQuestion",
		"apiKeyId", "ssnLast4", "cookiePolicy",
	} {
		if kinds[[2]string{quiet, "sensitive_field"}] {
			t.Fatalf("%s reported sensitive_field: %+v", quiet, report.Findings)
		}
	}
	for _, loud := range []string{
		"realPassword", "otp", "sessionCookie", "jwt",
		"signingKey", "passwordResetToken",
	} {
		if !kinds[[2]string{loud, "sensitive_field"}] {
			t.Fatalf("%s not reported sensitive_field: %+v", loud, report.Findings)
		}
	}
}

// A writeOnly (or false-schema) property in a response
// schema declares no response field: a value present in
// the response is undeclared, not "exposed by design".
func TestWave5ZWriteOnlyNotDeclared(t *testing.T) {
	spec := map[string]any{"paths": map[string]any{
		"/api/me": map[string]any{"get": map[string]any{
			"responses": map[string]any{"200": map[string]any{
				"content": map[string]any{"application/json": map[string]any{
					"schema": map[string]any{"type": "object", "properties": map[string]any{
						"id":       map[string]any{"type": "integer"},
						"password": map[string]any{"type": "string", "writeOnly": true},
						"token":    false,
					}},
				}},
			}},
		}},
	}}
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/me", 200,
			`{"id":1,"password":"hunter2","token":"abc123"}`),
	}, spec)
	kinds := wave5zKinds(report)
	for _, field := range []string{"password", "token"} {
		if !kinds[[2]string{field, "undeclared_field"}] ||
			!kinds[[2]string{field, "sensitive_field"}] {
			t.Fatalf("%s kinds missing: %+v", field, report.Findings)
		}
		for _, f := range report.Findings {
			if f.FieldPath == field && f.Declared != nil && *f.Declared {
				t.Fatalf("%s false-covered as declared: %+v", field, f)
			}
		}
	}
	if kinds[[2]string{"id", "undeclared_field"}] {
		t.Fatalf("declared id flagged undeclared: %+v", report.Findings)
	}
}

// An AKIA key ID in a recorded URL or as a dynamic JSON
// key printed verbatim on the finding.
func TestWave5ZSecretShapeNotPrinted(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/"+secret+"/me", 200,
			`{"`+secret+`":{"password":"hunter2"}}`),
	}, nil)
	if len(report.Findings) == 0 {
		t.Fatalf("no findings: %+v", report)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.URL, secret) ||
			strings.Contains(f.FieldPath, secret) ||
			strings.Contains(f.IdentityLabel, secret) {
			t.Fatalf("secret leaked: %+v", f)
		}
	}
}
