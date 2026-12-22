package reportlint

import (
	"strings"
	"testing"
)

// Regression tests for review items R6 (2026-12-22, second
// pass): wider secret shapes, bearer prose false positives,
// and the finding id as a scanned, never-republished field.
// Fixtures are built by concatenation so no literal secret
// shape ships in source.

func TestReview2NewSecretShapesFlagged(t *testing.T) {
	secrets := map[string]string{
		"aws_temporary": "AS" + "IA" + strings.Repeat("B2", 8),
		"sk_plain":      "s" + "k-" + strings.Repeat("aB3x", 8),
		"sk_proj":       "s" + "k-" + "proj-" + strings.Repeat("aB3x", 8),
		"slack_bot":     "xo" + "xb-" + "1234567890" + "-" + strings.Repeat("Ab", 6),
		"jwt": "ey" + "J" + strings.Repeat("hbGciOi", 2) + "." +
			strings.Repeat("zdWIiOi", 2) + "." + strings.Repeat("SflKxwRJ", 2),
		"password_assign": "pass" + "word=" + "hunter2x",
		"api_key_assign":  "api" + "_key=" + "abcd1234efgh",
		"password_json":   "\"pass" + "word\": \"hunter2x\"",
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
					strings.Contains(is.Message, "hunter2x") ||
					strings.Contains(is.Message, "abcd1234efgh") {
					t.Fatalf("secret echoed in message: %q", is.Message)
				}
			}
		})
	}
}

func TestReview2BearerProseNotFlagged(t *testing.T) {
	for _, body := range []string{
		"Bearer authentication is used on every route.",
		"The bearer credentials were rotated after the test.",
		"Bearer token was redacted from the evidence pack.",
		"A bearer scheme header is required; none was sent.",
	} {
		doc := cleanDoc()
		doc.Body = body
		if r := Lint(doc); r.HasCode(CodeSecretShaped) {
			t.Fatalf("bearer prose %q false positive: %+v", body, r.Issues)
		}
	}
	// A token-like value after bearer still errors.
	doc := cleanDoc()
	doc.Body = "Authorization: Bear" + "er " + strings.Repeat("aB3.", 6)
	if r := Lint(doc); !r.HasCode(CodeSecretShaped) {
		t.Fatalf("bearer token not flagged: %v", codes(r))
	}
}

func TestReview2CredentialAssignmentProseNotFlagged(t *testing.T) {
	for _, body := range []string{
		"pass" + "word=[redacted] in the captured request.",
		"pass" + "word=changeme is the shipped default to rotate.",
		"api" + "_key=${API_KEY} is read from the environment.",
		"A pass" + "word: authentication is required for login.",
		"The pass" + "word: required field was missing.",
	} {
		doc := cleanDoc()
		doc.Body = body
		if r := Lint(doc); r.HasCode(CodeSecretShaped) {
			t.Fatalf("assignment prose %q false positive: %+v", body, r.Issues)
		}
	}
}

func TestReview2RejectedProseDoesNotMaskLaterSecret(t *testing.T) {
	// Vetting rejects the first match in the field; the
	// search must continue to a real one after it.
	doc := cleanDoc()
	doc.Body = "Bearer authentication was used; captured: Bear" + "er " +
		strings.Repeat("aB3.", 6)
	if r := Lint(doc); !r.HasCode(CodeSecretShaped) {
		t.Fatalf("later bearer token masked by prose: %v", codes(r))
	}
	doc = cleanDoc()
	doc.Body = "pass" + "word=[redacted] but also pass" + "word=" + "hunter2x"
	if r := Lint(doc); !r.HasCode(CodeSecretShaped) {
		t.Fatalf("later assignment masked by redaction: %v", codes(r))
	}
}

func TestReview2FindingIDScannedAndNotRepublished(t *testing.T) {
	fake := "gh" + "p_" + strings.Repeat("aB3", 12)
	doc := cleanDoc()
	doc.Findings[0].ID = fake
	r := Lint(doc)
	if !r.HasCode(CodeSecretShaped) {
		t.Fatalf("secret-shaped finding id not flagged: %+v", r.Issues)
	}
	for _, is := range r.Issues {
		if strings.Contains(is.Message, fake) || strings.Contains(is.FindingID, fake) {
			t.Fatalf("finding id secret republished: %+v", is)
		}
		if is.Code == CodeSecretShaped &&
			(is.FindingID != "[redacted]" ||
				!strings.Contains(is.Message, "findings[[redacted]].id")) {
			t.Fatalf("secret id issue not redacted/located: %+v", is)
		}
	}

	// A placeholder id errors the same way, redacted.
	doc = cleanDoc()
	doc.Findings[0].ID = "TO" + "DO"
	r = Lint(doc)
	if !r.HasCode(CodePlaceholderText) {
		t.Fatalf("placeholder finding id not flagged: %+v", r.Issues)
	}
	for _, is := range r.Issues {
		if strings.Contains(is.Message, "TO"+"DO") || is.FindingID == "TO"+"DO" {
			t.Fatalf("placeholder id republished: %+v", is)
		}
	}
}
