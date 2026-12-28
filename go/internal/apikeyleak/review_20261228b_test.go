package apikeyleak

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: credentials embedded in
// connection-string / basic-auth URLs, Authorization
// header spellings in bodies, base32 and separator-spelled
// hex encodings, and two distinct-prefix provider shapes
// (Linear, Square). Fake values are assembled at runtime.

func TestReview20261228bConnectionStringAndAuthHeader(t *testing.T) {
	pass := "Zq9W8e7R6" + "t5Y4u3I2"
	for name, body := range map[string]string{
		"postgres":  `{"db":"postgres://svcuser:` + pass + `@db.example.test:5432/app"}`,
		"mongodb":   `{"db":"mongodb+srv://svcuser:` + pass + `@cluster.example.test/app"}`,
		"mysql":     `{"db":"mysql://svcuser:` + pass + `@db.example.test/app"}`,
		"redis":     `{"db":"redis://default:` + pass + `@cache.example.test:6379"}`,
		"amqp":      `{"db":"amqp://svcuser:` + pass + `@mq.example.test/vhost"}`,
		"https bas": `{"u":"https://svcuser:` + pass + `@api.example.test/x"}`,
		"auth basic": "Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte("svcuser:"+pass)),
		"auth bearer": "Authorization: Bearer " + "Mn8Bv7Cx6Za5" + "Lk4Jh3Gf2Ds1Qw9",
		"auth bearer json": `{"authorization":"Bearer ` +
			"Mn8Bv7Cx6Za5" + "Lk4Jh3Gf2Ds1Qw9" + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody {
			t.Errorf("%s: entries = %+v, want one served credential", name, entries)
		}
		if len(entries) == 1 && (strings.Contains(entries[0].Detail(), pass) ||
			strings.Contains(entries[0].Endpoint, pass)) {
			t.Errorf("%s: detail/endpoint leaks password", name)
		}
	}
	// Ownership: alice sends the connection string, bob is
	// served the bare password under a label — same value.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/cfg", 200,
			`{"db":"postgres://svcuser:`+pass+`@db.example.test/app"}`, ""),
		ex("bob", "GET", "https://api.example.test/cfg", 200, "",
			`{"api_key":"`+pass+`"}`),
	})
	if !review28Has(entries, VerdictCrossIdentityServed, PatternLabelledSecret) {
		t.Errorf("connection-string ownership = %+v, want cross-identity", entries)
	}
	// Positive controls: userinfo without a password, a
	// placeholder/short password, a bearer JWT (jwtalg's
	// axis) and a short bearer stay quiet.
	jwt := "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxIn0.signaturepart"
	for name, body := range map[string]string{
		"no password":  `{"u":"https://svcuser@api.example.test/x"}`,
		"placeholder":  `{"db":"postgres://svcuser:example-password@db.example.test/app"}`,
		"short pass":   `{"db":"postgres://svcuser:short@db.example.test/app"}`,
		"bearer jwt":   "Authorization: Bearer " + jwt,
		"bearer short": "Authorization: Bearer abc123",
		"basic nopass": "Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte("svcuser")),
		"plain url": `{"u":"https://api.example.test/path?next=/home"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
		})
		if len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228bBase32AndSeparatedHex(t *testing.T) {
	key := "ghp_" + strings.Repeat("Q7", 18)
	hexKey := hex.EncodeToString([]byte(key))
	var spaced, coloned, byteList []string
	for i := 0; i+2 <= len(hexKey); i += 2 {
		spaced = append(spaced, hexKey[i:i+2])
		coloned = append(coloned, hexKey[i:i+2])
		byteList = append(byteList, "0x"+hexKey[i:i+2])
	}
	for name, encoded := range map[string]string{
		"base32":       base32.StdEncoding.EncodeToString([]byte(key)),
		"base32 nopad": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(key)),
		"hex spaced":   strings.Join(spaced, " "),
		"hex colon":    strings.Join(coloned, ":"),
		"hex bytes":    "[" + strings.Join(byteList, ",") + "]",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+encoded+`"}`),
		})
		if !review28Has(entries, VerdictResponseBody, PatternGitHubToken) {
			t.Errorf("%s: entries = %+v, want github token served", name, entries)
		}
		for _, e := range entries {
			if strings.Contains(e.Detail(), key) {
				t.Errorf("%s: detail leaks value", name)
			}
		}
	}
	// Positive controls: base32 / separated hex of benign
	// text and of a one-short lookalike stay quiet.
	benignHex := hex.EncodeToString([]byte("hello world, ordinary text here"))
	var benignSpaced []string
	for i := 0; i+2 <= len(benignHex); i += 2 {
		benignSpaced = append(benignSpaced, benignHex[i:i+2])
	}
	for name, encoded := range map[string]string{
		"base32 benign": base32.StdEncoding.EncodeToString(
			[]byte("hello world, this is ordinary text")),
		"base32 short": base32.StdEncoding.EncodeToString(
			[]byte("ghp_" + strings.Repeat("Q", 35))),
		"hex benign": strings.Join(benignSpaced, " "),
		"hex short":  strings.Join(spaced[:10], " "),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+encoded+`"}`),
		})
		if len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228bLinearAndSquareShapes(t *testing.T) {
	linear := "lin_api_" + strings.Repeat("Q7", 20)
	square := "sq0atp-" + strings.Repeat("Q7-_", 5) + "Q7"
	for name, value := range map[string]string{
		"linear": linear,
		"square": square,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+value+`"}`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody {
			t.Errorf("%s: entries = %+v, want one served credential", name, entries)
		}
		// Riding in a path segment it must redact, never print.
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/x/"+value, 200, "",
				`{"k":"`+fakeGitHub+`"}`),
		})
		for _, e := range entries {
			if strings.Contains(e.Endpoint, value) ||
				strings.Contains(e.Detail(), value) {
				t.Errorf("%s: path segment printed: %+v", name, e)
			}
		}
	}
	// Positive controls: one-short lookalikes stay quiet.
	for name, value := range map[string]string{
		"linear short": "lin_api_" + strings.Repeat("Q", 39),
		"square short": "sq0atp-" + strings.Repeat("Q", 21),
		"linear word":  "lin_apiary_notes_for_the_team_meeting_today",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+value+`"}`),
		})
		if len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}
