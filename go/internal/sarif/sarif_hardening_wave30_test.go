package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wave30 (extra, 2026-12-20, reviewer second pass): the
// report scrubber's label/PII evasions in SARIF free
// text, plus structural holes — json.Marshal bypassing
// normalisation, a fingerprint hashing the raw supplied
// value, secret/lookalike host labels, dot-segment and
// scheme-less userinfo artifact URIs, backslash
// authorities, new sensitive property keys, dropped
// numeric property types, and a world-readable,
// symlink-following, non-atomic log write.
func TestWave30SecretsNeverInOutput(t *testing.T) {
	secret := "hunter2secret99"
	details := []string{
		"userPassword=" + secret,
		"passwordHash=" + secret,
		"passwordhash=" + secret,
		"PHPSESSID=" + secret,
		"connect.sid=" + secret,
		"sid=" + secret,
		"AccountKey=" + secret,
		"verification_code=847291",
		"license_key=" + secret,
		"<password>" + secret + "</password>",
		"Bearer: " + secret,
		"p@ssword=" + secret,
		"passw0rd=" + secret,
		"pass-word=" + secret,
		"sec-ret=" + secret,
		"p\u0301assword=" + secret,
		"password\u00a0is\u00a0" + secret,
		"password%20is%20" + secret,
		"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
		"iban DE89 3704 0044 0532 0130 00",
		"iban de89370400440532013000",
		"card 4111.1111.1111.1111",
		"ssn 123 45 6789",
		"cnic 35202-1234567-1",
		"phone +92 300 1234567",
		"nonce=" + secret,
		"remember_me=" + secret,
	}
	banned := []string{secret, "847291", "eyJhbGciOiJub25lIn0",
		"DE89 3704", "de89370400440532013000", "4111.1111",
		"123 45 6789", "35202-1234567-1", "+92 300 1234567"}
	for _, detail := range details {
		data, err := BuildSignalLog([]SignalInput{
			{Module: "m", Verdict: "v", Subject: "GET /x", Detail: detail},
		}).Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		for _, b := range banned {
			if strings.Contains(string(data), b) {
				t.Errorf("detail %q leaked %q:\n%s", detail, b, data)
			}
		}
	}
}

func TestWave30OrdinaryProsePreserved(t *testing.T) {
	out := cleanFreeText("secretary=alice author=bob tokenizer=bert "+
		"sidebar=left authentication=enabled response: 200 token=missing", 2048)
	for _, want := range []string{"secretary=alice", "author=bob",
		"tokenizer=bert", "sidebar=left", "authentication=enabled",
		"response: 200", "token=missing"} {
		if !strings.Contains(out, want) {
			t.Errorf("ordinary prose %q lost: %q", want, out)
		}
	}
}

func TestWave30MarshalJSONNormalises(t *testing.T) {
	secret := "hunter2secret99"
	manual := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM", Level: "warning",
		Message:      Text{"password=" + secret},
		Fingerprints: map[string]string{"custom": secret},
		Locations: []Location{{PhysicalLocation: PhysicalLocation{
			ArtifactLocation: ArtifactLocation{URI: "user:pass99@host/x"}}}},
		Properties: map[string]any{
			"accountKey": secret, "sid": secret,
			"nested": map[string]any{"verificationCode": secret},
			"count":  uint64(42), "ratio": float32(0.5),
			"big": int32(7), "num": json.Number("123"),
		},
	}}}}}
	for name, marshal := range map[string]func() ([]byte, error){
		"Marshal":      manual.Marshal,
		"json.Marshal": func() ([]byte, error) { return json.Marshal(manual) },
		"json value":   func() ([]byte, error) { return json.Marshal(*manual) },
	} {
		data, err := marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, b := range []string{secret, "pass99"} {
			if strings.Contains(string(data), b) {
				t.Errorf("%s leaked %q:\n%s", name, b, data)
			}
		}
		sum := sha256.Sum256([]byte(secret))
		if strings.Contains(string(data), hex.EncodeToString(sum[:])) {
			t.Errorf("%s published sha256 of the raw fingerprint value", name)
		}
		var decoded Log
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("%s invalid JSON: %v", name, err)
		}
		props := decoded.Runs[0].Results[0].Properties
		if props["count"] != float64(42) || props["big"] != float64(7) ||
			props["num"] != float64(123) {
			t.Errorf("%s numeric properties dropped: %v", name, props)
		}
	}
}

func TestWave30ArtifactURIHardening(t *testing.T) {
	cases := map[string]string{
		"https://password=hunter2secret99.example.com/x": "https://redacted.example.com/x",
		"https://\u0430pple.example/x":                   "https://redacted.example/x",
		"https://host.example/%2e%2e/%2e%2e/etc/passwd":  "https://host.example/{redacted}/{redacted}/etc/passwd",
		`https:\\user:pass99@host.example/x`:             "https://host.example/x",
		"https://api.example.test/posts/42":              "https://api.example.test/posts/42",
	}
	for in, want := range cases {
		if got := artifactURI(in); got != want {
			t.Errorf("artifactURI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWave30WriteLogAtomic0600(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.sarif")
	if err := os.WriteFile(target, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.sarif")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteSignalLog(link, nil); err != nil {
		t.Fatalf("WriteSignalLog: %v", err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "original" {
		t.Errorf("symlink target overwritten: %q", raw)
	}
	info, err := os.Stat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("log mode = %o, want 600", info.Mode().Perm())
	}
	// An existing loose-mode file is tightened on rewrite.
	if err := os.Chmod(link, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteLog(link, nil, nil); err != nil {
		t.Fatalf("WriteLog: %v", err)
	}
	info, err = os.Stat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("rewritten log mode = %o, want 600", info.Mode().Perm())
	}
}
