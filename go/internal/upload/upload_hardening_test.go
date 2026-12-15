package upload

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave, 2026-12-15. Tests encode correct
// behaviour; failures pin production bugs for the parent
// to fix, they are not weakened to pass.

func TestHardeningIdentityNormalisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", "POST", "https://app.example.test/upload", 201, multipart("a.png")),
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart("b.png")),
		ex("", "POST", "https://app.example.test/upload", 201, multipart("c.png")),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
}

func TestHardeningHostSpellingGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart("a.png")),
		ex("alice", "POST", "https://app.example.test:443/upload", 201, multipart("b.png")),
		ex("alice", "POST", "https://app.example.test./upload", 201, multipart("c.png")),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Endpoint != "https://app.example.test/upload" {
		t.Fatalf("host spellings split: %+v", entries)
	}
}

func TestHardeningTemplateFoldsShortAndObjectIDs(t *testing.T) {
	for _, seg := range []string{
		"507f1f77bcf86cd799439011", "abc123", "cust_42", "-123", "u12345",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/users/"+seg+"/upload", 201, multipart("a.png")),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Errorf("segment %q leaked verbatim in endpoint %q", seg, e.Endpoint)
		}
	}
}

func TestHardeningMatrixParamNotLeaked(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload;jsessionid=zzz999secret", 201, multipart("a.png")),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("endpoint %q leaks matrix parameter", e.Endpoint)
	}
}

func TestHardeningPathSpellingGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api/upload", 201, multipart("a.png")),
		ex("alice", "POST", "https://app.example.test/API/UPLOAD", 201, multipart("b.png")),
		ex("alice", "POST", "https://app.example.test/api/./upload", 201, multipart("c.png")),
		ex("alice", "POST", "https://app.example.test/api/x/../upload", 201, multipart("d.png")),
		ex("alice", "POST", "https://app.example.test/api/%75pload", 201, multipart("e.png")),
	})
	if len(entries) != 1 || entries[0].Hits != 5 {
		t.Fatalf("path spellings split grouping: %+v", entries)
	}
}

func TestHardeningExecutableExtensionVariants(t *testing.T) {
	for _, name := range []string{
		"shell.php5", "shell.php7", "shell.phar", "shell.jspx",
		"shell.ashx", "shell.asmx", "shell.cfm", "shell.pl",
		"shell.py", "shell.rb", "shell.html", "shell.htm",
		"shell.xhtml", "shell.svgz",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict == VerdictUploadServed {
			t.Errorf("%s judged plain upload_served; executable/active-content extension not recognised", name)
		}
	}
}

func TestHardeningNullByteAndADSFilenames(t *testing.T) {
	for _, body := range []string{
		`{"filename":"shell.php\u0000.png"}`,
		`{"filename":"shell.php%00.png"}`,
		`{"filename":"shell.php::$DATA"}`,
		`{"filename":"shell.php;.png"}`,
		`{"filename":"shell.php/.png"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, body),
		}))
		if e.Verdict != VerdictExecutableUploadServed {
			t.Errorf("body %s verdict = %s ext=%q, want executable_upload_served", body, e.Verdict, e.Extension)
		}
	}
}

func TestHardeningTraversalVariants(t *testing.T) {
	for _, name := range []string{
		"..;/evil.png",
		"....//evil.png",
		`..%5cevil.png`,
		"C:evil.png",
		"~/evil.png",
		"..%c0%af evil.png",
	} {
		name = strings.ReplaceAll(name, " ", "")
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 201, multipart(name)),
		}))
		if e.Verdict != VerdictTraversalFilenameServed {
			t.Errorf("filename %q verdict = %s, want traversal_filename_served", name, e.Verdict)
		}
	}
}

func TestHardeningJSONFieldVariants(t *testing.T) {
	for _, body := range []string{
		`{"file":"shell.php"}`,
		`{"attachment":"shell.php"}`,
		`{"image":"shell.php"}`,
		`{"photo":"shell.php"}`,
		`{"upload":"shell.php"}`,
		`{"filename":["shell.php"]}`,
		`{"files":[{"name":"shell.php"}]}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/api/files", 201, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictExecutableUploadServed {
			t.Errorf("body %s entries = %+v, want one executable_upload_served", body, entries)
		}
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "POST", Endpoint: "https://app.example.test/upload",
		Verdict: "bogus_verdict", Extension: "png", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{201}}
	if strings.Contains(e.Detail(), "no 2xx serve") {
		t.Fatalf("unknown verdict misreported as inconclusive: %s", e.Detail())
	}
}

func TestHardeningStatusAndMethodBoundaries(t *testing.T) {
	cases := []struct {
		status int
		want   string
	}{
		{199, VerdictUploadInconclusive},
		{200, VerdictUploadServed},
		{299, VerdictUploadServed},
		{300, VerdictUploadInconclusive},
		{399, VerdictUploadInconclusive},
		{400, VerdictUploadRefused},
		{499, VerdictUploadRefused},
		{500, VerdictUploadInconclusive},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", tc.status, multipart("a.png")),
		}))
		if e.Verdict != tc.want {
			t.Errorf("status %d verdict = %s, want %s", tc.status, e.Verdict, tc.want)
		}
	}
	// Method whitespace/case normalised; control chars and
	// non-mutating methods never mint entries.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", " post ", "https://app.example.test/upload", 201, multipart("a.png")),
	}))
	if e.Method != "POST" {
		t.Fatalf("method = %q", e.Method)
	}
	for _, method := range []string{"GET", "DELETE", "HEAD", "OPTIONS", "", "POST\n# forged"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://app.example.test/upload", 201, multipart("a.png")),
		})
		if len(entries) != 0 {
			t.Errorf("method %q minted entries %+v", method, entries)
		}
	}
}

func TestHardeningCrossHostSeparation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://a.example.test/upload", 201, multipart("shell.php")),
		ex("alice", "POST", "https://b.example.test/upload", 415, multipart("shell.php")),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host merged: %+v", entries)
	}
	if entries[0].Verdict != VerdictExecutableUploadServed ||
		entries[1].Verdict != VerdictUploadRefused {
		t.Fatalf("verdicts = %s, %s", entries[0].Verdict, entries[1].Verdict)
	}
}

func TestHardeningSecretNeverLeaks(t *testing.T) {
	const secret = "s3cr3t-value-do-not-print"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload?token="+secret, 201,
			multipart(secret+".php")),
		ex("alice", "POST", "https://app.example.test/media/"+secret, 201, "raw"),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), secret) {
			t.Fatalf("secret in detail: %s", e.Detail())
		}
	}
	// Path-carried secret segment must fold, not print.
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "/media/"+secret) {
			t.Fatalf("secret path segment in endpoint %q", e.Endpoint)
		}
	}
}

func TestHardeningDeterminismImmutability(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "POST", "https://app.example.test/upload", 201, multipart("b.svg")),
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart("a.php")),
		ex("alice", "PUT", "https://app.example.test/media/x.png", 415, "raw"),
	}
	snapshot := fmt.Sprintf("%+v", input)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	if fmt.Sprintf("%+v", input) != snapshot {
		t.Fatal("input mutated")
	}
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mutated"
		again := Analyze(input)
		if again[0].Identities[0] == "mutated" {
			t.Fatal("returned slices alias internal state")
		}
	}
}

func TestHardeningExtensionSpellings(t *testing.T) {
	cases := []struct{ name, want string }{
		{"shell.PHP", "php"},
		{"shell.php.", "php"},
		{"shell.php ", "php"},
		{"shell.php..", "php"},
		{"shell.tar.gz", "gz"},
		{".php", "php"},
		{"shell.pHp5", "php5"},
	}
	for _, tc := range cases {
		if got := extensionOf(tc.name); got != tc.want {
			t.Errorf("extensionOf(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
	// Double extension judges by final, already pinned in
	// existing tests; traversal+executable outranks svg.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart("../../shell.svg")),
	}))
	if e.Verdict != VerdictSVGUploadServed && e.Verdict != VerdictTraversalFilenameServed {
		t.Fatalf("traversal svg verdict = %s", e.Verdict)
	}
}
