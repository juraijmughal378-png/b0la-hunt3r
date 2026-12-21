package evidenceindex

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave2ReplayParentHidesNonPackSibling(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "out", "finding-1")
	if err := os.MkdirAll(good, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(good, PackFile), []byte(`{"title":"t"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(root, "out", "finding-2-incomplete")
	if err := os.MkdirAll(junk, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	foundJunk := false
	for _, e := range entries {
		if strings.Contains(e.Dir, "finding-2-incomplete") {
			foundJunk = true
			if e.Valid {
				t.Errorf("incomplete sibling marked valid: %+v", e)
			}
		}
	}
	if !foundJunk {
		t.Errorf("non-pack sibling under replay parent silently hidden: %+v", entries)
	}
}

func TestWave2EncodedMarkerSpellings(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	cases := map[string]string{
		"b64 split 32/28":  b64[:32] + " " + b64[32:],
		"b64 split 16s":    b64[:16] + " " + b64[16:32] + " " + b64[32:48] + " " + b64[48:],
		"combining marks":  "b\u03010\u0301la-canary-0123456789abcdef0123456789abcdef",
		"jsessionid":       "see https://x.test/app;jsessionid=SECRETSESSIONVALUE99 end",
		"phpsessid query":  "see https://x.test/app?PHPSESSID=SECRETSESSIONVALUE99 end",
		"hex split chunks": "62306c612d63616e6172792d 30313233343536373839616263646566 30313233343536373839616263646566",
	}
	for name, title := range cases {
		md := Markdown([]Entry{{Dir: "/p", Title: title, Valid: true}})
		if strings.Contains(md, "0123456789abcdef0123456789abcdef") ||
			strings.Contains(md, "SECRETSESSIONVALUE99") ||
			strings.Contains(md, b64[:32]) {
			t.Errorf("%s leaks in markdown:\n%s", name, md)
		}
	}
}

func TestWave2ChunkedEncodingAfterProse(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	title := "evidence pack title " + b64[:32] + " " + b64[32:] + " trailing words here"
	md := Markdown([]Entry{{Dir: "/p", Title: title, Valid: true}})
	if strings.Contains(md, b64[:32]) || strings.Contains(md, "0123456789abcdef") {
		t.Errorf("chunked encoding after prose leaks:\n%s", md)
	}
	if !strings.Contains(md, "evidence pack title") {
		t.Errorf("prose around redacted encoding lost:\n%s", md)
	}
	// Ordinary prose is not redacted.
	md = Markdown([]Entry{{Dir: "/p", Title: "evidence pack title trailing words here", Valid: true}})
	if !strings.Contains(md, "evidence pack title trailing words here") {
		t.Errorf("ordinary prose altered:\n%s", md)
	}
}
