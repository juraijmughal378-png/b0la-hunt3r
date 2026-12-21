package differ

import (
	"strings"
	"testing"
)

// Wave 44 second pass: an inherited session/secret mask
// cannot be downgraded by a nested ID-shaped or
// content-shape field name, and identity-shaped keys
// inside a secret container do not leak.
func TestWave44InheritedMaskWins(t *testing.T) {
	for _, body := range []string{
		`{"credentials":{"user_id":"alice-secret-123"}}`,
		`{"secret":{"file_hash":"abcdef0123456789abcdef0123456789"}}`,
		`{"password":{"account_number":"1234567890"}}`,
		`{"credentials":{"alice@example.com":"hunter2-value"}}`,
	} {
		out := NormalizeBody(body)
		for _, leak := range []string{
			"alice-secret-123", "abcdef0123456789",
			"1234567890", "alice@example.com", "hunter2-value",
		} {
			if strings.Contains(out, leak) {
				t.Errorf("%s leaked %q: %s", body, leak, out)
			}
		}
	}
	// Short labels inside a secret container stay, so
	// structure (and distinct keys) is preserved.
	out := NormalizeBody(`{"api_keys":{"prod":"aaa111","dev":"bbb222"}}`)
	if !strings.Contains(out, `"prod"`) || !strings.Contains(out, `"dev"`) ||
		strings.Contains(out, "aaa111") || strings.Contains(out, "bbb222") {
		t.Errorf("labels/structure lost: %s", out)
	}
	// The same credentials map with a rotated value is
	// equal; a different account key is a difference.
	a := `{"credentials":{"alice@example.com":"one"}}`
	b := `{"credentials":{"alice@example.com":"two"}}`
	if res := Diff(a, b); !res.Equal {
		t.Errorf("rotated credential differed: %+v", res.Differences)
	}
	c := `{"credentials":{"bob@example.com":"one"}}`
	if res := Diff(a, c); res.Equal {
		t.Error("different credential account compared equal")
	}
}

// Embedded-secret prose forms that used to leak a tail:
// escaped quotes, @ inside a URL password, protocol-
// relative userinfo, Hawk mac, opaque jwt= cookie, and
// a Bearer token containing a colon.
func TestWave44EmbeddedSecretTailsMasked(t *testing.T) {
	for _, body := range []string{
		`note {"password":"a\"b-secret-tail"} end`,
		`{"url":"https://user:p@ss-tail@host.example/x"}`,
		`{"url":"//user:pass-tail@host.example/x"}`,
		`Authorization: Hawk id="dh37fgj492je", ts="1", mac="mac-secret-tail"`,
		`Cookie: jwt=opaque-secret-tail; theme=dark`,
		`the Bearer abc:def-secret-tail was sent`,
		`__VIEWSTATE=/wEPDwUKviewstate-tail`,
	} {
		out := NormalizeBody(body)
		for _, leak := range []string{
			"b-secret-tail", "ss-tail", "pass-tail",
			"mac-secret-tail", "opaque-secret-tail",
			"def-secret-tail", "viewstate-tail",
		} {
			if strings.Contains(out, leak) {
				t.Errorf("%q leaked %q: %s", body, leak, out)
			}
		}
	}
	// A MAC address outside a Hawk header is content, and
	// a plain protocol-relative URL keeps its host.
	if out := NormalizeBody(`mac=aa:bb:cc:dd:ee:ff`); !strings.Contains(out, "aa:bb") {
		t.Errorf("MAC address masked: %s", out)
	}
	if out := NormalizeBody(`{"url":"//cdn.example.com/lib.js"}`); !strings.Contains(out, "cdn.example.com") {
		t.Errorf("protocol-relative host masked: %s", out)
	}
	if out := NormalizeBody(`{"url":"https://host.example/@alice"}`); !strings.Contains(out, "@alice") {
		t.Errorf("path @ masked: %s", out)
	}
}

// remember_me is a credential field; checksum_value /
// reference_code keep their identifier shape; a signed
// URL ISO expiry rotates without a diff; blank is a
// state distinct from a present value.
func TestWave44FieldClassification(t *testing.T) {
	if out := NormalizeBody(`{"remember_me":"cookievalue123"}`); strings.Contains(out, "cookievalue123") {
		t.Errorf("remember_me leaked: %s", out)
	}
	if out := NormalizeBody(`{"rememberMe":"cookievalue123"}`); strings.Contains(out, "cookievalue123") {
		t.Errorf("rememberMe leaked: %s", out)
	}
	a := `{"checksum_value":"abcdef0123456789abcdef0123456789"}`
	b := `{"checksum_value":"0123456789abcdef0123456789abcdef"}`
	if res := Diff(a, b); res.Equal {
		t.Error("different checksum_value compared equal (shape-masked)")
	}
	a = `{"url":"https://x.test/f?Expires=2026-12-20T10:00:00Z&Signature=aaa"}`
	b = `{"url":"https://x.test/f?Expires=2027-01-01T10:00:00Z&Signature=bbb"}`
	if res := Diff(a, b); !res.Equal {
		t.Errorf("signed-url rotation differed: %+v", res.Differences)
	}
	a = `{"csrf_token":" "}`
	b = `{"csrf_token":"present-value"}`
	if res := Diff(a, b); res.Equal {
		t.Error("blank token compared equal to present token")
	}
	a = `{"deleted_at":" "}`
	b = `{"deleted_at":"2026-12-20T10:00:00Z"}`
	if res := Diff(a, b); res.Equal {
		t.Error("blank deleted_at compared equal to a timestamp")
	}
}
