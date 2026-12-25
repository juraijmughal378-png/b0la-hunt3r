package canary

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Lane O 2026-12-25: marker echoes in base32/base32hex,
// double-base64, UTF-16 base64, ROT13, reversed and
// separated-hex spellings leaked through MaskMarkers
// verbatim (probe-reproduced), and a bare JWT pasted as a
// canary object id / endpoint segment registered cleanly
// and printed in exports.
func TestMaskMarkersTransformedEchoes20261225(t *testing.T) {
	marker := MarkerPrefix + "0123456789abcdef0123456789abcdef"
	want := "canary-sha256:" + Hash(marker)
	rev := []byte(marker)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	u16le := make([]byte, 0, len(marker)*2)
	u16be := make([]byte, 0, len(marker)*2)
	for _, c := range []byte(marker) {
		u16le = append(u16le, c, 0)
		u16be = append(u16be, 0, c)
	}
	hexBody := hex.EncodeToString([]byte(marker))
	var pairs []string
	for i := 0; i < len(hexBody); i += 2 {
		pairs = append(pairs, hexBody[i:i+2])
	}
	cases := map[string]string{
		"base32":      base32.StdEncoding.EncodeToString([]byte(marker)),
		"base32hex":   base32.HexEncoding.EncodeToString([]byte(marker)),
		"base32lower": strings.ToLower(base32.StdEncoding.EncodeToString([]byte(marker))),
		"base32glued": "ab" + base32.StdEncoding.EncodeToString([]byte("x"+marker)),
		"doubleb64": base64.StdEncoding.EncodeToString(
			[]byte(base64.StdEncoding.EncodeToString([]byte(marker)))),
		"utf16le":  base64.StdEncoding.EncodeToString(u16le),
		"utf16be":  base64.StdEncoding.EncodeToString(u16be),
		"reversed": string(rev),
		"rot13": strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'a' + (r-'a'+13)%26
			case r >= 'A' && r <= 'Z':
				return 'A' + (r-'A'+13)%26
			}
			return r
		}, marker),
		"hexcolon": strings.Join(pairs, ":"),
		"hexspace": strings.Join(pairs, " "),
		"hexdash":  strings.Join(pairs, "-"),
		"hex0x":    "0x" + strings.Join(pairs, ",0x"),
	}
	for name, echo := range cases {
		got := MaskMarkers("field=" + echo + " end")
		if !strings.Contains(got, want) ||
			strings.Contains(got, "0123456789abcdef0123456789abcdef") {
			t.Errorf("%s: MaskMarkers = %q, want hash form %q", name, got, want)
		}
	}
	// Benign lookalikes stay byte-identical.
	for _, s := range []string{
		"the pnanel discussion yranac happened at 12:30:45 on the aa:bb:cc interface",
		"base32 of hello: " + base32.StdEncoding.EncodeToString([]byte("hello world, this is a benign field value")),
	} {
		if got := MaskMarkers(s); got != s {
			t.Errorf("benign %q mangled to %q", s, got)
		}
	}
}

func TestRegisterRejectsJWTSegment20261225(t *testing.T) {
	marker := MarkerPrefix + "0123456789abcdef0123456789abcdef"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	r := NewRegistry()
	if err := r.Register(Canary{Marker: marker, OwnerLabel: "alice",
		ObjectID: jwt}); err == nil {
		t.Error("JWT as object id registered; it would print in exports")
	}
	if err := r.Register(Canary{Marker: marker, OwnerLabel: "alice",
		SourceEndpoint: "https://lab.example/reset/" + jwt}); err == nil {
		t.Error("JWT in endpoint path registered; it would print in exports")
	}
	if err := r.Register(Canary{Marker: marker, OwnerLabel: "alice",
		ObjectID: "sk_live_supersecretvalue123"}); err == nil {
		t.Error("provider-secret object id registered")
	}
	// Ordinary bindings still register.
	if err := r.Register(Canary{Marker: marker, OwnerLabel: "alice",
		ObjectID:       "550e8400-e29b-41d4-a716-446655440000",
		SourceEndpoint: "https://lab.example/notes/42"}); err != nil {
		t.Errorf("ordinary binding refused: %v", err)
	}
}
