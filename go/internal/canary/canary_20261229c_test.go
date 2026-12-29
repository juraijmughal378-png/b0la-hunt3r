package canary

// Lane BD third pass 2026-12-29: lane Q refused/masked
// the marker's bare 32-hex body in a binding field, but
// encoded spellings of that body — base64, hex-of-hex,
// percent-encoding, \u escapes, fullwidth, ROT13,
// reversed — were accepted by Register and printed by
// String/MarshalJSON, reconstructing the secret with one
// decode step.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestLaneBD20261229cEncodedHexBodyRefusedAndMasked(t *testing.T) {
	marker := MarkerPrefix + "9f2c41aa07b34d5e8c1f6a2b3d4e5f60"
	body := marker[len(MarkerPrefix):]
	rot13 := strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'm', 'A' <= r && r <= 'M':
			return r + 13
		case 'n' <= r && r <= 'z', 'N' <= r && r <= 'Z':
			return r - 13
		}
		return r
	}, body)
	reversed := []byte(body)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	var pct, uni strings.Builder
	for i := 0; i < len(body); i++ {
		fmt.Fprintf(&pct, "%%%02x", body[i])
		fmt.Fprintf(&uni, `\u%04x`, body[i])
	}
	fullwidth := strings.Map(func(r rune) rune {
		if '0' <= r && r <= '9' {
			return '０' + r - '0'
		}
		return 'ａ' + r - 'a'
	}, body)

	variants := map[string]string{
		"base64":       base64.StdEncoding.EncodeToString([]byte(body)),
		"base64 raw":   base64.RawURLEncoding.EncodeToString([]byte(body)),
		"hex of hex":   hex.EncodeToString([]byte(body)),
		"percent":      pct.String(),
		"unicode esc":  uni.String(),
		"fullwidth":    fullwidth,
		"rot13":        rot13,
		"reversed":     string(reversed),
		"embedded b64": "note-" + base64.StdEncoding.EncodeToString([]byte(body)) + "-x",
	}
	for name, v := range variants {
		c := Canary{Marker: marker, OwnerLabel: "alice", ObjectID: v}
		if err := NewRegistry().Register(c); err == nil {
			t.Errorf("%s: Register accepted encoded hex body", name)
		}
		if s := c.String(); strings.Contains(s, v) {
			t.Errorf("%s: String leaks encoded hex body: %s", name, s)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), v) {
			t.Errorf("%s: MarshalJSON leaks encoded hex body: %s", name, raw)
		}
	}

	// Positive controls: encodings of an unrelated hex id
	// and ordinary bindings still register and print.
	other := "0123456789abcdef0123456789abcdef"
	for name, v := range map[string]string{
		"unrelated hex":    other,
		"unrelated base64": base64.StdEncoding.EncodeToString([]byte(other)),
		"ordinary":         "note-42",
	} {
		c := Canary{Marker: marker, OwnerLabel: "alice", ObjectID: v}
		if err := NewRegistry().Register(c); err != nil {
			t.Errorf("%s: Register refused control: %v", name, err)
		}
		if s := c.String(); !strings.Contains(s, v) {
			t.Errorf("%s: control not printed: %s", name, s)
		}
	}
}
