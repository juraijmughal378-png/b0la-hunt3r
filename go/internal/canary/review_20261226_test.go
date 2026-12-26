package canary

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const r26Marker = "b0la-canary-0123456789abcdef0123456789abcdef"

func r26AssertMasked(t *testing.T, name, in string) {
	t.Helper()
	out := MaskMarkers(in)
	if strings.Contains(strings.ToLower(out), "0123456789abcdef0123456789abcdef") &&
		!strings.Contains(out, "canary-sha256:") {
		t.Fatalf("%s: MaskMarkers leaked marker body: %q -> %q", name, in, out)
	}
	if !strings.Contains(out, "canary-sha256:"+Hash(r26Marker)) {
		t.Fatalf("%s: MaskMarkers = %q, want hash form of the marker (input %q)", name, out, in)
	}
}

func r26Rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case 'A' <= r && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func r26Reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// A benign transformed prefix before the real transformed
// marker must not stop the scan: only the first occurrence
// was ever checked.
func TestReview20261226TransformedMaskSkipsBenignFirst(t *testing.T) {
	benignRot := r26Rot13("b0la-canary-nothexnothexnothexnothex12")
	r26AssertMasked(t, "rot13 after benign", benignRot+" "+r26Rot13(r26Marker))
	benignRev := r26Reverse("b0la-canary-nothexnothexnothexnothex12")
	r26AssertMasked(t, "reversed after benign", benignRev+" "+r26Reverse(r26Marker))
}

// Separated-hex echoes with underscore/dot/semicolon/tab/
// newline separators are the same recoverable marker.
func TestReview20261226SeparatedHexMoreSeparators(t *testing.T) {
	raw := hex.EncodeToString([]byte(r26Marker))
	var pairs []string
	for i := 0; i < len(raw); i += 2 {
		pairs = append(pairs, raw[i:i+2])
	}
	for _, sep := range []string{"_", ".", ";", "\t", "\n", "|", "/"} {
		r26AssertMasked(t, "hex sep "+fmt.Sprintf("%q", sep),
			"echo "+strings.Join(pairs, sep)+" end")
	}
}

// Quoted-printable spellings (=2D, =62=30...) are a standard
// transforming echo (mail/log pipelines).
func TestReview20261226QuotedPrintableMasked(t *testing.T) {
	r26AssertMasked(t, "qp hyphen", "b0la=2Dcanary=2D0123456789abcdef0123456789abcdef")
	var b strings.Builder
	for i := 0; i < len(r26Marker); i++ {
		fmt.Fprintf(&b, "=%02X", r26Marker[i])
	}
	r26AssertMasked(t, "qp full", "echo "+b.String())
	r26AssertMasked(t, "qp soft break", "b0la-canary-0123456789abcdef=\r\n0123456789abcdef")
}

// A base64 echo chunked with '.' / ':' separators (structured
// log wrapping) is still one decodable marker.
func TestReview20261226Base64ChunkSeparatorsMasked(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte(r26Marker))
	for _, sep := range []string{".", ":", ";", "|"} {
		var chunks []string
		for i := 0; i < len(enc); i += 8 {
			end := i + 8
			if end > len(enc) {
				end = len(enc)
			}
			chunks = append(chunks, enc[i:end])
		}
		r26AssertMasked(t, "b64 sep "+sep, "echo "+strings.Join(chunks, sep)+" end")
	}
}

// Encoded marker spellings in registry labels/bindings must
// be refused at Register, not stored and printed later.
func TestReview20261226RegisterRefusesEncodedMarkerFields(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte(r26Marker))
	hexEnc := hex.EncodeToString([]byte(r26Marker))
	for name, c := range map[string]Canary{
		"owner base64":  {Marker: r26Marker, OwnerLabel: enc},
		"object hex":    {Marker: r26Marker, OwnerLabel: "alice", ObjectID: hexEnc},
		"object rot13":  {Marker: r26Marker, OwnerLabel: "alice", ObjectID: r26Rot13(r26Marker)},
		"endpoint b64":  {Marker: r26Marker, OwnerLabel: "alice", SourceEndpoint: "/x/" + enc},
		"owner secret":  {Marker: r26Marker, OwnerLabel: "ghp_1234567890abcdefghij"},
		"owner squared": {Marker: r26Marker, OwnerLabel: "\U0001f170lice"},
	} {
		r := NewRegistry()
		if name == "owner squared" {
			// Squared spelling is the same owner as alice:
			// registering it against alice's marker must not
			// create a twin owner.
			if err := r.Register(Canary{Marker: r26Marker, OwnerLabel: "Alice"}); err != nil {
				t.Fatal(err)
			}
			if err := r.Register(c); err != nil {
				t.Fatalf("%s: re-register as same owner refused: %v", name, err)
			}
			if got := r.ForOwner("Alice"); len(got) != 1 {
				t.Fatalf("%s: ForOwner(Alice) = %d canaries, want 1", name, len(got))
			}
			continue
		}
		if err := r.Register(c); err == nil {
			t.Fatalf("%s: Register accepted encoded/secret field", name)
		} else if strings.Contains(err.Error(), "ghp_1234567890abcdefghij") {
			t.Fatalf("%s: error leaks secret: %v", name, err)
		}
	}
}

// Session material in endpoint parameters beyond the classic
// names (sid, refresh, pass, pin, cred, token.value) must be
// refused at Register.
func TestReview20261226EndpointMoreCredentialParams(t *testing.T) {
	for _, ep := range []string{
		"/x?sid=abc123", "/x?refresh=abc123", "/x?pass=abc123",
		"/x?pin=1234", "/x?cred=abc123", "/x?sso=abc123",
		"/x?token.value=abc123", "/x?session.value=abc123",
		"/x?auth.value=abc123",
	} {
		r := NewRegistry()
		err := r.Register(Canary{Marker: r26Marker, OwnerLabel: "alice", SourceEndpoint: ep})
		if err == nil {
			t.Fatalf("endpoint %q accepted with credential parameter", ep)
		}
		if strings.Contains(err.Error(), "abc123") {
			t.Fatalf("endpoint %q: error leaks value: %v", ep, err)
		}
	}
	// Benign lookalikes stay allowed.
	r := NewRegistry()
	if err := r.Register(Canary{Marker: r26Marker, OwnerLabel: "alice",
		SourceEndpoint: "/orders/42?token_count=3&status_code=200"}); err != nil {
		t.Fatalf("benign endpoint refused: %v", err)
	}
}

// A hand-built Canary carrying credentials in its binding
// fields must not print them via String/JSON/slog.
func TestReview20261226HandBuiltCanaryRedactsCredentials(t *testing.T) {
	secret := "ghp_1234567890abcdefghij"
	c := Canary{
		Marker:         r26Marker,
		OwnerLabel:     secret,
		ObjectID:       "order?token=abc123secret",
		SourceEndpoint: "https://user:hunter2pass@example.test/x",
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf strings.Builder
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("c", "canary", c)
	for name, out := range map[string]string{
		"String": c.String(), "GoString": c.GoString(),
		"JSON": string(raw), "slog": logBuf.String(),
		"fmt": fmt.Sprintf("%v %+v %#v %q", c, c, c, c),
	} {
		for _, frag := range []string{secret, "abc123secret", "hunter2pass", r26Marker} {
			if strings.Contains(out, frag) {
				t.Fatalf("%s leaks %q: %s", name, frag, out)
			}
		}
	}
}

// Positive controls: mint/register/lookup/masking still work.
func TestReview20261226NormalCanaryStillWorks(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil || !Valid(c.Marker) {
		t.Fatalf("MintFor = %+v, %v", c, err)
	}
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice",
		ObjectID: "order-42", SourceEndpoint: "/orders/42"}); err != nil {
		t.Fatal(err)
	}
	if owner, ok := r.OwnerOf(c.Marker); !ok || owner != "alice" {
		t.Fatalf("OwnerOf = %q, %v", owner, ok)
	}
	if got := MaskMarkers("leak " + c.Marker + " end"); !strings.Contains(got, "canary-sha256:") ||
		strings.Contains(got, c.Marker) {
		t.Fatalf("MaskMarkers = %q", got)
	}
	if got := MaskMarkers("ordinary text with no marker at all, token_count=3"); got !=
		"ordinary text with no marker at all, token_count=3" {
		t.Fatalf("benign text changed: %q", got)
	}
}
