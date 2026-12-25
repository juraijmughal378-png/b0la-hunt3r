package canary

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

// Wave6 lane AE 2026-12-25 (speed): MaskMarkers was 68% of
// oracle CanonicalHash time, encodedSignatureHit alone
// 59% — it rescanned the whole body once per signature
// (~29 naive case-folding passes) on the marker-free
// common case. The fast path must be a necessary-condition
// gate that provably cannot change output: the equivalence
// test below pins encodedSignatureHit against the exact
// pre-optimisation semantics (ASCII fold scan per
// signature; Unicode ToLower scan for non-ASCII text) on
// generated bodies, including embedded/mutated signatures
// and Unicode fold characters.

var maskBenchSink string
var maskBenchBoolSink bool

func maskBenchMarkerFreeJSON() string {
	// ~1 KB ordinary API body: no marker, no signature.
	var b strings.Builder
	b.WriteString(`{"id":"obj-4821","owner":"alice","title":"quarterly notes",`)
	b.WriteString(`"body":"`)
	b.WriteString(strings.Repeat("the quick brown fox jumps over the lazy dog 0123456789. ", 16))
	b.WriteString(`","items":[{"sku":"a-1","qty":2},{"sku":"b-2","qty":3}],`)
	b.WriteString(`"meta":{"region":"eu-west","tier":"free","flags":[true,false]}}`)
	return b.String()
}

func BenchmarkMaskMarkersMarkerFreeJSON(b *testing.B) {
	s := maskBenchMarkerFreeJSON()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		maskBenchSink = MaskMarkers(s)
	}
}

func BenchmarkMaskMarkersMarkerFreeProse(b *testing.B) {
	s := strings.Repeat("Scope the lookup by owner in the data layer and return 404. ", 16)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		maskBenchSink = MaskMarkers(s)
	}
}

func BenchmarkMaskMarkersPlainMarker(b *testing.B) {
	s := `{"id":"obj-1","body":"note b0la-canary-0123456789abcdef0123456789abcdef end","qty":2}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		maskBenchSink = MaskMarkers(s)
	}
}

func BenchmarkMaskMarkersBase64Echo(b *testing.B) {
	echo := base64.StdEncoding.EncodeToString(
		[]byte("b0la-canary-0123456789abcdef0123456789abcdef"))
	s := `{"id":"obj-1","body":"` + echo + `","qty":2}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		maskBenchSink = MaskMarkers(s)
	}
}

func BenchmarkEncodedSignatureHitMarkerFree(b *testing.B) {
	s := maskBenchMarkerFreeJSON()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		maskBenchBoolSink = encodedSignatureHit(s)
	}
}

// referenceEncodedSignatureHit is the pre-optimisation
// implementation, verbatim in semantics.
func referenceEncodedSignatureHit(s string) bool {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if !ascii {
		lower := strings.ToLower(s)
		for _, sig := range encodedMarkerSignaturesLower {
			if strings.Contains(lower, sig) {
				return true
			}
		}
		return false
	}
	for _, sig := range encodedMarkerSignaturesLower {
		if containsFoldLowerASCII(s, sig) {
			return true
		}
	}
	return false
}

func TestEncodedSignatureHitEquivalenceGenerated(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	// Alphabet biased toward signature characters so
	// near-misses and partial matches are common.
	alphabet := []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/-%&\\ {}[]\":.,_")
	foldRunes := []string{"K", "ſ", "é", "ß", "İ", "Ａ", "ﬀ"}
	check := func(s string) {
		t.Helper()
		if got, want := encodedSignatureHit(s), referenceEncodedSignatureHit(s); got != want {
			t.Fatalf("encodedSignatureHit(%q) = %v, reference %v", s, got, want)
		}
	}
	for iter := 0; iter < 4000; iter++ {
		n := rng.Intn(300)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		s := string(buf)
		switch iter % 5 {
		case 0: // embed a whole signature, random case
			sig := encodedMarkerSignatures[rng.Intn(len(encodedMarkerSignatures))]
			if rng.Intn(2) == 0 {
				sig = strings.ToLower(sig)
			}
			at := 0
			if len(s) > 0 {
				at = rng.Intn(len(s))
			}
			s = s[:at] + sig + s[at:]
		case 1: // embed a mutated signature (near miss)
			sig := []byte(encodedMarkerSignaturesLower[rng.Intn(len(encodedMarkerSignaturesLower))])
			sig[rng.Intn(len(sig))] = alphabet[rng.Intn(len(alphabet))]
			s = s + string(sig) + s
		case 2: // signature split by a Unicode fold rune
			sig := encodedMarkerSignaturesLower[rng.Intn(len(encodedMarkerSignaturesLower))]
			at := rng.Intn(len(sig))
			s = sig[:at] + foldRunes[rng.Intn(len(foldRunes))] + sig[at:]
		case 3: // non-ASCII prose, maybe with a signature
			s += foldRunes[rng.Intn(len(foldRunes))] + s
			if rng.Intn(2) == 0 {
				s += encodedMarkerSignaturesLower[rng.Intn(len(encodedMarkerSignaturesLower))]
			}
		case 4: // signature characters only: dense partials
			var sb strings.Builder
			for i := 0; i < n; i++ {
				sig := encodedMarkerSignaturesLower[rng.Intn(len(encodedMarkerSignaturesLower))]
				sb.WriteByte(sig[rng.Intn(len(sig))])
			}
			s = sb.String()
		}
		check(s)
	}
	// Every signature alone, both cases, and truncated.
	for _, sig := range encodedMarkerSignatures {
		check(sig)
		check(strings.ToLower(sig))
		check(strings.ToUpper(sig))
		check(sig[:len(sig)-1])
		check("xx" + sig + "yy")
		check("é" + sig)
		check(sig + "é")
	}
	check("")
	check("K")
}

// referenceContainsFoldASCII is the pre-optimisation
// two-pass naive scan, verbatim in semantics.
func referenceContainsFoldASCII(s, needle string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	if len(needle) > len(s) {
		return false
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestContainsFoldASCIIEquivalenceGenerated(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	needles := []string{"canary", "pnanel", "yranac", "b0la", "", "a",
		"Y", "0", "-", "canary-canary", "eeee", "xyz"}
	alphabet := []byte("canrypelb0CANRYPELBxyzXYZ019- {}é")
	// é above is two bytes in the literal; treat the
	// alphabet as bytes, which also exercises invalid
	// UTF-8 fragments.
	for iter := 0; iter < 6000; iter++ {
		n := rng.Intn(80)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		s := string(buf)
		if iter%3 == 0 {
			nd := needles[rng.Intn(len(needles))]
			at := 0
			if len(s) > 0 {
				at = rng.Intn(len(s))
			}
			s = s[:at] + nd + s[at:]
		}
		for _, nd := range needles {
			if got, want := containsFoldASCII(s, nd),
				referenceContainsFoldASCII(s, nd); got != want {
				t.Fatalf("containsFoldASCII(%q, %q) = %v, reference %v",
					s, nd, got, want)
			}
		}
	}
}
