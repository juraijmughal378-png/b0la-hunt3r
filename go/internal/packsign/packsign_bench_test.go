package packsign

// Benchmarks (2026-12-24): signing/verification sit on
// the pack handoff path, not the scan hot path, but
// speed is an official requirement and numbers beat
// guesses.

import (
	"strings"
	"testing"
	"time"
)

func BenchmarkSignChainHash(b *testing.B) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	chain := strings.Repeat("a", 64)
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SignChainHash(priv, chain, at); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyChainHashForChain(b *testing.B) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	chain := strings.Repeat("b", 64)
	sig, err := SignChainHash(priv, chain,
		time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyChainHashForChain(pub, sig, chain); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseSignature(b *testing.B) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	sig, err := SignChainHash(priv, strings.Repeat("c", 64),
		time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	if err != nil {
		b.Fatal(err)
	}
	raw, err := sig.Marshal()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseSignature(raw); err != nil {
			b.Fatal(err)
		}
	}
}
