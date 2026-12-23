package benchmanifest

import (
	"fmt"
	"testing"
)

// Wave 4C benchmark for the 2026-12-22 sealed-manifest
// verification (VerifySeal validates, then hashes), which
// shipped without one.

func BenchmarkVerifySeal1000Cases(b *testing.B) {
	m := Manifest{Version: "1",
		ProtocolHash: "6bb43daf1c799b54a3b2605f2ccffb454b1c36ee7566be97231659a9f750732c",
		SealedAt:     "2026-12-18T00:00:00Z"}
	for i := 0; i < 1000; i++ {
		v := i%2 == 0
		m.Cases = append(m.Cases, Case{
			ID: fmt.Sprintf("c%d", i), Lab: "juice", Method: "GET",
			EndpointTemplate: fmt.Sprintf("/x%d/{id}", i),
			ObjectRef:        "o", Owner: "alice", Attacker: "bob",
			AccessType: []string{"read", "write", "delete",
				"list-leak", "function-level"}[i%5],
			Vulnerable: &v,
		})
	}
	seal := m.SealHash()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := m.VerifySeal(seal); err != nil {
			b.Fatal(err)
		}
	}
}
