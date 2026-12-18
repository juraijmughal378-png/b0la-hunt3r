package benchmanifest

import (
	"fmt"
	"testing"
)

func BenchmarkValidateScore1000(b *testing.B) {
	m := Manifest{Version: "1", ProtocolHash: "6bb43daf1c799b54a3b2605f2ccffb454b1c36ee7566be97231659a9f750732c", SealedAt: "2026-12-18T00:00:00Z"}
	verdicts := map[string]string{}
	for i := 0; i < 1000; i++ {
		v := i%2 == 0
		id := fmt.Sprintf("c%d", i)
		m.Cases = append(m.Cases, Case{
			ID: id, Lab: "juice", Method: "GET",
			EndpointTemplate: fmt.Sprintf("/x%d/{id}", i),
			ObjectRef:        "o", Owner: "alice", Attacker: "bob",
			AccessType: []string{"read", "write", "delete", "list-leak", "function-level"}[i%5], Vulnerable: &v,
		})
		verdicts[id] = "Bypassed!"
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if probs := m.Validate(); len(probs) != 0 {
			b.Fatalf("problems: %v", probs)
		}
		if _, err := m.ScoreExternal(verdicts); err != nil {
			b.Fatal(err)
		}
	}
}
