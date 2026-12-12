package proofcontract

import "testing"

// Coverage hardening (2026-12-12 extra): a write exchange
// in a pack that claims writes were excluded is a
// contract violation.
func TestWriteExchangeWithWritesExcluded(t *testing.T) {
	pack := validPack()
	pack.Exchanges[1].Method = "DELETE"
	pack.Safety.Methods = []string{"GET", "DELETE"}
	problemsContain(t, pack, "writes_excluded is true")
}

// Round 2: exchange method outside safety.methods.
func TestMethodOutsideSafetyList(t *testing.T) {
	pack := validPack()
	pack.Exchanges[0].Method = "POST"
	pack.Safety.WritesExcluded = false
	problemsContain(t, pack, "is not in safety.methods")
}
