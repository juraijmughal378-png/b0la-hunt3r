package grpcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass: money-movement method
// names (TransferFunds, WithdrawBalance) carried no
// sensitive keyword, so a served funds-moving RPC was
// quiet inventory. Ordinary reads stay quiet and
// DeleteUser still flags (positive controls).
func TestReview20261229bMoneyMovementMethodsSensitive(t *testing.T) {
	for _, method := range []string{
		"TransferFunds", "WithdrawBalance", "PayoutToBank",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST",
				"https://api.example.test/pkg.WalletService/"+method, 200),
		})
		if !verdicts(entries)[VerdictSensitive] {
			t.Errorf("%s: sensitive verdict missing: %+v", method, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://api.example.test/pkg.UserService/GetUser", 200),
	})
	if verdicts(entries)[VerdictSensitive] {
		t.Fatalf("ordinary read flagged sensitive: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST",
			"https://api.example.test/pkg.UserService/DeleteUser", 200),
	})
	if !verdicts(entries)[VerdictSensitive] {
		t.Fatalf("delete control lost: %+v", entries)
	}
}
