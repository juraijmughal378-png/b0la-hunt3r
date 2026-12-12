package grpcguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage-focused cases for branches the main tests do
// not reach: header-record shapes, identifier edges, and
// the sort tiebreaks.

func TestHeaderRecordShapes(t *testing.T) {
	// Present=false, wrong name, and empty value records
	// never count as a gRPC content type; a later valid
	// record still does.
	e := ex("alice", "POST", "https://api.example.test/rpc", 200)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: false, Value: "application/grpc"},
		{Name: "x-content-type", Present: true, Value: "application/grpc"},
		{Name: "content-type", Present: true, Value: ""},
		{Name: "content-type", Present: true, Value: "application/json"},
	}
	if entries := Analyze([]models.Exchange{e}); len(entries) != 0 {
		t.Fatalf("no valid gRPC content-type: %+v", entries)
	}
	e.RequestHeaders = append(e.RequestHeaders,
		models.HeaderRecord{Name: "Content-Type", Present: true, Value: "application/grpc"})
	if !verdicts(Analyze([]models.Exchange{e}))[VerdictMethod] {
		t.Fatal("valid later record must detect gRPC")
	}
}

func TestIdentifierEdges(t *testing.T) {
	// Underscores and digits after the first character
	// are identifier-shaped; a leading digit is not.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/my_pkg.v2.Svc_1/GetUser2", 200),
		ex("alice", "POST", "https://api.example.test/_pkg.Svc/GetUser", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/pkg.2Svc/GetUser", 200),
	}); len(entries) != 0 {
		t.Fatalf("leading-digit service part must not flag: %+v", entries)
	}
	// Empty service part (leading dot) is not dotted.
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/.Svc/GetUser", 200),
	}); len(entries) != 0 {
		t.Fatalf("empty service part must not flag: %+v", entries)
	}
}

func TestSortMethodTiebreak(t *testing.T) {
	// Same template and verdict under two HTTP methods
	// (content-type detection accepts non-POST): method
	// breaks the tie, and the entries stay separate.
	url := "https://api.example.test/pkg.Svc/GetUser"
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST", url, 200), "application/grpc"),
		withReqCT(ex("alice", "GET", url, 200), "application/grpc"),
	})
	if len(entries) != 2 || entries[0].Method != "GET" || entries[1].Method != "POST" {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestLowercasePostPathShape(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "post", "https://api.example.test/pkg.Svc/GetUser", 200),
	})
	if !verdicts(entries)[VerdictMethod] {
		t.Fatalf("method match must be case-insensitive: %+v", entries)
	}
}

func TestServedBoundaryStatuses(t *testing.T) {
	for _, status := range []int{199, 300, 301, 401} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/pkg.Svc/DeleteUser", status),
		})
		if len(entries) != 0 {
			t.Fatalf("status %d must not count as served: %+v", status, entries)
		}
	}
	for _, status := range []int{200, 204, 299} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/pkg.Svc/DeleteUser", status),
		})
		if !verdicts(entries)[VerdictSensitive] {
			t.Fatalf("status %d must count as served: %+v", status, entries)
		}
	}
}

func TestSensitiveKeywordOrderDeterministic(t *testing.T) {
	// Several keywords in one method name: the first in
	// the keyword list wins, every time.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/pkg.Svc/AdminExportAndDelete", 200),
	})
	sens, ok := find(entries, VerdictSensitive)
	if !ok || sens.Keyword != "admin" {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestRelativeURLNoPlaintext(t *testing.T) {
	// No scheme recorded: gRPC by path shape, but
	// plaintext cannot be judged and must not fire.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "/pkg.Svc/GetUser", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictMethod] || seen[VerdictPlaintext] {
		t.Fatalf("entries=%+v", entries)
	}
}
