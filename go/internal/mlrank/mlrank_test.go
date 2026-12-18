package mlrank

import (
	"bytes"
	"encoding/base64"
	"math"
	"strings"
	"testing"
)

func TestGenerateDeterministicAndValid(t *testing.T) {
	a := Generate(42, 500)
	b := Generate(42, 500)
	if len(a) != 500 {
		t.Fatalf("rows=%d", len(a))
	}
	for i := range a {
		if err := a[i].Validate(); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
		if a[i].Label != b[i].Label ||
			a[i].Features[3] != b[i].Features[3] {
			t.Fatalf("seed not deterministic at %d", i)
		}
	}
	s := Summarise(a)
	for _, l := range []Label{LabelConfirmed, LabelDefended,
		LabelPublic, LabelShared} {
		if s.ByLabel[l] == 0 {
			t.Errorf("label %s missing", l)
		}
	}
	// Positives roughly 30% (generous band, seed-fixed).
	if s.Positives < 100 || s.Positives > 220 {
		t.Errorf("positives=%d of 500, want ~150", s.Positives)
	}
}

func TestGenerateHardNegativesExist(t *testing.T) {
	// Public/shared rows return other=2xx like confirmed:
	// status alone must not separate the classes.
	rows := Generate(7, 4000)
	idx := map[string]int{}
	for i, n := range FeatureNames {
		idx[n] = i
	}
	hardNeg, hardPos := 0, 0
	for _, r := range rows {
		other2xx := r.Features[idx["status_other_2xx"]] == 1
		if other2xx && r.Label != LabelConfirmed {
			hardNeg++
		}
		if r.Label == LabelConfirmed &&
			r.Features[idx["key_overlap_other"]] < 0.6 {
			hardPos++
		}
	}
	if hardNeg < 500 {
		t.Errorf("hard negatives=%d, want many", hardNeg)
	}
	if hardPos == 0 {
		t.Error("no hard positives (stripped-field confirmed)")
	}
}

func TestWriteCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, Generate(1, 10)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 11 {
		t.Fatalf("lines=%d", len(lines))
	}
	if lines[0] != CSVHeader() {
		t.Errorf("header mismatch")
	}
	// No value-shaped content: header is schema only.
	for _, bad := range []string{"@", "http", "token="} {
		if strings.Contains(buf.String(), bad) {
			t.Errorf("dataset contains %q", bad)
		}
	}
}

func TestValidateRejectsNaN(t *testing.T) {
	r := Generate(1, 1)[0]
	r.Features[0] = math.NaN()
	if r.Validate() == nil {
		t.Fatal("NaN accepted")
	}
}

func TestClassifyID(t *testing.T) {
	global := base64.StdEncoding.EncodeToString([]byte("User:123"))
	cases := map[string]IDType{
		"42":                                   IDInt,
		"550e8400-e29b-41d4-a716-446655440000": IDUUID,
		"deadbeefdeadbeef00":                   IDHash,
		global:                                 IDGlobalID,
		"my-post":                              IDSlug,
	}
	for seg, want := range cases {
		if got := ClassifyID(seg); got != want {
			t.Errorf("ClassifyID(%q)=%d want %d", seg, got, want)
		}
	}
}

func TestExtractStructuralOnly(t *testing.T) {
	export := []byte(`[
	 {"identity_label":"alice","method":"GET",
	  "url":"http://127.0.0.1:3000/api/users/42/profile","status":200,
	  "response_body":"{\"id\":42,\"owner_email\":\"alice@example.com\",\"secret\":\"s1\"}"},
	 {"identity_label":"bob","method":"GET",
	  "url":"http://127.0.0.1:3000/api/users/42/profile","status":200,
	  "response_body":"{\"id\":42,\"owner_email\":\"alice@example.com\",\"secret\":\"s1\"}"},
	 {"identity_label":"anon","method":"GET",
	  "url":"http://127.0.0.1:3000/api/users/42/profile","status":401,
	  "response_body":"{\"error\":\"unauthorized\"}"},
	 {"identity_label":"alice","method":"DELETE",
	  "url":"http://127.0.0.1:3000/api/orders/9","status":200,
	  "response_body":"{\"ok\":true}"},
	 {"identity_label":"bob","method":"DELETE",
	  "url":"http://127.0.0.1:3000/api/orders/9","status":403,
	  "response_body":"{\"error\":\"forbidden\"}"}
	]`)
	ex, err := ParseExport(export)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := Extract(ex, "alice", "bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d want 2", len(rows))
	}
	idx := map[string]int{}
	for i, n := range FeatureNames {
		idx[n] = i
	}
	// Sorted by method+template: DELETE first, GET second.
	del, get := rows[0], rows[1]
	if del.Features[idx["method_delete"]] != 1 ||
		del.Features[idx["status_other_401_403"]] != 1 {
		t.Errorf("delete row wrong: %v", del.Features)
	}
	if get.Features[idx["status_other_2xx"]] != 1 ||
		get.Features[idx["key_overlap_other"]] != 1 ||
		get.Features[idx["private_keys_other"]] < 2 ||
		get.Features[idx["id_type"]] != float64(IDInt) ||
		get.Features[idx["path_user_token"]] != 1 {
		t.Errorf("get row wrong: %v", get.Features)
	}
	// The CSV must carry no values, emails or URLs.
	var buf bytes.Buffer
	if err := WriteCSV(&buf, rows); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"alice@", "example.com", "127.0.0.1", "s1"} {
		if strings.Contains(buf.String(), bad) {
			t.Errorf("extract leaked %q", bad)
		}
	}
}
