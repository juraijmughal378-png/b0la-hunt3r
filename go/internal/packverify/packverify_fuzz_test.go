package packverify

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// FuzzParseManifestVerifyFiles (fuzz wave 2, 2026-12-22):
// arbitrary manifest bytes must never crash the strict
// parser or the verifier. Invariants: problems are sorted
// and deduplicated, verification is deterministic, file
// contents never echo into problems, a parsed manifest
// round-trips through Marshal, and a Valid verdict means
// the manifest is exactly what BuildManifest builds over
// the same files (no weaker path to valid).
func FuzzParseManifestVerifyFiles(f *testing.F) {
	const planted = "FUZZPLANTEDPACKSECRET"
	files := func(report []byte) map[string][]byte {
		return map[string][]byte{
			PackFile:   []byte("{\"schema_version\":1}\n"),
			ReportFile: append(append([]byte("# finding\n"), report...), planted...),
			ReplayFile: []byte("#!/bin/sh\ncurl -sS http://127.0.0.1:8888/notes/42\n"),
		}
	}
	if m, err := BuildManifest(files([]byte("seed"))); err == nil {
		if raw, err := m.Marshal(); err == nil {
			f.Add(raw, []byte("seed"))
			// Tampered chain / entry spellings of the seed.
			f.Add([]byte(strings.Replace(string(raw), `"size":`, `"size":9`, 1)), []byte("seed"))
		}
	}
	f.Add([]byte(`{}`), []byte(""))
	f.Add([]byte(`not json`), []byte("x"))
	f.Add([]byte(`[]`), []byte("x"))
	f.Add([]byte(`{"schema_version":1,"algorithm":"sha256-chain-v1","files":[],"chain_sha256":""}`), []byte("x"))
	f.Add([]byte(`{"schema_version":1,"algorithm":"sha256-chain-v1","files":[{"name":"report.md","size":-1,"sha256":"zz"},{"name":"report.md","size":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"chain_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`), []byte("x"))
	f.Add([]byte(`{"schema_version":1,"surprise":true}`), []byte("x"))
	f.Add([]byte(`{} {}`), []byte("x"))
	f.Add([]byte("{\"schema_version\":1,\"files\":[{\"name\":\"../escape\",\"size\":0,\"sha256\":\"\"}]}"), []byte("x"))

	f.Fuzz(func(t *testing.T, data, report []byte) {
		m, err := ParseManifest(data)
		if err != nil {
			return
		}
		// Marshal -> Parse round-trip is identity.
		raw, err := m.Marshal()
		if err != nil {
			t.Fatalf("Marshal(parsed manifest) failed: %v", err)
		}
		again, err := ParseManifest(raw)
		if err != nil {
			t.Fatalf("ParseManifest(Marshal(m)) failed: %v\n%s", err, raw)
		}
		if !reflect.DeepEqual(again, m) {
			t.Fatalf("manifest round-trip changed it:\n%+v\n%+v", m, again)
		}

		pack := files(report)
		res := VerifyFiles(m, pack)
		if !slices.IsSorted(res.Problems) {
			t.Fatalf("problems not sorted: %v", res.Problems)
		}
		for i := 1; i < len(res.Problems); i++ {
			if res.Problems[i] == res.Problems[i-1] {
				t.Fatalf("duplicate problem: %v", res.Problems)
			}
		}
		for _, p := range res.Problems {
			if strings.Contains(p, planted) {
				t.Fatalf("file content leaked into problem: %q", p)
			}
		}
		if res.Valid != (len(res.Problems) == 0) {
			t.Fatalf("Valid=%v with problems %v", res.Valid, res.Problems)
		}
		// Lane D: a non-hash chain_sha256 is attacker
		// text and is never echoed into the result.
		wantChain := m.ChainSHA256
		if !hashRe.MatchString(wantChain) {
			wantChain = ""
		}
		if res.Files != len(m.Files) || res.ChainSHA256 != wantChain {
			t.Fatalf("result metadata mismatch: %+v vs manifest %+v", res, m)
		}
		if repeat := VerifyFiles(m, pack); !reflect.DeepEqual(repeat, res) {
			t.Fatalf("verification not deterministic:\n%+v\n%+v", res, repeat)
		}
		if res.Valid {
			built, err := BuildManifest(pack)
			if err != nil {
				t.Fatalf("valid pack but BuildManifest failed: %v", err)
			}
			if !reflect.DeepEqual(built, m) {
				t.Fatalf("valid manifest is not the built manifest:\nbuilt %+v\nparsed %+v", built, m)
			}
		}
		// No manifest verifies against an empty pack.
		if empty := VerifyFiles(m, nil); empty.Valid {
			t.Fatalf("manifest verified against no files: %+v", m)
		}
	})
}
