package packverify

import (
	"fmt"
	"strings"
	"testing"
)

// Benchmarks (2026-12-22): manifest build/verify cost on a
// realistic evidence pack (required artefacts plus many
// attachment files), so pack sealing stays cheap enough to
// run on every finding.

var benchSinkResult Result
var benchSinkManifest Manifest

func benchPackFiles(n int) map[string][]byte {
	files := map[string][]byte{
		PackFile:   []byte(strings.Repeat(`{"finding":"bola","severity":"high"}`, 64)),
		ReportFile: []byte(strings.Repeat("# BOLA finding\n\nOwner-scoped lookup missing.\n", 64)),
		ReplayFile: []byte("#!/bin/sh\ncurl -sS http://127.0.0.1:8888/notes/42\n"),
	}
	for i := 0; i < n; i++ {
		files[fmt.Sprintf("attachment-%03d.txt", i)] =
			[]byte(strings.Repeat(fmt.Sprintf("exchange %d redacted body line\n", i), 128))
	}
	return files
}

func BenchmarkBuildManifest100Files(b *testing.B) {
	files := benchPackFiles(100)
	var total int64
	for _, data := range files {
		total += int64(len(data))
	}
	b.SetBytes(total)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, err := BuildManifest(files)
		if err != nil {
			b.Fatal(err)
		}
		benchSinkManifest = m
	}
}

func BenchmarkVerifyFiles100Files(b *testing.B) {
	files := benchPackFiles(100)
	m, err := BuildManifest(files)
	if err != nil {
		b.Fatal(err)
	}
	var total int64
	for _, data := range files {
		total += int64(len(data))
	}
	b.SetBytes(total)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkResult = VerifyFiles(m, files)
	}
	if !benchSinkResult.Valid {
		b.Fatalf("fixture pack must verify: %v", benchSinkResult.Problems)
	}
}
