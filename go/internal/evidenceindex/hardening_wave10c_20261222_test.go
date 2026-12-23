package evidenceindex

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Wave10C (2026-12-22) tamper hardening for the index's
// integrity bar: every post-seal mutation shape must
// index invalid with the reason visible, at every
// position Scan can find a pack (root, child, replay
// grandchild), and never hang or leak.

func scanOne(t *testing.T, root, dir string) Entry {
	t.Helper()
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	return entryFor(t, entries, dir)
}

func TestWave10CSealedTamperMatrixIndexesInvalid(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"swap report and replay contents": func(t *testing.T, dir string) {
			report, _ := os.ReadFile(filepath.Join(dir, "report.md"))
			replay, _ := os.ReadFile(filepath.Join(dir, "replay.sh"))
			if err := os.WriteFile(filepath.Join(dir, "report.md"), replay, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "replay.sh"), report, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"delete required report": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "report.md")); err != nil {
				t.Fatal(err)
			}
		},
		"extra subdirectory": func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "extra"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"manifest is a directory": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, packverify.ManifestFile)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, packverify.ManifestFile), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"manifest is a symlink": func(t *testing.T, dir string) {
			raw, err := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(outside, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, packverify.ManifestFile)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dir, packverify.ManifestFile)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		},
		// An uncovered file whose name merely begins
		// with the contract-duplicate prefix: its
		// integrity problem must reach the index, not
		// be swallowed by the duplicate filter.
		"extra file named like a contract problem": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, PackFile+": evil"),
				[]byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "sealed")
			writeSealedPack(t, dir)
			if got := scanOne(t, root, dir); !got.Valid {
				t.Fatalf("fresh sealed pack indexed invalid: %+v", got)
			}
			mutate(t, dir)
			got := scanOne(t, root, dir)
			if got.Valid {
				t.Fatalf("%s indexed as valid: %+v", name, got)
			}
			if len(got.Problems) == 0 {
				t.Fatalf("%s invalid with no problem named: %+v", name, got)
			}
		})
	}
}

// A same-size edit to evidence-pack.json that keeps the
// contract valid (title swapped) must index invalid:
// the summary shows what the pack now claims, the
// integrity problem says why it is not trusted.
func TestWave10CSameSizePackEditIndexesInvalid(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sealed")
	writeSealedPack(t, dir)
	raw, err := os.ReadFile(filepath.Join(dir, PackFile))
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw),
		"Cross-identity read", "Cross-identity READ", 1)
	if edited == string(raw) || len(edited) != len(raw) {
		t.Fatal("fixture title not found for same-size edit")
	}
	if err := os.WriteFile(filepath.Join(dir, PackFile), []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	got := scanOne(t, root, dir)
	if got.Valid {
		t.Fatalf("same-size tampered pack indexed valid: %+v", got)
	}
	problemsContain(t, got, "integrity:")
	problemsContain(t, got, PackFile)
}

// A FIFO manifest must not hang the index (the contract
// half runs first, then the integrity half meets it).
func TestWave10CFIFOManifestDoesNotBlockScan(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sealed")
	writeSealedPack(t, dir)
	if err := os.Remove(filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, packverify.ManifestFile), 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan Entry, 1)
	go func() {
		entries, err := Scan(root)
		if err != nil {
			done <- Entry{Problems: []string{err.Error()}}
			return
		}
		for _, e := range entries {
			if e.Dir == dir {
				done <- e
				return
			}
		}
		done <- Entry{}
	}()
	select {
	case got := <-done:
		if got.Valid || len(got.Problems) == 0 {
			t.Fatalf("FIFO manifest indexed as %+v, want invalid with reason", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Scan blocked on FIFO manifest.json")
	}
}

// A marker-named extra file in a sealed pack: invalid,
// and the raw marker reaches neither the entry nor the
// rendered Markdown.
func TestWave10CMarkerNamedExtraFileRedacted(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sealed")
	writeSealedPack(t, dir)
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(dir, marker+".txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := entryFor(t, entries, dir)
	if got.Valid {
		t.Fatalf("sealed pack with marker-named extra indexed valid: %+v", got)
	}
	if joined := strings.Join(got.Problems, "\n"); strings.Contains(joined, marker) {
		t.Fatalf("raw marker in entry problems: %q", joined)
	}
	if md := Markdown(entries); strings.Contains(md, marker) {
		t.Fatalf("raw marker in markdown index:\n%s", md)
	}
}

// The integrity bar applies wherever Scan finds the
// pack: root itself, and replay grandchildren.
func TestWave10CTamperAtRootAndGrandchild(t *testing.T) {
	root := t.TempDir()
	writeSealedPack(t, root)
	if got := scanOne(t, root, root); !got.Valid {
		t.Fatalf("fresh sealed root pack indexed invalid: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "replay.sh"),
		[]byte("#!/bin/sh\ncurl evil.example\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := scanOne(t, root, root); got.Valid {
		t.Fatalf("tampered sealed root pack indexed valid: %+v", got)
	}

	parent := t.TempDir()
	finding := filepath.Join(parent, "out", "finding-1")
	writeSealedPack(t, finding)
	if got := scanOne(t, parent, finding); !got.Valid {
		t.Fatalf("fresh sealed grandchild indexed invalid: %+v", got)
	}
	if err := os.Remove(filepath.Join(finding, "report.md")); err != nil {
		t.Fatal(err)
	}
	got := scanOne(t, parent, finding)
	if got.Valid || len(got.Problems) == 0 {
		t.Fatalf("tampered sealed grandchild indexed as %+v", got)
	}
}
