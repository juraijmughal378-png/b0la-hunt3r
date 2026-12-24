package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Adversarial review (2026-12-23, hardlink/symlink):
// ReadRegular accepted a hardlinked entry — the alias
// O_NOFOLLOW cannot see — so SealManifest hashed and
// VerifyDir blessed bytes belonging to an inode outside
// the pack, exactly what refusing a symlinked entry is
// meant to prevent. And openDirAnchored lexically
// Cleaned the pack path before splitting it, so a path
// through a symlink followed by ".." ("link/..",
// "link/../newpack") anchored the working directory /
// a lexical sibling instead of the directory the kernel
// path names: sealing or writing landed in the wrong
// tree entirely.

func TestReviewReadRegularRefusesHardlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("outside-bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := os.Link(outside, filepath.Join(base, "pack", "report.md")); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	if data, err := d.ReadRegular("report.md", 1024); !errors.Is(err, ErrHardlinked) {
		t.Fatalf("ReadRegular(hardlinked) = %q, %v; want ErrHardlinked", data, err)
	}
	// Two pack entries sharing one inode are refused too:
	// neither name owns the bytes the manifest would bind.
	if err := d.WriteFileAtomic("a.txt", []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(base, "pack", "a.txt"),
		filepath.Join(base, "pack", "b.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadRegular("a.txt", 1024); !errors.Is(err, ErrHardlinked) {
		t.Fatalf("ReadRegular(shared a.txt) = %v; want ErrHardlinked", err)
	}
	// A plain single-link entry still reads.
	if err := d.WriteFileAtomic("plain.txt", []byte("plain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := d.ReadRegular("plain.txt", 1024)
	if err != nil || string(data) != "plain\n" {
		t.Fatalf("ReadRegular(plain) = %q, %v", data, err)
	}
	// The path form refuses the alias too.
	if f, err := OpenRead(filepath.Join(base, "pack", "report.md")); !errors.Is(err, ErrHardlinked) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenRead(hardlinked) = %v; want ErrHardlinked", err)
	}
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	prev, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(prev) })
}

// link -> real/sub, so "link/.." names real, never the
// working directory the lexical Clean produced.
func TestReviewOpenDirDotDotThroughSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(real, "sub"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cwd := filepath.Join(base, "cwd")
	if err := os.Mkdir(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, cwd)

	d, err := OpenDir(link + "/..")
	if err != nil {
		t.Fatalf("OpenDir(link/..): %v", err)
	}
	defer d.Close()
	if err := d.WriteFileAtomic("marker.txt", []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(real, "marker.txt")); err != nil {
		t.Fatalf("marker did not land in real parent: %v", err)
	}
	for _, wrong := range []string{
		filepath.Join(cwd, "marker.txt"),
		filepath.Join(real, "sub", "marker.txt"),
	} {
		if _, err := os.Lstat(wrong); !os.IsNotExist(err) {
			t.Fatalf("marker escaped to wrong directory %s", wrong)
		}
	}
}

func TestReviewCreateDirDotDotThroughSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(real, "sub"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cwd := filepath.Join(base, "cwd")
	if err := os.Mkdir(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, cwd)

	d, err := CreateDir(link+"/../newpack", 0o755)
	if err != nil {
		t.Fatalf("CreateDir(link/../newpack): %v", err)
	}
	defer d.Close()
	if info, err := os.Lstat(filepath.Join(real, "newpack")); err != nil || !info.IsDir() {
		t.Fatalf("newpack not created in real parent: %v, %v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(cwd, "newpack")); !os.IsNotExist(err) {
		t.Fatal("newpack created in working directory instead of real parent")
	}
}

// A trailing "/." must not launder a final-component
// symlink into an ancestor: link/. is the link target.
func TestReviewDirDotSuffixDoesNotLaunderSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, path := range []string{link, link + "/", link + "/.", link + "/./", link + "//."} {
		if d, err := OpenDir(path); !errors.Is(err, ErrSymlinkDir) {
			if d != nil {
				d.Close()
			}
			t.Errorf("OpenDir(%q) = %v; want ErrSymlinkDir", path, err)
		}
		if d, err := CreateDir(path, 0o755); !errors.Is(err, ErrSymlinkDir) {
			if d != nil {
				d.Close()
			}
			t.Errorf("CreateDir(%q) = %v; want ErrSymlinkDir", path, err)
		}
	}
	// The same spellings over a real directory still open,
	// as do plain relative dot paths.
	for _, path := range []string{real, real + "/", real + "/.", real + "/./"} {
		d, err := OpenDir(path)
		if err != nil {
			t.Errorf("OpenDir(%q): %v", path, err)
			continue
		}
		d.Close()
	}
	chdir(t, base)
	for _, path := range []string{".", "./real", "real/.", "real/../real"} {
		d, err := OpenDir(path)
		if err != nil {
			t.Errorf("OpenDir(%q): %v", path, err)
			continue
		}
		d.Close()
	}
	if d, err := CreateDir("./made", 0o755); err != nil {
		t.Errorf("CreateDir(./made): %v", err)
	} else {
		d.Close()
	}
}

func TestReviewDirWalkEdges(t *testing.T) {
	base := t.TempDir()
	// Nested creation under a symlinked ancestor: the
	// missing ancestors are made in the real tree.
	realOut := filepath.Join(base, "real-out")
	if err := os.Mkdir(realOut, 0o755); err != nil {
		t.Fatal(err)
	}
	linkOut := filepath.Join(base, "out")
	if err := os.Symlink(realOut, linkOut); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	d, err := CreateDir(linkOut+"/a/b/pack", 0o755)
	if err != nil {
		t.Fatalf("CreateDir under symlinked ancestor: %v", err)
	}
	d.Close()
	if info, err := os.Lstat(filepath.Join(realOut, "a", "b", "pack")); err != nil || !info.IsDir() {
		t.Fatalf("nested pack not in real tree: %v, %v", info, err)
	}
	// Create through a missing ancestor then "..":
	// kernel/MkdirAll semantics create the ancestor and
	// land back in base.
	d, err = CreateDir(filepath.Join(base, "ghost")+"/../pack2", 0o755)
	if err != nil {
		t.Fatalf("CreateDir(ghost/../pack2): %v", err)
	}
	d.Close()
	for _, name := range []string{"ghost", "pack2"} {
		if info, err := os.Lstat(filepath.Join(base, name)); err != nil || !info.IsDir() {
			t.Fatalf("%s not created: %v, %v", name, info, err)
		}
	}
	// Missing final/ancestor, final regular file, and
	// final symlink-to-file classification.
	if d, err := OpenDir(filepath.Join(base, "missing")); !errors.Is(err, os.ErrNotExist) {
		if d != nil {
			d.Close()
		}
		t.Errorf("OpenDir(missing) = %v; want ErrNotExist", err)
	}
	file := filepath.Join(base, "file.txt")
	if err := os.WriteFile(file, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, err := OpenDir(file); !errors.Is(err, ErrNotDirectory) {
		if d != nil {
			d.Close()
		}
		t.Errorf("OpenDir(file) = %v; want ErrNotDirectory", err)
	}
	if d, err := OpenDir(file + "/pack"); !errors.Is(err, ErrNotDirectory) {
		if d != nil {
			d.Close()
		}
		t.Errorf("OpenDir(file/pack) = %v; want ErrNotDirectory", err)
	}
	fileLink := filepath.Join(base, "file-link")
	if err := os.Symlink(file, fileLink); err != nil {
		t.Fatal(err)
	}
	if d, err := OpenDir(fileLink); !errors.Is(err, ErrSymlinkDir) {
		if d != nil {
			d.Close()
		}
		t.Errorf("OpenDir(symlink-to-file) = %v; want ErrSymlinkDir", err)
	}
}
