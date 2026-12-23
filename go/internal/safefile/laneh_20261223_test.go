package safefile

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Lane H (2026-12-23) adversarial review of the
// evidence-pack integrity path. Bugs found: OpenWrite
// and Dir.OpenWrite accepted a FIFO entry when a reader
// was waiting (the manifest seal was written into the
// pipe and no manifest file existed, yet the writer
// reported success); OpenDir/CreateDir("") anchored the
// working directory; ReadRegular with a MaxInt64 cap
// returned empty content and no error (cap+1 overflow);
// entry errors echoed attacker-chosen entry names.

func TestLaneHOpenWriteRefusesFIFOWithReader(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "manifest.json")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	reader, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if f, err := OpenWrite(fifo, 0o644); err == nil {
		f.WriteString("seal")
		f.Close()
		t.Fatal("OpenWrite accepted a FIFO entry")
	}
	buf := make([]byte, 16)
	if n, _ := reader.Read(buf); n != 0 {
		t.Fatalf("FIFO reader received %q from refused OpenWrite", buf[:n])
	}
}

func TestLaneHDirOpenWriteRefusesFIFOWithReader(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	fifo := filepath.Join(base, "pack", "manifest.json")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	reader, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if f, err := d.OpenWrite("manifest.json", 0o644); err == nil {
		f.WriteString("seal")
		f.Close()
		t.Fatal("Dir.OpenWrite accepted a FIFO entry")
	}
	buf := make([]byte, 16)
	if n, _ := reader.Read(buf); n != 0 {
		t.Fatalf("FIFO reader received %q from refused Dir.OpenWrite", buf[:n])
	}
	// ReadRegular and StatEntry on the FIFO must not block.
	if _, err := d.ReadRegular("manifest.json", 1024); err == nil {
		t.Fatal("ReadRegular accepted a FIFO entry")
	}
	if info, err := d.StatEntry("manifest.json"); err != nil || info.Mode().IsRegular() {
		t.Fatalf("StatEntry(FIFO) = %v, %v; want non-regular info", info, err)
	}
}

func TestLaneHEmptyDirPathRefused(t *testing.T) {
	if d, err := OpenDir(""); err == nil {
		d.Close()
		t.Fatal("OpenDir(\"\") anchored the working directory")
	}
	if d, err := CreateDir("", 0o755); err == nil {
		d.Close()
		t.Fatal("CreateDir(\"\") anchored the working directory")
	}
}

func TestLaneHReadRegularCapBounds(t *testing.T) {
	d, err := CreateDir(filepath.Join(t.TempDir(), "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.WriteFileAtomic("a.txt", []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := d.ReadRegular("a.txt", math.MaxInt64)
	if err != nil || string(data) != "hello" {
		t.Fatalf("ReadRegular(MaxInt64) = %q, %v; want content", data, err)
	}
	if _, err := d.ReadRegular("a.txt", -1); err == nil {
		t.Fatal("ReadRegular(-1) accepted a negative cap")
	}
	if _, err := d.ReadRegular("a.txt", 4); err == nil {
		t.Fatal("ReadRegular(4) accepted a 5-byte file")
	}
	data, err = d.ReadRegular("a.txt", 5)
	if err != nil || string(data) != "hello" {
		t.Fatalf("ReadRegular(5) = %q, %v", data, err)
	}
}

func TestLaneHEntryErrorsDoNotEchoName(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	secret := "laneh-fake-value-99"
	if _, err := d.ReadRegular("password="+secret+"/x", 1024); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("ReadRegular error echoes entry name: %v", err)
	}
	fifoName := "csrf_token=" + secret
	if err := syscall.Mkfifo(filepath.Join(base, "pack", fifoName), 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if _, err := d.ReadRegular(fifoName, 1024); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("ReadRegular(FIFO) error echoes entry name: %v", err)
	}
	if f, err := d.OpenWrite(fifoName, 0o644); err == nil ||
		strings.Contains(err.Error(), secret) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenWrite(FIFO) error echoes entry name: %v", err)
	}
}

func TestLaneHWriteFileAtomicOntoFIFOAndDir(t *testing.T) {
	base := t.TempDir()
	d, err := CreateDir(filepath.Join(base, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// Rename replaces a FIFO entry itself, never writes
	// into the pipe.
	fifo := filepath.Join(base, "pack", "report.md")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if err := d.WriteFileAtomic("report.md", []byte("# pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(fifo); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("report.md after atomic write = %v, %v", info, err)
	}
	// Onto an existing directory: fails, directory and
	// pack contents intact, no temp entry left.
	if err := os.Mkdir(filepath.Join(base, "pack", "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomic("subdir", []byte("x"), 0o644); err == nil {
		t.Fatal("WriteFileAtomic onto a directory succeeded")
	}
	names, err := d.Names()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".b0la-out-") {
			t.Fatalf("temp entry left behind: %v", names)
		}
	}
	if info, err := os.Lstat(filepath.Join(base, "pack", "subdir")); err != nil || !info.IsDir() {
		t.Fatalf("subdir damaged by failed atomic write: %v, %v", info, err)
	}
}

func TestLaneHOpenWriteDirectoryRefused(t *testing.T) {
	dir := t.TempDir()
	if f, err := OpenWrite(dir, 0o644); err == nil {
		f.Close()
		t.Fatal("OpenWrite accepted a directory")
	}
	d, err := CreateDir(filepath.Join(dir, "pack"), 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := os.Mkdir(filepath.Join(dir, "pack", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if f, err := d.OpenWrite("sub", 0o644); err == nil {
		f.Close()
		t.Fatal("Dir.OpenWrite accepted a directory entry")
	}
}
