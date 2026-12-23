package safefile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenReadRefusesSymlinkAndDoesNotBlockOnFIFO(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if f, err := OpenRead(link); err == nil {
		f.Close()
		t.Fatal("OpenRead followed a symlink")
	}
	f, err := OpenRead(target)
	if err != nil {
		t.Fatalf("OpenRead regular file: %v", err)
	}
	f.Close()

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := OpenRead(fifo)
		if err == nil {
			info, serr := f.Stat()
			f.Close()
			if serr == nil && info.Mode().IsRegular() {
				done <- nil
				return
			}
			done <- errNotRegular
			return
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO opened as a regular file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OpenRead blocked on FIFO")
	}
}

var errNotRegular = &notRegularError{}

type notRegularError struct{}

func (*notRegularError) Error() string { return "not regular" }

func TestOpenWriteRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.txt")
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if f, err := OpenWrite(link, 0o644); err == nil {
		f.Close()
		t.Fatal("OpenWrite followed a symlink")
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Fatalf("write escaped through symlink (lstat err=%v)", err)
	}
	f, err := OpenWrite(filepath.Join(dir, "new.txt"), 0o644)
	if err != nil {
		t.Fatalf("OpenWrite new file: %v", err)
	}
	if _, err := f.WriteString("sealed\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
