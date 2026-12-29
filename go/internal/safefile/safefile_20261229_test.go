package safefile

import "testing"

// Lane S 2026-12-29: a zero-value (or nil) Dir panicked
// on every operation instead of refusing. Dir is only
// minted by OpenDir/CreateDir, but a zero Dir is exactly
// what a failed-open path that forgets the error check
// holds; use-after-Close already refuses with an error,
// and never-opened must refuse the same way.
func TestLaneS20261229ZeroAndNilDirRefuse(t *testing.T) {
	for _, d := range []*Dir{{}, nil} {
		if _, err := d.Names(); err == nil {
			t.Error("Names on unopened Dir succeeded")
		}
		if _, err := d.NamesLimit(4); err == nil {
			t.Error("NamesLimit on unopened Dir succeeded")
		}
		if _, err := d.StatEntry("a.txt"); err == nil {
			t.Error("StatEntry on unopened Dir succeeded")
		}
		if _, err := d.ReadRegular("a.txt", 16); err == nil {
			t.Error("ReadRegular on unopened Dir succeeded")
		}
		if _, err := d.OpenWrite("a.txt", 0o600); err == nil {
			t.Error("OpenWrite on unopened Dir succeeded")
		}
		if err := d.WriteFileAtomic("a.txt", []byte("x"), 0o600); err == nil {
			t.Error("WriteFileAtomic on unopened Dir succeeded")
		}
		if err := d.WriteFileExclusive("a.txt", []byte("x"), 0o600); err == nil {
			t.Error("WriteFileExclusive on unopened Dir succeeded")
		}
		if err := d.Close(); err == nil {
			t.Error("Close on unopened Dir succeeded")
		}
	}
}

// Positive control: a real Dir still lists, writes and
// closes, and use-after-Close still refuses.
func TestLaneS20261229RealDirStillWorks(t *testing.T) {
	d, err := CreateDir(t.TempDir()+"/pack", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFileAtomic("a.txt", []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := d.ReadRegular("a.txt", 16)
	if err != nil || string(data) != "hello" {
		t.Fatalf("ReadRegular = %q, %v", data, err)
	}
	names, err := d.NamesLimit(4)
	if err != nil || len(names) != 1 {
		t.Fatalf("NamesLimit = %v, %v", names, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Names(); err == nil {
		t.Fatal("Names after Close succeeded")
	}
}
