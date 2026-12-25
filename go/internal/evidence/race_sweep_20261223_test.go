package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Race sweep 2026-12-23: evidence had no concurrent
// test. Build/SARIF over one shared Input (pointer legs
// included) from many goroutines must agree byte for
// byte and never mutate the input; WritePack to
// distinct directories in parallel must seal every
// pack; WritePack racing on ONE directory must let
// exactly one writer win and leave a verifiable pack —
// two interleaved writers would corrupt the manifest
// seal or silently overwrite each other's artefacts.
func TestRaceSweepEvidenceConcurrent(t *testing.T) {
	in, _ := confirmedInput(t)
	in.GeneratedAt = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	baseline := in.Baseline
	// B -> B leg: recorded as the accessed-as identity
	// (lane M 2026-12-25: Build now refuses an
	// owner-labelled leg filed as the accessed-as
	// baseline).
	baseline.IdentityLabel = in.Decision.AccessedAs
	in.AccessedBaseline = &baseline
	count := 2
	in.BaselineBodyCount = &count

	want, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	wantSARIF, err := want.SARIF()
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 4; i++ {
				pack, err := Build(in)
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(pack.ContractJSON, want.ContractJSON) ||
					pack.Markdown != want.Markdown ||
					pack.HTML != want.HTML ||
					pack.ReplayScript != want.ReplayScript {
					errs <- fmt.Errorf("concurrent Build differs")
					return
				}
				sarif, err := pack.SARIF()
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(sarif, wantSARIF) {
					errs <- fmt.Errorf("concurrent SARIF differs")
					return
				}
			}
			dir := filepath.Join(t.TempDir(), fmt.Sprintf("pack-%d", g))
			if err := WritePack(dir, want); err != nil {
				errs <- err
				return
			}
			if res := packverify.VerifyDir(dir); !res.Valid {
				errs <- fmt.Errorf("parallel WritePack pack invalid: %v", res.Problems)
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestRaceSweepWritePackSameDirOneWinner(t *testing.T) {
	in, _ := confirmedInput(t)
	in.GeneratedAt = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "pack")
	const writers = 6
	// Distinct packs per writer: interleaved writes
	// would leave artefacts from several packs under
	// one manifest, not just duplicate identical bytes.
	packs := make([]Pack, writers)
	for g := range packs {
		variant := in
		variant.GeneratedAt = in.GeneratedAt.Add(time.Duration(g) * time.Second)
		variant.Remediation = fmt.Sprintf("writer %d remediation", g)
		p, err := Build(variant)
		if err != nil {
			t.Fatal(err)
		}
		packs[g] = p
	}
	results := make(chan error, writers)
	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			results <- WritePack(dir, packs[g])
		}(g)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("WritePack same dir: %d winners, want exactly 1", wins)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("winning pack does not verify: %v", res.Problems)
	}
}

// Concurrent SealManifest (force=false) on one unsealed
// pack: exactly one sealer wins, the rest get
// ErrManifestExists, and the sealed pack verifies.
func TestRaceSweepSealManifestConcurrent(t *testing.T) {
	in, _ := confirmedInput(t)
	in.GeneratedAt = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "pack")
	if err := WritePack(dir, pack); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Fatal(err)
	}
	const sealers = 6
	results := make(chan error, sealers)
	var wg sync.WaitGroup
	for g := 0; g < sealers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := SealManifest(dir, false)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrManifestExists):
		default:
			t.Fatalf("unexpected seal error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("SealManifest concurrent: %d winners, want exactly 1", wins)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("sealed pack does not verify: %v", res.Problems)
	}
}
