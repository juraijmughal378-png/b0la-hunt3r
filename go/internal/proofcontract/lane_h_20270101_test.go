package proofcontract

// Lane H 2027-01-01: writes_excluded only recognised
// POST/PUT/PATCH/DELETE, so a pack attesting
// writes_excluded beside a PURGE/LINK/UNLINK/MOVE
// exchange — or a GET carrying a _method=DELETE tunnel
// in its URL — validated clean. The evidence builder
// already judges every non-safe verb (and tunnels) as
// state-changing; the contract validator must not
// attest the opposite of the pack it seals.

import "testing"

func TestLaneHWritesExcludedCustomVerbs(t *testing.T) {
	for _, m := range []string{"PURGE", "LINK", "UNLINK", "MOVE", "COPY", "MKCOL", "PROPPATCH", "LOCK", "TRACE"} {
		pack := validPack()
		pack.Safety.Methods = []string{"GET", m}
		pack.Exchanges[1].Method = m
		problemsContain(t, pack, "writes_excluded is true")
	}
}

func TestLaneHWritesExcludedTunnelQuery(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/items/42?_method=DELETE",
		"https://api.example.test/items/42?method=delete",
		"https://api.example.test/items/42?http_method=PURGE",
		"https://api.example.test/items/42?_method=PUT&x=1",
	} {
		pack := validPack()
		pack.Exchanges[1].URL = u
		problemsContain(t, pack, "writes_excluded is true")
	}
}

func TestLaneHWritesExcludedPositiveControls(t *testing.T) {
	// Safe verbs and a tunnel naming a safe verb stay
	// valid under writes_excluded.
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "QUERY"} {
		pack := validPack()
		pack.Safety.Methods = []string{m}
		for i := range pack.Exchanges {
			pack.Exchanges[i].Method = m
		}
		if r := Validate(pack); !r.Valid {
			t.Errorf("safe verb %s rejected: %v", m, r.Problems)
		}
	}
	pack := validPack()
	pack.Exchanges[1].URL = "https://api.example.test/items/42?_method=GET"
	if r := Validate(pack); !r.Valid {
		t.Errorf("safe tunnel rejected: %v", r.Problems)
	}
	// A custom verb honestly admitted (writes not
	// excluded, verb in safety.methods) still validates:
	// the fix binds the attestation, not the verb.
	pack = validPack()
	pack.Safety.WritesExcluded = false
	pack.Safety.Methods = []string{"GET", "PURGE"}
	pack.Exchanges[1].Method = "PURGE"
	if r := Validate(pack); !r.Valid {
		t.Errorf("admitted PURGE rejected: %v", r.Problems)
	}
}

func TestLaneHWritesExcludedMatrixTunnel(t *testing.T) {
	pack := validPack()
	pack.Exchanges[1].URL = "https://api.example.test/items/42;_method=DELETE"
	problemsContain(t, pack, "writes_excluded is true")
}
