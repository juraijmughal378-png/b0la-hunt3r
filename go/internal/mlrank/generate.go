package mlrank

import "math/rand"

// Generate builds a deterministic synthetic dataset.
// Real labelled data is tiny (2 live CONFIRMED + defended
// negatives, 2026-12-16), so training data is generated
// from endpoint-template x identity-pair x response-shape
// scenarios with known labels, per the 2026-12-17 ML
// research. Lab recordings stay a held-out real test set.
//
// Distributions are deliberately noisy and overlapping:
// a model that memorises "other=200 => confirmed" must
// fail on public/shared rows, which also return 200.
// Taxonomy priors (BOLA-in-the-wild, 107 HackerOne
// reports): state-changing BOLA is 41.7% of confirmed,
// GraphQL global-ID abuse is systematic.
// maxGenerateRows bounds synthetic generation: above it
// Generate/GenerateV2 refuse (empty) rather than panic
// on make() or OOM (2026-12-29c).
const maxGenerateRows = 1000000

func Generate(seed int64, n int) []Row {
	if n <= 0 || n > maxGenerateRows {
		return []Row{} // negative/huge n panicked make() (2026-12-29c)
	}
	rng := rand.New(rand.NewSource(seed))
	rows := make([]Row, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, genRow(rng))
	}
	return rows
}

func pickLabel(rng *rand.Rand) Label {
	// ~30% confirmed: ranking needs enough positives to
	// learn from; real-world prevalence is lower and the
	// notebook reports precision@k, not raw accuracy.
	switch x := rng.Float64(); {
	case x < 0.30:
		return LabelConfirmed
	case x < 0.65:
		return LabelDefended
	case x < 0.85:
		return LabelPublic
	default:
		return LabelShared
	}
}

func genRow(rng *rand.Rand) Row {
	label := pickLabel(rng)
	f := make([]float64, len(FeatureNames))
	set := func(name string, v float64) {
		if name == "key_overlap_other" || name == "key_overlap_anon" {
			v = clamp(v, 0, 0.99) // Jaccard <=1; 0.99 avoids exact-1 label leak
		}
		for i, n := range FeatureNames {
			if n == name {
				f[i] = v
				return
			}
		}
	}

	// Method: write-heavy among confirmed (41.7% prior),
	// less so elsewhere; DELETE rarer everywhere.
	writeP, deleteP := 0.25, 0.06
	if label == LabelConfirmed {
		writeP, deleteP = 0.42, 0.10
	}
	switch x := rng.Float64(); {
	case x < deleteP:
		set("method_delete", 1)
	case x < deleteP+writeP:
		set("method_write", 1)
	}

	// ID type: global IDs over-represented in confirmed.
	id := IDInt
	switch x := rng.Float64(); {
	case label == LabelConfirmed && x < 0.22:
		id = IDGlobalID
	case x < 0.05:
		id = IDGlobalID // non-confirmed global IDs exist too:
		// otherwise id_type=global leaks the label
	case x < 0.45:
		id = IDInt
	case x < 0.70:
		id = IDUUID
	case x < 0.82:
		id = IDSlug
	case x < 0.92:
		id = IDHash
	default:
		id = IDNone
	}
	set("id_type", float64(id))
	set("path_collection", boolF(id == IDNone && rng.Float64() < 0.8))
	set("path_depth", float64(2+rng.Intn(5)))
	set("path_user_token", boolF(rng.Float64() < 0.35))
	set("path_admin_token", boolF(rng.Float64() < 0.12))
	set("graphql", boolF(id == IDGlobalID && rng.Float64() < 0.7 ||
		rng.Float64() < 0.05))

	ownerKeys := 3 + rng.Intn(14)
	set("owner_key_count", float64(ownerKeys))
	privOwner := 0
	if label != LabelPublic {
		privOwner = rng.Intn(5)
	} else if rng.Float64() < 0.1 {
		privOwner = 1 // public rows occasionally carry a stray field
	}
	set("private_keys_owner", float64(privOwner))
	set("status_owner_2xx", boolF(rng.Float64() < 0.97))

	noise := func(base, spread float64) float64 {
		return clamp(base+(rng.Float64()*2-1)*spread, 0, 2)
	}

	switch label {
	case LabelConfirmed:
		// Other identity gets the owner's object: 2xx,
		// near-identical keys/length, private keys leak.
		// 8% look defended at HTTP level (200 with error
		// body / stripped fields) — hard positives.
		if rng.Float64() < 0.08 {
			set("status_other_2xx", 1)
			set("key_overlap_other", noise(0.35, 0.2))
			set("length_ratio_other", noise(0.4, 0.25))
			set("private_keys_other", float64(max(0, privOwner-1)))
		} else {
			set("status_other_2xx", boolF(rng.Float64() < 0.96))
			set("key_overlap_other", noise(0.92, 0.12))
			set("length_ratio_other", noise(0.97, 0.18))
			set("private_keys_other", float64(privOwner))
		}
		// Anon usually refused even when other succeeds.
		set("status_anon_2xx", boolF(rng.Float64() < 0.15))
		set("key_overlap_anon", noise(0.15, 0.15))
		set("length_ratio_anon", noise(0.2, 0.18))
		set("private_keys_anon", 0)
		set("signal_count", float64(1+rng.Intn(4)))
	case LabelDefended:
		// Correct refusal: 401/403 mostly, some 404
		// (existence hiding), a few 200-empty.
		switch x := rng.Float64(); {
		case x < 0.62:
			set("status_other_401_403", 1)
		case x < 0.90:
			set("status_other_404", 1)
		default:
			set("status_other_2xx", 1)
		}
		set("key_overlap_other", noise(0.12, 0.12))
		set("length_ratio_other", noise(0.15, 0.14))
		set("private_keys_other", 0)
		set("status_anon_2xx", boolF(rng.Float64() < 0.05))
		set("key_overlap_anon", noise(0.1, 0.1))
		set("length_ratio_anon", noise(0.12, 0.1))
		set("signal_count", float64(rng.Intn(2)))
	case LabelPublic:
		// Everyone gets it, no private keys: the classic
		// false positive for status-only heuristics.
		set("status_other_2xx", 1)
		set("status_anon_2xx", boolF(rng.Float64() < 0.9))
		set("key_overlap_other", noise(0.95, 0.08))
		set("key_overlap_anon", noise(0.93, 0.1))
		set("length_ratio_other", noise(1.0, 0.1))
		set("length_ratio_anon", noise(0.98, 0.12))
		set("private_keys_other", float64(privOwner))
		set("private_keys_anon", float64(privOwner))
		set("signal_count", float64(rng.Intn(3)))
	case LabelShared:
		// Authenticated-shared (forum/feed): other 2xx,
		// anon refused, some private-looking keys that
		// are actually shared by design. Hard negative —
		// the crAPI community-post lesson (2026-12-16).
		set("status_other_2xx", 1)
		set("status_anon_2xx", boolF(rng.Float64() < 0.1))
		set("key_overlap_other", noise(0.9, 0.12))
		set("key_overlap_anon", noise(0.12, 0.12))
		set("length_ratio_other", noise(0.95, 0.2))
		set("length_ratio_anon", noise(0.15, 0.12))
		set("private_keys_other", float64(privOwner))
		set("private_keys_anon", 0)
		set("signal_count", float64(1+rng.Intn(3)))
	}
	return Row{Features: f, Label: label, Source: "synthetic"}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
