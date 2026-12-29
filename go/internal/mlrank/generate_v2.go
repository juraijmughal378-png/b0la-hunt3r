package mlrank

import "math/rand"

// GenerateV2 is the harder synthetic distribution from
// the 2026-12-17 evening research: paired hard negatives
// that break shortcut features.
//   - prevalence 22% confirmed (v1: 30%)
//   - confirmed stripped-field hard positives 18% (v1: 8%)
//   - confirmed where anon also succeeds 25% (broken-auth
//     overlap — anon-2xx must not veto ranking)
//   - shared rows with many private-looking keys
//   - auth-required public rows (anon refused)
//   - defended 200-empty rows more common
//   - cache-leak / collection-leak shapes
//   - signal_count decorrelated (heuristic noise)
func GenerateV2(seed int64, n int) []Row {
	if n <= 0 || n > maxGenerateRows {
		return []Row{} // negative/huge n panicked make() (2026-12-29c)
	}
	rng := rand.New(rand.NewSource(seed))
	rows := make([]Row, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, genRowV2(rng))
	}
	return rows
}

func pickLabelV2(rng *rand.Rand) Label {
	switch x := rng.Float64(); {
	case x < 0.22:
		return LabelConfirmed
	case x < 0.60:
		return LabelDefended
	case x < 0.80:
		return LabelPublic
	default:
		return LabelShared
	}
}

func genRowV2(rng *rand.Rand) Row {
	// Start from v1 shape, then apply v2 adversarial
	// transforms. Label is re-picked for v2 prevalence;
	// regenerate until label matches to keep conditional
	// distributions coherent.
	want := pickLabelV2(rng)
	var r Row
	for {
		r = genRow(rng)
		if r.Label == want {
			break
		}
	}
	r.Source = "synthetic-v2"
	idx := map[string]int{}
	for i, n := range FeatureNames {
		idx[n] = i
	}
	set := func(name string, v float64) {
		if name == "key_overlap_other" || name == "key_overlap_anon" {
			v = clamp(v, 0, 0.99)
		}
		r.Features[idx[name]] = v
	}
	get := func(name string) float64 { return r.Features[idx[name]] }
	noise := func(base, spread float64) float64 {
		return clamp(base+(rng.Float64()*2-1)*spread, 0, 2)
	}

	// Decorrelate heuristic signal count for all labels.
	if rng.Float64() < 0.5 {
		set("signal_count", float64(rng.Intn(5)))
	}

	switch r.Label {
	case LabelConfirmed:
		if rng.Float64() < 0.12 { // extra stripped-field
			set("key_overlap_other", noise(0.35, 0.2))
			set("length_ratio_other", noise(0.4, 0.25))
		}
		if rng.Float64() < 0.25 { // anon also succeeds
			set("status_anon_2xx", 1)
			set("key_overlap_anon", noise(0.85, 0.15))
			set("length_ratio_anon", noise(0.9, 0.15))
			set("private_keys_anon", get("private_keys_other"))
		}
		if rng.Float64() < 0.03 { // read refused, write succeeds shape
			set("status_other_401_403", 1)
		}
		if rng.Float64() < 0.02 {
			set("status_other_404", 1) // existence-hiding on read
		}
		if rng.Float64() < 0.10 { // collection leak shape
			set("path_collection", 1)
			set("id_type", float64(IDNone))
		}
	case LabelDefended:
		if rng.Float64() < 0.20 { // 200-empty / stripped
			set("status_other_2xx", 1)
			set("status_other_401_403", 0)
			set("status_other_404", 0)
			set("key_overlap_other", noise(0.3, 0.2))
			set("length_ratio_other", noise(0.35, 0.2))
		}
		if rng.Float64() < 0.10 { // private keys in error body keys only
			set("private_keys_other", float64(rng.Intn(2)))
		}
	case LabelPublic:
		if rng.Float64() < 0.35 { // auth-required public
			set("status_anon_2xx", 0)
			set("key_overlap_anon", noise(0.12, 0.12))
			set("length_ratio_anon", noise(0.15, 0.12))
			set("private_keys_anon", 0)
		}
		if rng.Float64() < 0.15 { // stray private-looking keys
			set("private_keys_owner", float64(1+rng.Intn(3)))
			set("private_keys_other", get("private_keys_owner"))
		}
	case LabelShared:
		if rng.Float64() < 0.45 { // many private-looking shared keys
			v := float64(2 + rng.Intn(3)) // cap 4: 5 leaked shared
			set("private_keys_owner", v)
			set("private_keys_other", v)
		}
		if rng.Float64() < 0.12 { // cache-leak shape: anon cached body
			set("status_anon_2xx", 1)
			set("key_overlap_anon", noise(0.8, 0.15))
			set("private_keys_anon", get("private_keys_other"))
		}
	}
	return r
}
