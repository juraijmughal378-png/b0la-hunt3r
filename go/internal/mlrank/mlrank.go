// Package mlrank is the ML ranking layer (Ultra Pro Max
// upgrade, 2026-12-17). HARD RULE: the model only ranks
// which candidate endpoints to test first. It never
// confirms a finding — CONFIRMED verdicts remain the
// deterministic oracle's alone. Rank is order only:
// everything is still tested.
//
// Features are structural only: method class, ID type,
// status triple, length ratio, JSON key-set overlap,
// private-field presence flags. No tokens, cookies,
// emails, canary values, URLs or response values ever
// enter a feature row, so datasets are safe to publish
// (e.g. Kaggle) and train on free GPU/TPU quota.
package mlrank

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Label is the ground-truth class of a candidate, from
// oracle verdicts / truth files / synthetic generation.
type Label string

const (
	LabelConfirmed Label = "confirmed" // oracle proved cross-identity access
	LabelDefended  Label = "defended"  // other identity correctly refused
	LabelPublic    Label = "public"    // intentionally public data
	LabelShared    Label = "shared"    // intentionally shared (forum/feed)
)

// Binary maps a label to the ranking target: 1 only for
// oracle-confirmed. Public/shared are negatives — ranking
// them high wastes tester time exactly like defended.
func (l Label) Binary() int {
	if l == LabelConfirmed {
		return 1
	}
	return 0
}

func (l Label) Valid() bool {
	switch l {
	case LabelConfirmed, LabelDefended, LabelPublic, LabelShared:
		return true
	}
	return false
}

// IDType classifies the object identifier in the path.
type IDType int

const (
	IDNone IDType = iota
	IDInt
	IDUUID
	IDGlobalID // Relay-style base64 global ID (taxonomy: systematic abuse)
	IDSlug
	IDHash
)

// FeatureNames is the frozen schema order. Training
// (Kaggle notebook) and Go inference must agree exactly;
// append-only changes, never reorder.
var FeatureNames = []string{
	"method_write",     // PUT/PATCH/POST state-changing
	"method_delete",    // DELETE
	"id_type",          // IDType ordinal
	"path_depth",       // path segments
	"path_user_token",  // users/account/profile/me segment
	"path_admin_token", // admin/manage segment
	"path_collection",  // collection (no object ID) endpoint
	"graphql",          // GraphQL endpoint
	"status_owner_2xx",
	"status_other_2xx",
	"status_anon_2xx",
	"status_other_401_403",
	"status_other_404",
	"length_ratio_other", // len(other body)/len(owner body), capped
	"length_ratio_anon",
	"key_overlap_other", // Jaccard of JSON key sets owner vs other
	"key_overlap_anon",
	"private_keys_owner", // count of private-looking keys, owner view
	"private_keys_other", // count in other-identity view
	"private_keys_anon",
	"owner_key_count",
	"signal_count", // heuristic signals fired pre-oracle
}

// Row is one labelled candidate. Source is provenance
// ("synthetic", "lab-holdout", "export") — never a URL.
type Row struct {
	Features []float64 `json:"features"`
	Label    Label     `json:"label"`
	Source   string    `json:"source"`
}

// Validate checks schema conformance and rejects any
// non-finite feature (a NaN would poison training).
func (r Row) Validate() error {
	if len(r.Features) != len(FeatureNames) {
		return fmt.Errorf("mlrank: %d features, schema has %d",
			len(r.Features), len(FeatureNames))
	}
	for i, v := range r.Features {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("mlrank: feature %s not finite", FeatureNames[i])
		}
	}
	if !r.Label.Valid() {
		return fmt.Errorf("mlrank: invalid label %q", r.Label)
	}
	return nil
}

// CSVHeader is the dataset header line.
func CSVHeader() string {
	return strings.Join(append(append([]string{}, FeatureNames...),
		"label", "label_binary", "source"), ",")
}

// CSV renders one row. Values are numbers/labels only.
func (r Row) CSV() string {
	parts := make([]string, 0, len(r.Features)+3)
	for _, v := range r.Features {
		parts = append(parts, fmt.Sprintf("%.6g", v))
	}
	parts = append(parts, string(r.Label),
		fmt.Sprint(r.Label.Binary()), r.Source)
	return strings.Join(parts, ",")
}

// Stats summarises a dataset for the dataset card.
type Stats struct {
	Rows      int
	ByLabel   map[Label]int
	Positives int
}

func Summarise(rows []Row) Stats {
	s := Stats{Rows: len(rows), ByLabel: map[Label]int{}}
	for _, r := range rows {
		s.ByLabel[r.Label]++
		s.Positives += r.Label.Binary()
	}
	return s
}

// SortedLabels returns labels present, stable order.
func (s Stats) SortedLabels() []Label {
	out := make([]Label, 0, len(s.ByLabel))
	for l := range s.ByLabel {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func boolF(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
