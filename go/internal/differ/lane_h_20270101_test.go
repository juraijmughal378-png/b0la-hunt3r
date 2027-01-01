package differ

// Lane H 2027-01-01: a UTF-16 rendering of the same
// body (charset=utf-16) normalised to NUL-riddled text
// that compared unequal to its UTF-8 twin — a false
// body_split in existoracle and a false "Not bypassed"
// in the similarity baseline, while the oracle now
// reads the same spelling as proof.

import "testing"

func laneHUTF16(s string, bigEndian bool) string {
	b := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		if bigEndian {
			b = append(b, 0, s[i])
		} else {
			b = append(b, s[i], 0)
		}
	}
	return string(b)
}

func TestLaneHUTF16BodyComparesEqual(t *testing.T) {
	a := `{"error":"not found","code":404}`
	for name, body := range map[string]string{
		"utf16le":     laneHUTF16(a, false),
		"utf16be":     laneHUTF16(a, true),
		"utf16le bom": "\xff\xfe" + laneHUTF16(a, false),
		"utf16be bom": "\xfe\xff" + laneHUTF16(a, true),
	} {
		if !Diff(a, body).Equal {
			t.Errorf("%s: Diff not equal: %+v", name, Diff(a, body).Differences)
		}
		if NormalizeBody(body) != NormalizeBody(a) {
			t.Errorf("%s: NormalizeBody %q != %q", name, NormalizeBody(body), NormalizeBody(a))
		}
		if !DiffForContentType("application/json; charset=utf-16", a, body).Equal {
			t.Errorf("%s: DiffForContentType not equal", name)
		}
	}
	// Different content in UTF-16 still differs.
	other := laneHUTF16(`{"error":"forbidden","code":403}`, false)
	if Diff(a, other).Equal {
		t.Error("different UTF-16 body compared equal")
	}
	// A binary body with scattered NULs is not UTF-16
	// text and must not be rewritten into equality.
	bin1 := "\x00\x01\x02\x03\x00\x05\x06\x07"
	bin2 := "\x00\x01\x02\x04\x00\x05\x06\x07"
	if Diff(bin1, bin2).Equal {
		t.Error("distinct binary bodies compared equal")
	}
}
