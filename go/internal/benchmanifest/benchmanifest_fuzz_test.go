package benchmanifest

import "testing"

func FuzzParseValidateScore(f *testing.F) {
	f.Add([]byte(`{"version":"1","protocol_hash":"x","sealed_at":"2026-12-18T00:00:00Z","cases":[{"id":"c1","lab":"juice","method":"GET","endpoint_template":"/x/{id}","object_ref":"o","owner":"alice","attacker":"bob","access_type":"read","vulnerable":true}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		_ = m.Validate()
		_ = m.Coverage()
		h1, h2 := m.SealHash(), m.SealHash()
		if h1 != h2 {
			t.Fatalf("seal hash nondeterministic: %s vs %s", h1, h2)
		}
		verdicts := map[string]string{}
		for _, c := range m.Cases {
			verdicts[c.ID] = "Bypassed!"
		}
		if _, err := m.ScoreExternal(verdicts); err != nil {
			// Invalid/unsealed manifests error by design;
			// anything else is a bug.
			if len(m.Validate()) > 0 {
				return
			}
			t.Fatalf("score error on valid manifest: %v", err)
		}
	})
}
