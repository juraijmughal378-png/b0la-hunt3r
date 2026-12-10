package signals

import "testing"

func TestRemediationCoversEveryModule(t *testing.T) {
	modules := []string{
		"actionlevel", "adminpath", "bulk", "chainleak",
		"enumeration", "errorleak", "existoracle", "fieldvis",
		"grants", "graphql", "methodmix", "rebind", "redirect", "safetypolicy",
		"secondpath", "shadow", "tenantid", "versiondrift",
		"workflow", "xloc",
	}
	seen := map[string]bool{}
	for _, m := range modules {
		fix := Remediation(m, "")
		if fix == "" {
			t.Fatalf("module %s has no remediation", m)
		}
		if seen[fix] {
			t.Fatalf("module %s reuses another module's remediation", m)
		}
		seen[fix] = true
	}
}

func TestRemediationGraphqlIntrospectionDiffers(t *testing.T) {
	if Remediation("graphql", "introspection_served") == Remediation("graphql", "cross_id_served") {
		t.Fatal("introspection fix must differ from cross-ID fix")
	}
}

func TestRemediationUnknownModuleFallsBack(t *testing.T) {
	if Remediation("no-such-module", "") == "" {
		t.Fatal("fallback remediation must not be empty")
	}
}
