package fix

import (
	"testing"

	"github.com/saltbe-dev/gunter/internal/findings"
)

func TestMethodPath(t *testing.T) {
	if got := methodPath("GET http://127.0.0.1:4100/api/orders/2"); got != "GET /api/orders/2" {
		t.Fatal(got)
	}
	if methodPath("GET http://127.0.0.1:1/x") != methodPath("GET http://127.0.0.1:2/x") {
		t.Fatal("port must not matter")
	}
}

func TestSameStatic(t *testing.T) {
	f := findings.Finding{ID: "a", Rule: "idor-lookup", File: "main.go"}
	cases := []struct {
		g    findings.Finding
		want bool
	}{
		{findings.Finding{ID: "a"}, true},
		{findings.Finding{ID: "b", Rule: "idor-lookup", File: "main.go"}, true}, // moved code still counts
		{findings.Finding{ID: "c", Rule: "idor-lookup", File: "other.go"}, false},
		{findings.Finding{ID: "d", Rule: "sql-concatenation", File: "main.go"}, false},
	}
	for _, c := range cases {
		if sameStatic(f, c.g) != c.want {
			t.Errorf("%+v", c.g)
		}
	}
	dep := findings.Finding{ID: "x", Rule: "vulnerable-dependency", File: "package-lock.json", Package: "npm:lodash", Advisory: "GHSA-1"}
	if sameStatic(dep, findings.Finding{ID: "y", Rule: dep.Rule, File: dep.File, Package: "npm:lodash", Advisory: "GHSA-2"}) {
		t.Fatal("different advisory matched")
	}
	sec := findings.Finding{ID: "s1", Rule: "hardcoded-secret", File: "a.go", Secret: &findings.SecretRef{Type: "x"}}
	if sameStatic(sec, findings.Finding{ID: "s2", Rule: "hardcoded-secret", File: "a.go"}) {
		t.Fatal("a different secret is a different finding")
	}
}
