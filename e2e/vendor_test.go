package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVendorDueDiligence(t *testing.T) {
	e := newEnv(t)
	e.mustCLI("init")
	if out := e.mustCLI("vendor", "new", "Acme Mail", "--domain", "acme.example"); !strings.Contains(out, "acme-mail created") {
		t.Fatal(out)
	}
	if p := e.mustCLI("vendor", "prompt", "acme-mail"); !strings.Contains(p, "VD-03 ISO 27001") || !strings.Contains(p, "never state that a vendor holds a certification without a source") && !strings.Contains(p, "Never state that a vendor holds a certification without a source") {
		t.Fatal(p)
	}
	e.mustCLI("vendor", "set", "acme-mail", "VD-08", "verified", "--url", "https://acme.example/security", "--quote", "TLS 1.2+ everywhere, HSTS")
	f := filepath.Join(t.TempDir(), "v.json")
	os.WriteFile(f, []byte(`{"format":"gunter-vendor/1","vendor":"Acme Mail","domain":"acme.example","items":[{"id":"VD-04","status":"verified","summary":"SOC 2 Type II"}]}`), 0o600)
	if out := e.mustCLI("vendor", "import", "acme-mail", f); !strings.Contains(out, "VD-04: no evidence") {
		t.Fatal(out)
	}
	md := e.mustCLI("vendor", "report", "acme-mail")
	for _, want := range []string{"VD-04 SOC 2: Not verified", "VD-08 Encryption in transit: Verified (vendor's own documentation)", "<https://acme.example/security>"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q:\n%s", want, md)
		}
	}
	if out := e.mustCLI("vendor", "list"); !strings.Contains(out, "acme-mail") {
		t.Fatal(out)
	}
}

func TestServeVendorAPI(t *testing.T) {
	e := newEnv(t)
	s := e.startServeWith(map[string]any{"servers": map[string]any{}})
	ctx := context.Background()
	if _, err := s.admin.VendorNew(ctx, "Acme Mail", "acme.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.admin.VendorNew(ctx, "Acme Mail", "acme.example"); err == nil {
		t.Fatal("duplicate accepted")
	}
	p, err := s.admin.VendorPrompt(ctx, "acme-mail")
	if err != nil || !strings.Contains(p, "VD-22") {
		t.Fatalf("prompt: %v", err)
	}
	res, err := s.admin.VendorImport(ctx, "acme-mail", json.RawMessage(`{"format":"gunter-vendor/1","items":[{"id":"VD-03","status":"verified","evidence":[{"url":"https://acme.example/trust"}]}]}`))
	if err != nil || !strings.Contains(string(res), `"warnings"`) {
		t.Fatalf("import: %v %s", err, res)
	}
	md, err := s.admin.VendorReport(ctx, "acme-mail")
	if err != nil || !strings.Contains(md, "Claimed by the vendor") {
		t.Fatalf("report: %v\n%s", err, md)
	}
	if _, err := s.admin.VendorReport(ctx, "..%2Fetc"); err == nil {
		t.Fatal("bad id accepted")
	}
	if l, err := s.admin.Vendors(ctx); err != nil || !strings.Contains(string(l), "acme-mail") {
		t.Fatal(err)
	}
}
