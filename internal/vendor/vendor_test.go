package vendor

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

func newA(t *testing.T) *Assessment {
	t.Helper()
	a, err := New("Acme Mail", "acme.example", now)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func item(a *Assessment, id string) Answer {
	for _, it := range a.Items {
		if it.ID == id {
			return it
		}
	}
	return Answer{}
}

func TestNewAllNotVerified(t *testing.T) {
	a := newA(t)
	if a.Slug != "acme-mail" || len(a.Items) != len(Checklist) {
		t.Fatalf("%+v", a)
	}
	for _, it := range a.Items {
		if it.Status != NotVerified {
			t.Fatalf("%s: %s", it.ID, it.Status)
		}
	}
	if _, err := New("x", "not a domain", now); err == nil {
		t.Fatal("bad domain accepted")
	}
	sections := map[string]bool{}
	for _, it := range Checklist {
		sections[it.Section] = true
	}
	if len(sections) != 6 {
		t.Fatalf("want the 6 areas of the spec, got %v", sections)
	}
}

func TestNoEvidenceIsNotVerified(t *testing.T) {
	a := newA(t)
	w, err := a.Import([]byte(`{"format":"gunter-vendor/1","items":[
		{"id":"VD-03","status":"verified","summary":"They are ISO 27001 certified."},
		{"id":"VD-08","status":"verified","evidence":[{"url":"http://acme.example/security"}]},
		{"id":"VD-09","status":"verified","evidence":[{"url":"https://10.0.0.1/x"}]}]}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(w) != 3 {
		t.Fatalf("warnings %v", w)
	}
	for _, id := range []string{"VD-03", "VD-08", "VD-09"} {
		if s := item(a, id).Status; s != NotVerified {
			t.Fatalf("%s %s", id, s)
		}
	}
	md := a.Markdown()
	if strings.Contains(md, "VD-03 ISO 27001: Verified") || !strings.Contains(md, "VD-03 ISO 27001: Not verified") {
		t.Fatal(md)
	}
}

func TestCertificationNeedsIndependentSource(t *testing.T) {
	a := newA(t)
	_, err := a.Import([]byte(`{"format":"gunter-vendor/1","items":[
		{"id":"VD-03","status":"verified","evidence":[{"url":"https://www.acme.example/trust","quote":"We are ISO 27001 certified","accessed":"2026-12-20"}]},
		{"id":"VD-04","status":"verified","evidence":[{"url":"https://registry.auditor.example/acme","quote":"SOC 2 Type II, 2026"}]},
		{"id":"VD-06","status":"not_applicable","summary":"No health data."},
		{"id":"VD-02","status":"concern","summary":"Breach in 2025, disclosed after 3 months.","evidence":[{"url":"https://news.example/acme-breach"}]}]}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if !item(a, "VD-03").SelfAttested || item(a, "VD-04").SelfAttested {
		t.Fatal("independence not computed")
	}
	md := a.Markdown()
	for _, want := range []string{
		"VD-03 ISO 27001: Claimed by the vendor (not independently confirmed)",
		"VD-04 SOC 2: Verified",
		"<https://registry.auditor.example/acme> (independent source, read 2026-12-22)",
		"<https://www.acme.example/trust> (vendor's own site, read 2026-12-20)",
		"VD-06 HIPAA (when applicable): Not applicable",
		"**Concerns:** VD-02 Incident history",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in\n%s", want, md)
		}
	}
	s := a.Summarize()
	if s.Counts[Verified] != 2 || s.Counts[NotApplicable] != 1 || s.Coverage != 14.3 {
		t.Fatalf("%+v", s)
	}
}

func TestImportRejects(t *testing.T) {
	for _, in := range []string{
		`{"format":"x","items":[]}`,
		`{"format":"gunter-vendor/1","items":[{"id":"VD-99","status":"verified"}]}`,
		`{"format":"gunter-vendor/1","items":[{"id":"VD-01","status":"great"}]}`,
		`{"format":"gunter-vendor/1","items":[{"id":"VD-06","status":"not_applicable"}]}`,
		`{"format":"gunter-vendor/1","domain":"other.example","items":[]}`,
		`{"format":"gunter-vendor/1","items":[],"extra":1}`,
	} {
		if _, err := newA(t).Import([]byte(in), now); err == nil {
			t.Fatalf("accepted %s", in)
		}
	}
}

func TestSecretsInTextAreRedacted(t *testing.T) {
	a := newA(t)
	// Test data, not a key: built at run time so no key-like literal is in the source.
	fake := strings.Join([]string{"EXEMPLO", "NAO", "E", "CHAVE", "q7W3"}, "-")
	in := strings.Replace(`{"format":"gunter-vendor/1","items":[{"id":"VD-01","status":"verified","summary":"api_key=FAKE","evidence":[{"url":"https://news.example/a"}]}]}`, "FAKE", fake, 1)
	if _, err := a.Import([]byte(in), now); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a.Markdown(), fake) {
		t.Fatal("secret in report")
	}
}

func TestStore(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	a := newA(t)
	if err := s.Save(a); err != nil {
		t.Fatal(err)
	}
	b, err := s.Load("acme-mail")
	if err != nil || b.Domain != "acme.example" {
		t.Fatal(err)
	}
	if _, err := s.Load("../x"); err == nil {
		t.Fatal("path traversal")
	}
	if _, err := s.Load("nope"); err != ErrNotFound {
		t.Fatal(err)
	}
	l, _ := s.List()
	if len(l) != 1 {
		t.Fatal(l)
	}
}
