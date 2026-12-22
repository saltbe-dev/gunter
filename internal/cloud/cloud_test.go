package cloud

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/saltbe-dev/gunter/internal/findings"
)

func TestBuildKeepsOnlyAllowedFields(t *testing.T) {
	now := time.Now().UTC()
	code := `rows, err := db.Query("SELECT * FROM orders WHERE id = " + id)`
	p := &findings.Project{ID: "shop-1a2b3c4d", Name: "shop", Path: "/home/alice/shop", Scans: []findings.ScanRecord{{Time: now, Kind: "static", Grade: "D"}},
		Findings: map[string]*findings.Tracked{
			"f1": {Finding: findings.Finding{ID: "f1", Rule: "sql-concatenation", Title: "SQL query built from strings", Severity: "high", Source: "static",
				File: "internal/db/orders.go", Line: 42, What: code, Why: "w", Evidence: code, Fix: code}, Status: "open", FirstSeen: now},
			"f2": {Finding: findings.Finding{ID: "f2", Rule: "review", Title: "token=" + strings.Repeat("Ab3", 10) + " in orders.go", Severity: "medium", Source: "review", Checklist: "GA-13"}, Status: "fixed", FixedBy: "brine:alice"},
		}}
	b, _ := json.Marshal(Build([]*findings.Project{p}, nil, now))
	s := string(b)
	for _, bad := range []string{"SELECT", "orders.go", "/home/alice", "\"shop\"", "Ab3Ab3", "alice", "\"line\""} {
		if strings.Contains(s, bad) {
			t.Errorf("%q in payload: %s", bad, s)
		}
	}
	if !strings.Contains(s, "sql-concatenation") || !strings.Contains(s, "Review finding GA-13") || !strings.Contains(s, `"fixed_by":"user"`) {
		t.Fatal(s)
	}
	if err := CheckPayload(b); err != nil {
		t.Fatal(err)
	}
	if CheckPayload([]byte(`{"x":"password=`+strings.Repeat("Zx9", 8)+`"}`)) == nil {
		t.Fatal("secret-like payload accepted")
	}
}

func TestCheckURL(t *testing.T) {
	for _, u := range []string{"http://cloud.example/", "https://u:p@cloud.example/", "ftp://x/"} {
		if _, err := CheckURL(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"https://cloud.example/gunter/v1", "http://127.0.0.1:9/"} {
		if _, err := CheckURL(u); err != nil {
			t.Errorf("%s refused", u)
		}
	}
}
