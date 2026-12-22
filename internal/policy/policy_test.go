package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	p := Default()
	if p.ToolAction("s", "anything") != RequireApproval {
		t.Fatal("unknown tools must require approval")
	}
	if p.SurfacesFor("s").Sampling != Deny {
		t.Fatal("sampling must default to deny")
	}
	if time.Duration(p.ApprovalTimeout) != DefaultApprovalTimeout {
		t.Fatal("timeout default")
	}
}

func TestExampleParses(t *testing.T) {
	p, err := Parse([]byte(Example))
	if err != nil {
		t.Fatal(err)
	}
	if p.ToolAction("x", "read_file") != Allow || p.ToolAction("x", "delete_repo") != Deny || p.ToolAction("x", "write") != RequireApproval {
		t.Fatal("pattern matching")
	}
}

func TestServerOverride(t *testing.T) {
	p, err := Parse([]byte(`{"version":1,"tools":{"*":"allow"},"servers":{"gh":{"default_tool_action":"deny","tools":{"get_issue":"allow"},"results":{"on_suspicious":"block"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.ToolAction("gh", "get_issue") != Allow || p.ToolAction("other", "x") != Allow {
		t.Fatal("override")
	}
	// global "*" still applies before the server default
	if p.ToolAction("gh", "x") != Allow {
		t.Fatal("global pattern")
	}
	if p.ResultsFor("gh").OnSuspicious != Block || p.ResultsFor("other").OnSuspicious != Mark {
		t.Fatal("results override")
	}
	if !*p.ResultsFor("gh").RedactSecrets {
		t.Fatal("redact inherits")
	}
}

func TestInvalid(t *testing.T) {
	for _, s := range []string{
		`{}`, `{"version":1,"default_tool_action":"maybe"}`, `{"version":1,"unknown":1}`,
		`{"version":1,"tools":{"[":"allow"}}`, `{"version":1,"approval_timeout":"-1s"}`,
		`{"version":1,"surfaces":{"sampling":"yes"}}`, `not json`, `{"version":1} {}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("expected error for %s", s)
		}
	}
}

func TestLoaderFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	l := NewLoader(path)
	if p, err := l.Get(); err != nil || p == nil {
		t.Fatal("missing file must give defaults")
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := l.Get(); err == nil {
		t.Fatal("broken file must fail")
	}
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o666); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0o666)
	time.Sleep(300 * time.Millisecond)
	if _, err := l.Get(); err == nil {
		t.Fatal("world-writable file must fail")
	}
	os.Chmod(path, 0o600)
	time.Sleep(300 * time.Millisecond)
	if _, err := l.Get(); err != nil {
		t.Fatal(err)
	}
}
