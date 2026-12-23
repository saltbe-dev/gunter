package auditrun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/saltbe-dev/gunter/internal/state"
)

// A tool's finding is closed when the tool runs again without it (also with
// no OSV copy), and stays open while the tool is missing.
func TestToolFindingsAreClosedOnlyByTheirTool(t *testing.T) {
	dir, bin := t.TempDir(), t.TempDir()
	write := func(out string) {
		if err := os.WriteFile(filepath.Join(bin, "gitleaks"), []byte("#!/bin/sh\necho '"+out+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	installed := true
	r := &Runner{Home: state.Home{Dir: t.TempDir()}, Key: []byte("k"), External: true, OSVDirs: []string{},
		LookPath: func(n string) (string, error) {
			if n != "gitleaks" || !installed {
				return "", errors.New("not installed")
			}
			return filepath.Join(bin, n), nil
		}}
	open := func() int {
		t.Helper()
		rep, err := r.Static(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(rep.Findings)
	}
	write(`[{"RuleID":"github-pat","File":"a.env","StartLine":3}]`)
	if n := open(); n != 1 {
		t.Fatalf("%d findings, want 1", n)
	}
	installed = false
	if n := open(); n != 1 {
		t.Fatalf("closed without its tool: %d findings", n)
	}
	installed = true
	write(`[]`)
	if n := open(); n != 0 {
		t.Fatalf("still open: %d findings", n)
	}
}
