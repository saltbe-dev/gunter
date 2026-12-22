package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// publish writes, signs (with the CLI) and returns the paths of a list.
func (e *env) publishIntel(dir, key string, version int, entries string) (string, string) {
	e.t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("free-%d.json", version))
	list := fmt.Sprintf(`{"format":"gunter-intel/1","channel":"free","version":%d,"generated":"2026-12-22T00:00:00Z","license":"CC-BY-4.0","entries":[%s]}`, version, entries)
	if err := os.WriteFile(p, []byte(list), 0o644); err != nil {
		e.t.Fatal(err)
	}
	e.mustCLI("intel", "sign", "--key", key+".key", p)
	return p, p + ".minisig"
}

const patternEntry = `{"id":"GI-2026-0001","type":"pattern","indicator":"get_docs","severity":"high","description":"test: poisoned docs tool","source":"https://example.org/e2e","date":"2026-12-01"}`
const serverEntry = `{"id":"GI-2026-0002","type":"mcp_server","indicator":"mcptestserver-benign","severity":"critical","description":"test: known bad server","source":"https://example.org/e2e","date":"2026-12-02"}`

func TestIntelBlocksListedServerAndTool(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	dir := t.TempDir()
	key := filepath.Join(dir, "saltbe")
	e.mustCLI("intel", "keygen", "--out", key)
	e.mustCLI("intel", "trust", key+".pub")
	if out := e.mustCLI("intel", "status"); !strings.Contains(out, "no list installed") {
		t.Fatalf("status: %s", out)
	}

	// version 1: a pattern that lists one tool
	l1, s1 := e.publishIntel(dir, key, 1, patternEntry)
	e.mustCLI("intel", "install", l1, s1)
	c := e.startStdio("intel1", "benign")
	c.init()
	tools := c.tools()
	if contains(tools, "get_docs") || !contains(tools, "echo") {
		t.Fatalf("listed tool exposed: %v", tools)
	}
	r := decode(t, c.call("get_docs", map[string]any{}, 10*time.Second))
	if !r.IsError {
		t.Fatalf("listed tool callable: %+v", r)
	}
	if !strings.Contains(e.auditLog(), `"event":"intel"`) {
		t.Fatal("intel block not logged")
	}

	// version 2: the server itself is listed; it is blocked on connect
	l2, s2 := e.publishIntel(dir, key, 2, patternEntry+","+serverEntry)
	e.mustCLI("intel", "install", l2, s2)
	c2 := e.startStdio("intel2", "benign")
	m := c2.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "e2e"}}, 10*time.Second)
	if m.Error == nil || !strings.Contains(m.Error.Message, "GI-2026-0002") {
		t.Fatalf("listed server connected: %+v", m)
	}
	if out, _ := e.cli("intel", "check", "--name", "mcptestserver-benign"); !strings.Contains(out, "LISTED GI-2026-0002") {
		t.Fatalf("check: %s", out)
	}

	// downgrade refused
	if out, err := e.cli("intel", "install", l1, s1); err == nil || !strings.Contains(out, "older") {
		t.Fatalf("downgrade accepted: %s", out)
	}
	// a list signed by an unknown key is refused
	other := filepath.Join(dir, "other")
	e.mustCLI("intel", "keygen", "--out", other)
	l3, s3 := e.publishIntel(dir, other, 3, "")
	if out, err := e.cli("intel", "install", l3, s3); err == nil || !strings.Contains(out, "unknown key") {
		t.Fatalf("foreign key accepted: %s", out)
	}

	// tampering with the local copy: rejected and not used
	cur := filepath.Join(e.home, "intel", "current.json")
	b, _ := os.ReadFile(cur)
	var bd map[string]any
	json.Unmarshal(b, &bd)
	raw, _ := base64.StdEncoding.DecodeString(bd["list"].(string))
	bd["list"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"critical"`, `"low"`, 1)))
	b, _ = json.Marshal(bd)
	os.WriteFile(cur, b, 0o600)
	if out := e.mustCLI("intel", "status"); !strings.Contains(out, "REJECTED") {
		t.Fatalf("tampered copy not reported: %s", out)
	}
	c3 := e.startStdio("intel3", "benign")
	c3.init()
	waitFor(t, "alert", 5*time.Second, func() bool { return strings.Contains(c3.stderr.String(), "Gunter Intel copy rejected") })
}
