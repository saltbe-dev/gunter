package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	gunterBin string
	serverBin string
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "gunter-e2e-")
	if err != nil {
		panic(err)
	}
	gunterBin = filepath.Join(dir, "gunter")
	serverBin = filepath.Join(dir, "mcptestserver")
	for bin, pkg := range map[string]string{gunterBin: "../cmd/gunter", serverBin: "../internal/testmcp/mcptestserver"} {
		args := []string{"build", "-o", bin}
		env := append(os.Environ(), "CGO_ENABLED=0")
		// GUNTER_E2E_RACE=1 builds the binaries under test with the race
		// detector, so the proxies themselves are checked for data races.
		if os.Getenv("GUNTER_E2E_RACE") == "1" {
			args = append(args, "-race")
			env = os.Environ()
			if f := os.Getenv("GUNTER_E2E_LDFLAGS"); f != "" {
				args = append(args, "-ldflags="+f)
			}
		}
		cmd := exec.Command("go", append(args, pkg)...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s", pkg, err, out)
			os.Exit(1)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// env holds one Gunter home.
type env struct {
	t    *testing.T
	home string
}

func newEnv(t *testing.T) *env {
	return &env{t: t, home: filepath.Join(t.TempDir(), "gunter-home")}
}

func (e *env) environ() []string {
	return append(os.Environ(), "GUNTER_HOME="+e.home)
}

func (e *env) writePolicy(s string) {
	e.t.Helper()
	os.MkdirAll(e.home, 0o700)
	if err := os.WriteFile(filepath.Join(e.home, "policy.json"), []byte(s), 0o600); err != nil {
		e.t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // policy cache window
}

// cli runs a gunter subcommand and returns stdout.
func (e *env) cli(args ...string) (string, error) {
	cmd := exec.Command(gunterBin, args...)
	cmd.Env = e.environ()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String() + errb.String(), err
	}
	return out.String(), nil
}

func (e *env) mustCLI(args ...string) string {
	e.t.Helper()
	out, err := e.cli(args...)
	if err != nil {
		e.t.Fatalf("gunter %v: %v\n%s", args, err, out)
	}
	return out
}

func (e *env) auditLog() string {
	b, _ := os.ReadFile(filepath.Join(e.home, "audit.jsonl"))
	return string(b)
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// stdioClient drives "gunter stdio" like an MCP client.
type stdioClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     io.WriteCloser
	stderr *syncBuf
	seq    int

	mu       sync.Mutex
	waiters  map[string]chan *rpcMsg
	notes    []string
	onServer func(m *rpcMsg) any // answers server->client requests
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func (e *env) startStdio(server, scenario string) *stdioClient {
	e.t.Helper()
	cmd := exec.Command(gunterBin, "stdio", "--server", server, "--", serverBin, "--scenario", scenario)
	cmd.Env = e.environ()
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	c := &stdioClient{t: e.t, cmd: cmd, in: in, stderr: &syncBuf{}, waiters: map[string]chan *rpcMsg{}}
	cmd.Stderr = c.stderr
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var m rpcMsg
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				continue
			}
			c.dispatch(&m)
		}
	}()
	e.t.Cleanup(func() {
		in.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
		}
		checkRace(e.t, c.stderr.String())
	})
	return c
}

func (c *stdioClient) dispatch(m *rpcMsg) {
	switch {
	case m.Method != "" && len(m.ID) > 0:
		var res any = map[string]any{}
		c.mu.Lock()
		h := c.onServer
		c.mu.Unlock()
		if h != nil {
			res = h(m)
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": res})
		c.in.Write(append(b, '\n'))
	case m.Method != "":
		c.mu.Lock()
		c.notes = append(c.notes, m.Method)
		c.mu.Unlock()
	default:
		c.mu.Lock()
		ch := c.waiters[string(m.ID)]
		c.mu.Unlock()
		if ch != nil {
			ch <- m
		}
	}
}

func (c *stdioClient) sendRaw(line string) {
	c.in.Write([]byte(line + "\n"))
}

func (c *stdioClient) request(method string, params any, timeout time.Duration) *rpcMsg {
	c.t.Helper()
	c.mu.Lock()
	c.seq++
	id := fmt.Sprint(c.seq)
	ch := make(chan *rpcMsg, 1)
	c.waiters[id] = ch
	c.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.seq, "method": method, "params": params})
	c.in.Write(append(b, '\n'))
	select {
	case m := <-ch:
		return m
	case <-time.After(timeout):
		c.t.Fatalf("timeout waiting for %s; stderr:\n%s", method, c.stderr.String())
	}
	return nil
}

func (c *stdioClient) notify(method string) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	c.in.Write(append(b, '\n'))
}

func (c *stdioClient) notifications() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.notes...)
}

func (c *stdioClient) init() {
	c.t.Helper()
	r := c.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"sampling": map[string]any{}}, "clientInfo": map[string]any{"name": "e2e", "version": "1"}}, 10*time.Second)
	if r.Error != nil {
		c.t.Fatalf("initialize: %+v", r.Error)
	}
	c.notify("notifications/initialized")
}

// listTools follows pagination and returns tool names.
func listTools(t *testing.T, req func(string, any) *rpcMsg) []string {
	t.Helper()
	var names []string
	cursor := ""
	for i := 0; i < 20; i++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		r := req("tools/list", params)
		if r.Error != nil {
			t.Fatalf("tools/list: %+v", r.Error)
		}
		var res struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		json.Unmarshal(r.Result, &res)
		for _, tl := range res.Tools {
			names = append(names, tl.Name)
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return names
}

func (c *stdioClient) tools() []string {
	return listTools(c.t, func(m string, p any) *rpcMsg { return c.request(m, p, 10*time.Second) })
}

func (c *stdioClient) call(name string, args any, timeout time.Duration) *rpcMsg {
	return c.request("tools/call", map[string]any{"name": name, "arguments": args}, timeout)
}

// callResult is a decoded tools/call result.
type callResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent map[string]any `json:"structuredContent"`
	IsError           bool           `json:"isError"`
	Meta              map[string]any `json:"_meta"`
}

func decode(t *testing.T, m *rpcMsg) callResult {
	t.Helper()
	if m.Error != nil {
		t.Fatalf("unexpected error: %+v", m.Error)
	}
	var r callResult
	if err := json.Unmarshal(m.Result, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r callResult) text() string {
	var parts []string
	for _, c := range r.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var approvalIDRe = regexp.MustCompile(`(?m)^\s+([a-f0-9]{8})\s+`)

// waitApproval polls "gunter approvals" until a pending id appears.
func (e *env) waitApproval() string {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out := e.mustCLI("approvals")
		if m := approvalIDRe.FindStringSubmatch(out); m != nil {
			return m[1]
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatal("no pending approval appeared")
	return ""
}

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

var _ = context.Background

func checkRace(t *testing.T, stderr string) {
	if strings.Contains(stderr, "WARNING: DATA RACE") {
		t.Errorf("data race in gunter:\n%s", stderr)
	}
}
