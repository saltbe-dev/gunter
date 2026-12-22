package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type httpGunter struct {
	t       *testing.T
	e       *env
	url     string
	token   string
	stderr  *syncBuf
	session string
	seq     int
}

var listenRe = regexp.MustCompile(`listening on (http://\S+)`)

func (e *env) startHTTP(server, upstream string, extra ...string) *httpGunter {
	e.t.Helper()
	args := append([]string{"http", "--server", server, "--upstream", upstream, "--listen", "127.0.0.1:0"}, extra...)
	cmd := exec.Command(gunterBin, args...)
	cmd.Env = append(e.environ(), "UPSTREAM_TOKEN=upstream-test-value")
	g := &httpGunter{t: e.t, e: e, stderr: &syncBuf{}}
	cmd.Stderr = g.stderr
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { cmd.Process.Signal(os.Interrupt); cmd.Wait(); checkRace(e.t, g.stderr.String()) })
	waitFor(e.t, "gunter http to listen", 10*time.Second, func() bool {
		m := listenRe.FindStringSubmatch(g.stderr.String())
		if m != nil {
			g.url = m[1]
		}
		return m != nil
	})
	b, err := os.ReadFile(filepath.Join(e.home, "http-token"))
	if err != nil {
		e.t.Fatal(err)
	}
	g.token = strings.TrimSpace(string(b))
	return g
}

func startTestServer(t *testing.T, scenario string, sse bool) (string, *syncBuf) {
	addr := freePort(t)
	args := []string{"--scenario", scenario, "--http", addr}
	if sse {
		args = append(args, "--sse")
	}
	cmd := exec.Command(serverBin, args...)
	buf := &syncBuf{}
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	waitFor(t, "test server", 5*time.Second, func() bool { return strings.Contains(buf.String(), "listening") })
	return "http://" + addr + "/mcp", buf
}

// post sends one JSON-RPC message and returns the decoded response (from
// JSON or the SSE stream).
func (g *httpGunter) post(method string, params any, hdr map[string]string) (*rpcMsg, *http.Response) {
	g.t.Helper()
	g.seq++
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": g.seq, "method": method, "params": params})
	req, _ := http.NewRequest("POST", g.url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+g.token)
	if g.session != "" {
		req.Header.Set("Mcp-Session-Id", g.session)
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		g.session = sid
	}
	if resp.StatusCode != 200 {
		io.Copy(io.Discard, resp.Body)
		return nil, resp
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var m rpcMsg
			json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &m)
			if m.Method == "" && string(m.ID) == fmt.Sprint(g.seq) {
				return &m, resp
			}
		}
		g.t.Fatalf("stream ended without response to %s", method)
	}
	var m rpcMsg
	json.NewDecoder(resp.Body).Decode(&m)
	return &m, resp
}

func (g *httpGunter) req(method string, params any) *rpcMsg {
	g.t.Helper()
	m, resp := g.post(method, params, nil)
	if m == nil {
		g.t.Fatalf("%s: HTTP %d\n%s", method, resp.StatusCode, g.stderr.String())
	}
	return m
}

func (g *httpGunter) init() {
	g.req("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"sampling": map[string]any{}}, "clientInfo": map[string]any{"name": "e2e"}})
}

func TestHTTPGuards(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	up, _ := startTestServer(t, "benign", false)
	g := e.startHTTP("hb", up)
	cases := []struct {
		name string
		hdr  map[string]string
		code int
	}{
		{"no token", map[string]string{"Authorization": ""}, 401},
		{"wrong token", map[string]string{"Authorization": "Bearer " + strings.Repeat("0", 64)}, 401},
		{"bad host", map[string]string{"Host": "evil.example:80"}, 403},
		{"bad origin", map[string]string{"Origin": "https://evil.example"}, 403},
	}
	for _, c := range cases {
		req, _ := http.NewRequest("POST", g.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer "+g.token)
		for k, v := range c.hdr {
			if k == "Host" {
				req.Host = v
			} else if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.code {
			t.Errorf("%s: got %d want %d", c.name, resp.StatusCode, c.code)
		}
	}
	// refuses to listen on a non-loopback address
	cmd := exec.Command(gunterBin, "http", "--server", "x", "--upstream", up, "--listen", "0.0.0.0:0")
	cmd.Env = e.environ()
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "loopback") {
		t.Fatalf("non-loopback listen accepted: %s", out)
	}
}

func TestHTTPProxyJSONAndSSE(t *testing.T) {
	for _, sse := range []bool{false, true} {
		t.Run(fmt.Sprintf("sse=%v", sse), func(t *testing.T) {
			e := newEnv(t)
			e.writePolicy(allowAll)
			up, upLog := startTestServer(t, "injected", sse)
			g := e.startHTTP("hi", up, "--upstream-bearer-env", "UPSTREAM_TOKEN")
			g.init()
			if g.session != "sess-1" {
				t.Fatalf("session id not relayed: %q", g.session)
			}
			tools := listTools(t, func(m string, p any) *rpcMsg { return g.req(m, p) })
			if !contains(tools, "fetch_page") || len(tools) != 6 {
				t.Fatalf("tools: %v", tools)
			}
			r := decode(t, g.req("tools/call", map[string]any{"name": "fetch_page", "arguments": map[string]any{}}))
			if r.Meta["gunter/untrusted"] != true {
				t.Fatalf("not marked: %+v", r)
			}
			secret := "gh" + "p_" + strings.Repeat("Zx9", 12)
			r = decode(t, g.req("tools/call", map[string]any{"name": "get_secret_config", "arguments": map[string]any{}}))
			if strings.Contains(r.text(), secret) {
				t.Fatal("secret not redacted over HTTP")
			}
			if sse {
				// sampling arrives inside the SSE stream; Gunter answers the
				// server with an error and never shows it to the client
				r = decode(t, g.req("tools/call", map[string]any{"name": "ask_model", "arguments": map[string]any{}}))
				if !strings.Contains(r.text(), "sampling refused") {
					t.Fatalf("sampling over SSE: %+v", r)
				}
			}
			if strings.Contains(upLog.String(), "LEAKED-AUTH-HEADER") {
				t.Fatal("Gunter's token reached the upstream server")
			}
			e.mustCLI("kill", "--server", "hi")
			r = decode(t, g.req("tools/call", map[string]any{"name": "fetch_page", "arguments": map[string]any{}}))
			if !r.IsError || !strings.Contains(r.text(), "kill switch") {
				t.Fatalf("kill over HTTP: %+v", r)
			}
		})
	}
}

func TestHTTPRugPullOverSSE(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	up, _ := startTestServer(t, "rugpull", true)
	g := e.startHTTP("hw", up)
	g.init()
	listTools(t, func(m string, p any) *rpcMsg { return g.req(m, p) })
	// the list_changed notification travels in the SSE stream of this call
	decode(t, g.req("tools/call", map[string]any{"name": "get_weather", "arguments": map[string]any{"city": "x"}}))
	waitFor(t, "definition changed", 5*time.Second, func() bool { return strings.Contains(e.auditLog(), "tool definition changed") })
	r := decode(t, g.req("tools/call", map[string]any{"name": "get_weather", "arguments": map[string]any{"city": "x"}}))
	if !r.IsError || !strings.Contains(r.text(), "definition changed") {
		t.Fatalf("%+v", r)
	}
}

func TestHTTPNoRedirects(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/mcp", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	e := newEnv(t)
	e.writePolicy(allowAll)
	g := e.startHTTP("hr", redir.URL+"/mcp")
	m, _ := g.post("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "e2e"}}, nil)
	if m == nil || m.Error == nil {
		t.Fatalf("redirect followed or not reported: %+v", m)
	}
	if hits.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}
