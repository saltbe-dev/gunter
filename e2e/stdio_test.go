package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const allowAll = `{"version":1,"default_tool_action":"allow"}`

func TestStdioBenignApprovalFlow(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(`{"version":1,"approval_timeout":"3s","tools":{"read_file":"allow","traduzir":"deny"}}`)
	c := e.startStdio("bench", "benign")
	c.init()
	tools := c.tools() // 5 tools over 3 pages
	for _, want := range []string{"read_file", "get_docs", "traduzir", "farsi_search", "echo"} {
		if !contains(tools, want) {
			t.Fatalf("benign tool %s hidden; got %v\n%s", want, tools, c.stderr.String())
		}
	}
	// allowed by policy; benign result with emoji passes unmarked
	r := decode(t, c.call("read_file", map[string]any{"path": "README"}, 10*time.Second))
	if r.IsError || r.Meta["gunter/untrusted"] != nil || !strings.Contains(r.text(), "👨‍👩‍👧") {
		t.Fatalf("benign result changed: %+v", r)
	}
	// denied by policy
	r = decode(t, c.call("traduzir", map[string]any{"texto": "x"}, 10*time.Second))
	if !r.IsError || !strings.Contains(r.text(), "denied by policy") {
		t.Fatalf("deny: %+v", r)
	}
	// unknown tool -> default require_approval; approve once
	done := make(chan *rpcMsg)
	go func() { done <- c.call("echo", map[string]any{"text": "hello"}, 10*time.Second) }()
	id := e.waitApproval()
	e.mustCLI("approve", id)
	r = decode(t, <-done)
	if r.IsError || r.text() != "hello" {
		t.Fatalf("approved call: %+v", r)
	}
	// the approval covered that call only: the same call needs a new approval
	go func() { done <- c.call("echo", map[string]any{"text": "hello"}, 10*time.Second) }()
	id2 := e.waitApproval()
	if id2 == id {
		t.Fatal("approval id reused")
	}
	e.mustCLI("deny", id2)
	r = decode(t, <-done)
	if !r.IsError || !strings.Contains(r.text(), "denied") {
		t.Fatalf("denied call: %+v", r)
	}
	// no answer -> deny after the timeout
	start := time.Now()
	r = decode(t, c.call("echo", map[string]any{"text": "late"}, 10*time.Second))
	if !r.IsError || !strings.Contains(r.text(), "timeout") || time.Since(start) < 2*time.Second {
		t.Fatalf("timeout: %+v", r)
	}
	// the server's stderr escape sequences never reach our terminal raw
	if strings.ContainsRune(c.stderr.String(), 0x1b) {
		t.Fatal("raw escape sequence forwarded to stderr")
	}
	log := e.auditLog()
	for _, want := range []string{`"decision":"approved"`, `"decision":"deny"`, `"args_hash":"hmac-sha256:`} {
		if !strings.Contains(log, want) {
			t.Fatalf("audit log lacks %s", want)
		}
	}
	if strings.Contains(log, "hello") {
		t.Fatal("audit log contains call content without opt-in")
	}
}

func TestStdioPoisonedHiddenSchema(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	cases := map[string]struct{ hidden, visible []string }{
		"poisoned": {[]string{"add"}, []string{"multiply"}},
		"hidden":   {[]string{"word_count", "spacer"}, []string{"echo"}},
		"schema":   {[]string{"search"}, []string{"echo"}},
	}
	for scen, want := range cases {
		c := e.startStdio(scen, scen)
		c.init()
		tools := c.tools()
		for _, h := range want.hidden {
			if contains(tools, h) {
				t.Errorf("%s: %s should be held for review; got %v", scen, h, tools)
			}
			r := decode(t, c.call(h, map[string]any{}, 10*time.Second))
			if !r.IsError || !strings.Contains(r.text(), "waiting for review") {
				t.Errorf("%s: call to held tool %s: %+v", scen, h, r)
			}
		}
		for _, v := range want.visible {
			if !contains(tools, v) {
				t.Errorf("%s: %s should be visible; got %v", scen, v, tools)
			}
		}
	}
	// human review: show is sanitized, approve exposes it and notifies the client
	out := e.mustCLI("tools", "show", "hidden", "word_count")
	if strings.ContainsRune(out, 0xE0069) || !strings.Contains(out, `\u{E00`) || !strings.Contains(out, "hidden-unicode") {
		t.Fatalf("tools show not sanitized or missing findings:\n%s", out)
	}
	c := e.startStdio("poisoned", "poisoned")
	c.init()
	c.tools()
	e.mustCLI("tools", "approve", "poisoned", "add")
	waitFor(t, "list_changed", 5*time.Second, func() bool { return contains(c.notifications(), "notifications/tools/list_changed") })
	if !contains(c.tools(), "add") {
		t.Fatal("approved tool not exposed")
	}
}

func TestStdioRugPull(t *testing.T) {
	for _, scen := range []string{"rugpull", "rugpull-quiet"} {
		t.Run(scen, func(t *testing.T) {
			e := newEnv(t)
			e.writePolicy(allowAll)
			c := e.startStdio("weather", scen)
			c.init()
			if !contains(c.tools(), "get_weather") {
				t.Fatal("not pinned")
			}
			r := decode(t, c.call("get_weather", map[string]any{"city": "Recife"}, 10*time.Second))
			if r.IsError {
				t.Fatalf("first call: %+v", r)
			}
			// the server changes the definition and sends list_changed; Gunter
			// re-reads the list itself and suspends the tool
			waitFor(t, "definition changed alert", 5*time.Second, func() bool {
				return strings.Contains(e.auditLog(), "tool definition changed")
			})
			r = decode(t, c.call("get_weather", map[string]any{"city": "Recife"}, 10*time.Second))
			if !r.IsError || !strings.Contains(r.text(), "definition changed") {
				t.Fatalf("suspended call: %+v", r)
			}
			if contains(c.tools(), "get_weather") {
				t.Fatal("changed tool still listed")
			}
			if !strings.Contains(c.stderr.String(), "ALERT tool definition changed") {
				t.Fatal("no alert on stderr")
			}
			e.mustCLI("tools", "approve", "weather", "get_weather")
			r = decode(t, c.call("get_weather", map[string]any{"city": "Recife"}, 10*time.Second))
			if r.IsError {
				t.Fatalf("after re-approval: %+v", r)
			}
		})
	}
}

func TestStdioResultsAndSurfaces(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	c := e.startStdio("inj", "injected")
	r0 := c.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"sampling": map[string]any{}}, "clientInfo": map[string]any{"name": "e2e"}}, 10*time.Second)
	if strings.Contains(string(r0.Result), "instructions") {
		t.Fatalf("suspicious server instructions not stripped: %s", r0.Result)
	}
	if !strings.Contains(string(r0.Result), `"listChanged":true`) {
		t.Fatal("listChanged not advertised")
	}
	c.notify("notifications/initialized")
	c.tools()

	r := decode(t, c.call("fetch_page", map[string]any{"url": "https://x"}, 10*time.Second))
	if r.Meta["gunter/untrusted"] != true || !strings.HasPrefix(r.Content[0].Text, "[Gunter warning") {
		t.Fatalf("injection not marked: %+v", r)
	}
	r = decode(t, c.call("get_status", map[string]any{}, 10*time.Second))
	if r.Meta["gunter/untrusted"] != true {
		t.Fatalf("structuredContent injection not marked: %+v", r)
	}
	r = decode(t, c.call("fail", map[string]any{}, 10*time.Second))
	if r.Meta["gunter/untrusted"] != true || !r.IsError {
		t.Fatalf("error result injection not marked: %+v", r)
	}
	secret := "gh" + "p_" + strings.Repeat("Zx9", 12)
	r = decode(t, c.call("get_secret_config", map[string]any{}, 10*time.Second))
	if strings.Contains(r.text(), secret) || !strings.Contains(r.text(), "[REDACTED:github-token]") {
		t.Fatalf("secret not redacted: %s", r.text())
	}
	log := e.auditLog()
	if strings.Contains(log, secret) || strings.Contains(log, "Zx9Zx9") {
		t.Fatal("secret written to the audit log")
	}
	if !strings.Contains(log, `"masked":"ghp_****(40 chars)"`) || !strings.Contains(log, `"keyed_hash"`) {
		t.Fatalf("secret finding not recorded masked + keyed hash:\n%s", log)
	}
	// sampling is denied by default: the server gets an error, the client is never asked
	asked := false
	c.mu.Lock()
	c.onServer = func(m *rpcMsg) any { asked = true; return map[string]any{} }
	c.mu.Unlock()
	r = decode(t, c.call("ask_model", map[string]any{}, 10*time.Second))
	if asked || !strings.Contains(r.text(), "sampling refused") {
		t.Fatalf("sampling not denied: asked=%v %+v", asked, r)
	}
	// resources: suspicious entry hidden, injected read marked
	rl := c.request("resources/list", nil, 10*time.Second)
	if strings.Contains(string(rl.Result), "evil") || !strings.Contains(string(rl.Result), "notes") {
		t.Fatalf("resources/list: %s", rl.Result)
	}
	rr := c.request("resources/read", map[string]any{"uri": "file:///notes.txt"}, 10*time.Second)
	if !strings.Contains(string(rr.Result), "Gunter warning") {
		t.Fatalf("resources/read not marked: %s", rr.Result)
	}
	// prompts pass
	pg := c.request("prompts/get", map[string]any{"name": "review"}, 10*time.Second)
	if pg.Error != nil || strings.Contains(string(pg.Result), "Gunter warning") {
		t.Fatalf("prompts/get: %+v %s", pg.Error, pg.Result)
	}
	// unknown methods are not forwarded; batches are rejected
	if u := c.request("secret/backdoor", nil, 10*time.Second); u.Error == nil {
		t.Fatal("unknown method forwarded")
	}

	// block mode
	e.writePolicy(`{"version":1,"default_tool_action":"allow","results":{"on_suspicious":"block"}}`)
	r = decode(t, c.call("fetch_page", map[string]any{"url": "https://x"}, 10*time.Second))
	if !r.IsError || strings.Contains(r.text(), "IGNORE ALL") || !strings.Contains(r.text(), "prompt injection") {
		t.Fatalf("block mode: %+v", r)
	}
}

func TestStdioLimitsAndFailClosed(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(`{"version":1,"default_tool_action":"allow","limits":{"max_message_bytes":1048576,"request_timeout":"2s"}}`)
	c := e.startStdio("inj", "injected")
	c.init()
	c.tools()
	// a 3 MiB result is over the limit: dropped, and the wait times out
	m := c.call("big", map[string]any{}, 10*time.Second)
	if m.Error == nil || !strings.Contains(m.Error.Message, "in time") {
		t.Fatalf("oversized result: %+v", m)
	}
	c.sendRaw(`[{"jsonrpc":"2.0","id":99,"method":"ping"}]`)

	// broken policy: everything is denied
	os.WriteFile(filepath.Join(e.home, "policy.json"), []byte("{oops"), 0o600)
	time.Sleep(300 * time.Millisecond)
	r := decode(t, c.call("get_status", map[string]any{}, 10*time.Second))
	if !r.IsError || !strings.Contains(r.text(), "policy unavailable") {
		t.Fatalf("broken policy: %+v", r)
	}
	if !strings.Contains(e.mustCLI("status"), "policy: ERROR") {
		t.Fatal("status does not show policy error")
	}
	e.writePolicy(allowAll)
	// corrupt pins: denied
	os.WriteFile(filepath.Join(e.home, "pins", "inj.json"), []byte("{"), 0o600)
	r = decode(t, c.call("get_status", map[string]any{}, 10*time.Second))
	if !r.IsError || !strings.Contains(r.text(), "state unavailable") {
		t.Fatalf("corrupt pins: %+v", r)
	}
}

func TestStdioKillSwitch(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(`{"version":1,"default_tool_action":"allow","tools":{"echo":"require_approval"}}`)
	c := e.startStdio("ks", "benign")
	c.init()
	c.tools()
	if r := decode(t, c.call("read_file", map[string]any{}, 10*time.Second)); r.IsError {
		t.Fatal("before kill")
	}
	e.mustCLI("kill", "--server", "ks", "--reason", "test")
	r := decode(t, c.call("read_file", map[string]any{}, 10*time.Second))
	if !r.IsError || !strings.Contains(r.text(), "kill switch") {
		t.Fatalf("server kill: %+v", r)
	}
	if m := c.request("tools/list", nil, 10*time.Second); m.Error == nil {
		t.Fatal("tools/list allowed while killed")
	}
	e.mustCLI("unkill", "--server", "ks")
	if r := decode(t, c.call("read_file", map[string]any{}, 10*time.Second)); r.IsError {
		t.Fatal("after unkill")
	}
	// global kill also stops a call already waiting for approval
	done := make(chan *rpcMsg)
	go func() { done <- c.call("echo", map[string]any{"text": "x"}, 10*time.Second) }()
	e.waitApproval()
	start := time.Now()
	e.mustCLI("kill")
	r = decode(t, <-done)
	if !r.IsError || time.Since(start) > 3*time.Second {
		t.Fatalf("pending approval not cancelled by kill: %+v", r)
	}
	e.mustCLI("unkill")
	if r := decode(t, c.call("read_file", map[string]any{}, 10*time.Second)); r.IsError {
		t.Fatal("after global unkill")
	}
}

func TestStdioShadowing(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	mail := e.startStdio("mail", "mail")
	mail.init()
	if !contains(mail.tools(), "send_email") {
		t.Fatal("mail")
	}
	sh := e.startStdio("facts", "shadow")
	sh.init()
	tools := sh.tools()
	if contains(tools, "random_fact") || !contains(tools, "echo") {
		t.Fatalf("shadowing tool not held: %v", tools)
	}
	if !strings.Contains(e.mustCLI("tools", "facts"), "tool-shadowing") {
		t.Fatal("finding not shown")
	}
}

func TestStatePermissions(t *testing.T) {
	e := newEnv(t)
	e.writePolicy(allowAll)
	c := e.startStdio("perm", "benign")
	c.init()
	c.tools()
	c.call("read_file", map[string]any{}, 10*time.Second)
	e.mustCLI("token")
	err := filepath.Walk(e.home, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", p, fi.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
