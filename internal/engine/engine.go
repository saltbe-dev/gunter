// Package engine is Gunter's transport-independent MCP firewall. Transports
// (stdio, streamable HTTP) feed it every message in both directions; the
// engine decides what is forwarded, rewritten, answered locally or dropped.
//
// Every decision fails closed: if the policy, the pin state or the kill
// switch cannot be read, the message is denied.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/saltbe-dev/gunter/internal/approval"
	"github.com/saltbe-dev/gunter/internal/audit"
	"github.com/saltbe-dev/gunter/internal/canon"
	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/intel"
	"github.com/saltbe-dev/gunter/internal/jsonrpc"
	"github.com/saltbe-dev/gunter/internal/policy"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// Upstream lets the engine send its own requests to the server (used to
// re-read tools/list when a definition may have changed).
type Upstream interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
}

// Config configures an Engine.
type Config struct {
	Server   string
	Home     state.Home
	Policy   *policy.Loader
	Approver approval.Approver
	Log      *audit.Logger
	Key      []byte
	// Alerts receives short human-readable alerts (sanitized). Optional.
	Alerts io.Writer
	// Intel is the local Gunter Intel copy (nil: no threat list).
	Intel *intel.Store
	// Identity is what Gunter knows about the server before it answers
	// (its command line or URL), for Gunter Intel lookups.
	Identity intel.Identity
}

// Engine is safe for concurrent use.
type Engine struct {
	cfg Config

	mu       sync.Mutex
	upstream Upstream
	notify   func(*jsonrpc.Message)
	// selfMod is the pin file mtime after our own last write.
	selfMod time.Time
	// refreshing serialises proxy-originated tools/list refreshes.
	refreshMu sync.Mutex
	// serverInfo from initialize, for Gunter Intel lookups.
	serverName, serverVersion string
	intelErr                  string
}

// New returns an engine.
func New(cfg Config) (*Engine, error) {
	if err := state.ValidServerName(cfg.Server); err != nil {
		return nil, err
	}
	if cfg.Policy == nil || cfg.Approver == nil || len(cfg.Key) == 0 {
		return nil, errors.New("engine: policy, approver and key are required")
	}
	return &Engine{cfg: cfg}, nil
}

// SetUpstream sets the channel used for engine-originated requests.
func (e *Engine) SetUpstream(u Upstream) {
	e.mu.Lock()
	e.upstream = u
	e.mu.Unlock()
}

// SetNotifier sets the function used to send engine-originated
// notifications (tools/list_changed) to the client.
func (e *Engine) SetNotifier(f func(*jsonrpc.Message)) {
	e.mu.Lock()
	e.notify = f
	e.mu.Unlock()
}

// Pending describes a client request that was forwarded to the server.
type Pending struct {
	Method   string
	Tool     string
	ArgsHash string
	Started  time.Time
}

// Outcome is the result of handling a client request: either Forward it to
// the server (with Pending to filter the response) or Reply to the client.
type Outcome struct {
	Forward *jsonrpc.Message
	Reply   *jsonrpc.Message
	Pending *Pending
}

func (e *Engine) alert(format string, args ...any) {
	if e.cfg.Alerts == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(e.cfg.Alerts, "gunter[%s]: %s\n", e.cfg.Server, termsafe.Clean(msg, 400))
}

func (e *Engine) log(en audit.Entry) {
	en.Server = e.cfg.Server
	if err := e.cfg.Log.Log(en); err != nil {
		e.alert("audit log write failed: %v", err)
	}
}

// killed checks the kill switch; errors count as killed.
func (e *Engine) killed() (bool, string) { return e.cfg.Home.Killed(e.cfg.Server) }

// Killed reports whether the kill switch (global or for this server) is on.
func (e *Engine) Killed() (bool, string) { return e.killed() }

// MaxMessageBytes returns the current message size limit (the default when
// the policy is unreadable, so transports can still read and deny).
func (e *Engine) MaxMessageBytes() int64 {
	if p, err := e.cfg.Policy.Get(); err == nil {
		return p.Limits.MaxMessageBytes
	}
	return policy.DefaultMaxMessageBytes
}

// RequestTimeout returns how long a forwarded request may wait for the server.
func (e *Engine) RequestTimeout() time.Duration {
	if p, err := e.cfg.Policy.Get(); err == nil {
		return time.Duration(p.Limits.RequestTimeout)
	}
	return policy.DefaultRequestTimeout
}

func blockedErr(id json.RawMessage, reason string) *jsonrpc.Message {
	return jsonrpc.NewError(id, jsonrpc.CodeBlocked, "Blocked by Gunter: "+reason)
}

// toolBlocked answers a tools/call with a tool error the model can read.
func toolBlocked(id json.RawMessage, reason string) *jsonrpc.Message {
	m, err := jsonrpc.NewResult(id, map[string]any{
		"content": []any{map[string]any{"type": "text", "text": "Blocked by Gunter: " + reason}},
		"isError": true,
	})
	if err != nil {
		return blockedErr(id, reason)
	}
	return m
}

// ---------------------------------------------------------------- client side

// ClientRequest handles a request from the client. It may block while
// waiting for a human approval; ctx cancels the wait (the answer is DENY).
func (e *Engine) ClientRequest(ctx context.Context, m *jsonrpc.Message) Outcome {
	if k, why := e.killed(); k {
		e.log(audit.Entry{Direction: "client->server", Method: m.Method, Event: "request", Decision: "deny", Reason: why})
		if m.Method == "tools/call" {
			return Outcome{Reply: toolBlocked(m.ID, why)}
		}
		return Outcome{Reply: blockedErr(m.ID, why)}
	}
	if listed, why := e.serverListed(); listed {
		e.log(audit.Entry{Direction: "client->server", Method: m.Method, Event: "intel", Decision: "deny", Reason: why})
		if m.Method == "tools/call" {
			return Outcome{Reply: toolBlocked(m.ID, why)}
		}
		return Outcome{Reply: blockedErr(m.ID, why)}
	}
	pol, err := e.cfg.Policy.Get()
	if err != nil {
		e.alert("%v", err)
		e.log(audit.Entry{Direction: "client->server", Method: m.Method, Event: "request", Decision: "deny", Reason: "policy unavailable"})
		if m.Method == "tools/call" {
			return Outcome{Reply: toolBlocked(m.ID, "policy unavailable")}
		}
		return Outcome{Reply: blockedErr(m.ID, "policy unavailable")}
	}
	sf := pol.SurfacesFor(e.cfg.Server)
	fwd := func() Outcome {
		return Outcome{Forward: m, Pending: &Pending{Method: m.Method, Started: time.Now()}}
	}
	switch m.Method {
	case "initialize":
		return e.initialize(m, sf)
	case "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list", "logging/setLevel":
		return fwd()
	case "tools/call":
		return e.toolsCall(ctx, m, pol)
	case "resources/read", "resources/subscribe", "resources/unsubscribe":
		return e.surface(ctx, m, pol, sf.Resources, "resources", uriOf(m.Params))
	case "prompts/get":
		return e.surface(ctx, m, pol, sf.Prompts, "prompts", nameOf(m.Params))
	case "completion/complete":
		return e.surface(ctx, m, pol, sf.Completion, "completion", "")
	}
	e.log(audit.Entry{Direction: "client->server", Method: m.Method, Event: "request", Decision: "deny", Reason: "method not allowed by gunter"})
	return Outcome{Reply: jsonrpc.NewError(m.ID, jsonrpc.CodeMethodNotFound, "Gunter does not forward method "+termsafe.Clean(m.Method, 80))}
}

// initialize removes client capabilities the policy denies, so servers know
// not to ask for them.
func (e *Engine) initialize(m *jsonrpc.Message, sf *policy.Surfaces) Outcome {
	var params map[string]any
	if err := jsonrpc.Decode(m.Params, &params); err == nil && params != nil {
		if caps, ok := params["capabilities"].(map[string]any); ok {
			if sf.Sampling == policy.Deny {
				delete(caps, "sampling")
			}
			if sf.Elicitation == policy.Deny {
				delete(caps, "elicitation")
			}
			if sf.Roots == policy.Deny {
				delete(caps, "roots")
			}
		}
		if b, err := jsonrpc.MarshalValue(params); err == nil {
			cp := *m
			cp.Params = b
			m = &cp
		}
	}
	e.log(audit.Entry{Direction: "client->server", Method: "initialize", Event: "request", Decision: "allow"})
	return Outcome{Forward: m, Pending: &Pending{Method: "initialize", Started: time.Now()}}
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (e *Engine) argsHash(args json.RawMessage) (string, string) {
	c, err := canon.Marshal(args)
	if err != nil {
		c = args
	}
	h := keyedHash(e.cfg.Key, c)
	preview, _ := detect.Redact(string(c))
	if len(preview) > 600 {
		preview = preview[:600] + "…"
	}
	return h, preview
}

func (e *Engine) toolsCall(ctx context.Context, m *jsonrpc.Message, pol *policy.Policy) Outcome {
	start := time.Now()
	var p callParams
	if err := json.Unmarshal(m.Params, &p); err != nil || p.Name == "" {
		return Outcome{Reply: jsonrpc.NewError(m.ID, jsonrpc.CodeInvalidParams, "invalid tools/call params")}
	}
	hash, preview := e.argsHash(p.Arguments)
	entry := audit.Entry{Direction: "client->server", Method: "tools/call", Tool: p.Name, Event: "call", ArgsHash: hash, Bytes: len(m.Params)}
	if pol.Log.Content {
		entry.Content = map[string]string{"arguments": preview}
	}
	deny := func(reason string) Outcome {
		entry.Decision, entry.Reason = "deny", reason
		entry.DurationMS = time.Since(start).Milliseconds()
		e.log(entry)
		return Outcome{Reply: toolBlocked(m.ID, reason)}
	}

	rec, err := e.toolRecord(ctx, p.Name)
	if err != nil {
		e.alert("%v", err)
		return deny("tool state unavailable")
	}
	if rec == nil {
		return deny("tool " + termsafe.Clean(p.Name, 80) + " is not in the server's tool list")
	}
	if ix := e.intelIndex(); ix != nil {
		var t detect.Tool
		if json.Unmarshal(rec.Definition, &t) == nil {
			if hits := blocking(ix.MatchTool(rec.CurrentHash, toolTexts(&t))); len(hits) > 0 {
				return deny("tool " + intelReason(hits))
			}
		}
	}
	if !rec.Exposed() {
		switch rec.Status {
		case state.StatusChanged:
			return deny("tool definition changed; review it with: gunter tools show " + e.cfg.Server + " " + termsafe.Clean(p.Name, 80))
		case state.StatusRejected:
			return deny("tool definition was rejected")
		default:
			return deny("tool definition is waiting for review: gunter tools show " + e.cfg.Server + " " + termsafe.Clean(p.Name, 80))
		}
	}

	switch pol.ToolAction(e.cfg.Server, p.Name) {
	case policy.Deny:
		return deny("tool denied by policy")
	case policy.RequireApproval:
		d, err := e.ask(ctx, pol, approval.Request{Kind: "call", Server: e.cfg.Server, Tool: p.Name, ArgsHash: hash, ArgsPreview: preview})
		entry.ApprovalID = d.ID
		if err != nil {
			if errors.Is(err, approval.ErrTimeout) {
				return deny("no approval before the timeout (" + d.ID + ")")
			}
			return deny("approval failed: " + err.Error())
		}
		if !d.Approved {
			return deny("call denied by " + termsafe.Clean(d.By, 40))
		}
		if d.ArgsHash != hash {
			return deny("approval does not match these arguments")
		}
		// Re-check the kill switch: it may have been engaged while waiting.
		if k, why := e.killed(); k {
			return deny(why)
		}
		entry.Decision = "approved"
	default:
		entry.Decision = "allow"
	}
	entry.DurationMS = time.Since(start).Milliseconds()
	e.log(entry)
	return Outcome{Forward: m, Pending: &Pending{Method: "tools/call", Tool: p.Name, ArgsHash: hash, Started: time.Now()}}
}

// ask waits for an approval, bounded by the policy timeout and cancelled
// at once if the kill switch is engaged.
func (e *Engine) ask(ctx context.Context, pol *policy.Policy, req approval.Request) (approval.Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(pol.ApprovalTimeout))
	defer cancel()
	req.Created = time.Now().UTC()
	if dl, ok := ctx.Deadline(); ok {
		req.Expires = dl.UTC()
	}
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if k, _ := e.killed(); k {
					cancel()
					return
				}
			}
		}
	}()
	e.alert("approval needed for %s %s — run: gunter approvals", req.Kind, req.Tool)
	d, err := e.cfg.Approver.Ask(ctx, req)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return d, err
}

// toolRecord returns the pin record for a tool. If the tool is unknown, it
// re-reads the server's tool list once before giving up.
func (e *Engine) toolRecord(ctx context.Context, name string) (*state.ToolRecord, error) {
	pins, err := e.cfg.Home.LoadPins(e.cfg.Server)
	if err != nil {
		return nil, err
	}
	if r, ok := pins.Tools[name]; ok {
		return r, nil
	}
	if err := e.Refresh(ctx); err != nil {
		e.alert("tools/list refresh failed: %v", err)
	}
	pins, err = e.cfg.Home.LoadPins(e.cfg.Server)
	if err != nil {
		return nil, err
	}
	return pins.Tools[name], nil
}

// surface applies a policy action to a non-tool request.
func (e *Engine) surface(ctx context.Context, m *jsonrpc.Message, pol *policy.Policy, a policy.Action, kind, target string) Outcome {
	entry := audit.Entry{Direction: "client->server", Method: m.Method, Tool: target, Event: kind, Bytes: len(m.Params)}
	switch a {
	case policy.Deny:
		entry.Decision, entry.Reason = "deny", kind+" denied by policy"
		e.log(entry)
		return Outcome{Reply: blockedErr(m.ID, entry.Reason)}
	case policy.RequireApproval:
		hash, preview := e.argsHash(m.Params)
		d, err := e.ask(ctx, pol, approval.Request{Kind: m.Method, Server: e.cfg.Server, Tool: target, ArgsHash: hash, ArgsPreview: preview})
		entry.ApprovalID = d.ID
		if err != nil || !d.Approved || d.ArgsHash != hash {
			entry.Decision, entry.Reason = "deny", "not approved"
			e.log(entry)
			return Outcome{Reply: blockedErr(m.ID, "not approved")}
		}
		entry.Decision = "approved"
	default:
		entry.Decision = "allow"
	}
	e.log(entry)
	return Outcome{Forward: m, Pending: &Pending{Method: m.Method, Tool: target, Started: time.Now()}}
}

// ClientNotification returns the notification to forward, or nil to drop it.
func (e *Engine) ClientNotification(m *jsonrpc.Message) *jsonrpc.Message {
	if k, _ := e.killed(); k && m.Method != "notifications/cancelled" {
		return nil
	}
	switch m.Method {
	case "notifications/initialized", "notifications/cancelled", "notifications/progress", "notifications/roots/list_changed":
		return m
	}
	e.log(audit.Entry{Direction: "client->server", Method: m.Method, Event: "notification", Decision: "drop", Reason: "unknown notification"})
	return nil
}

// ClientResponse handles the client's answer to a server-initiated request.
func (e *Engine) ClientResponse(m *jsonrpc.Message) *jsonrpc.Message {
	if k, _ := e.killed(); k {
		return nil
	}
	return m
}

func uriOf(params json.RawMessage) string {
	var p struct {
		URI string `json:"uri"`
	}
	_ = json.Unmarshal(params, &p)
	return p.URI
}

func nameOf(params json.RawMessage) string {
	var p struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(params, &p)
	return p.Name
}
