// Package bridge is the contract between Gunter and Brine (Phase 1.5).
//
// Gunter runs in a container of its own and exposes two things on one
// listener ("gunter serve"):
//
//   - /mcp/NAME: one MCP endpoint per guarded server, for the sessions.
//     Clients present the MCP token.
//   - /v1/...: the admin API, for Brine only. Brine presents the admin token.
//     Sessions never get it, so an agent cannot approve its own calls.
//
// Brine is the client: it polls Gunter for approvals and for requests
// ("open a fix session", ...). Gunter never gets the container runtime and
// never connects into Brine; when it needs something only Brine can do, it
// queues a Request and Brine answers it.
//
// This package holds the wire types, a client, the approval forwarding loop
// that Brine wires to its own approvals (orch.Gate), the routing rule for
// session MCP servers (off = unchanged, on and Gunter down = denied),
// release checksum verification, and the UI texts in en, pt-BR, es and fr.
package bridge

import (
	"encoding/json"
	"time"
)

// APIVersion is the admin API version, the "v1" in its paths.
const APIVersion = "v1"

// Health is the answer of GET /v1/health.
type Health struct {
	OK      bool   `json:"ok"`
	Version string `json:"version"`
	// Killed is true when the global kill switch is on.
	Killed bool `json:"killed"`
	// PolicyError is set when the policy cannot be read (every call is denied).
	PolicyError string `json:"policy_error,omitempty"`
	// IntelVersion is the installed Gunter Intel list (0: none).
	IntelVersion int64 `json:"intel_version,omitempty"`
	// IntelError is set when the local list was rejected (bad signature).
	IntelError string `json:"intel_error,omitempty"`
}

// Status is the answer of GET /v1/status: what the Gunter tab shows.
type Status struct {
	Health
	Servers          []ServerStatus `json:"servers"`
	KillSwitches     []KillSwitch   `json:"kill_switches"`
	PendingApprovals int            `json:"pending_approvals"`
	PendingRequests  int            `json:"pending_requests"`
}

// ServerStatus summarises one guarded MCP server.
type ServerStatus struct {
	Name      string `json:"name"`
	Endpoint  string `json:"endpoint,omitempty"` // path of its MCP endpoint, "/mcp/NAME"
	Transport string `json:"transport,omitempty"`
	Pinned    int    `json:"pinned"`
	Changed   int    `json:"changed"`
	Held      int    `json:"held"`
	Rejected  int    `json:"rejected"`
	Killed    bool   `json:"killed"`
}

// KillSwitch is one active kill switch. Scope is "_global" or a server name.
type KillSwitch struct {
	Scope  string    `json:"scope"`
	Reason string    `json:"reason,omitempty"`
	Since  time.Time `json:"since"`
}

// Approval is a pending call (or elicitation) waiting for a human. Every
// string comes from an untrusted MCP server or agent: show it as plain text.
type Approval struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Server      string    `json:"server"`
	Tool        string    `json:"tool"`
	ArgsPreview string    `json:"args_preview,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
}

// Decision answers an approval: POST /v1/approvals/ID.
type Decision struct {
	Approved bool   `json:"approved"`
	By       string `json:"by"`
}

// Tool is one tool definition Gunter has seen.
type Tool struct {
	Server     string          `json:"server"`
	Name       string          `json:"name"`
	Status     string          `json:"status"` // pinned, changed, quarantined, rejected
	Hash       string          `json:"hash"`
	PinnedHash string          `json:"pinned_hash,omitempty"`
	Findings   []Finding       `json:"findings,omitempty"`
	Definition json.RawMessage `json:"definition,omitempty"` // untrusted
}

// Finding is a detection rule match.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Where    string `json:"where,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// ToolReview approves or rejects a tool definition:
// POST /v1/tools/SERVER/TOOL/approve|reject. Hash must be the hash the
// reviewer saw, so a definition that changed meanwhile is not approved.
type ToolReview struct {
	Hash string `json:"hash"`
	By   string `json:"by"`
}

// KillRequest is the body of POST /v1/kill and /v1/unkill. An empty Server
// means the global switch.
type KillRequest struct {
	Server string `json:"server,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// LogEntry is one metadata line of Gunter's log.
type LogEntry struct {
	Time     time.Time `json:"time"`
	Server   string    `json:"server"`
	Event    string    `json:"event"`
	Method   string    `json:"method,omitempty"`
	Tool     string    `json:"tool,omitempty"`
	Decision string    `json:"decision"`
	Reason   string    `json:"reason,omitempty"`
	Rules    []string  `json:"rules,omitempty"`
}

// Request kinds Gunter may ask Brine for.
const (
	// RequestFixSession asks Brine to open a fix session (Phase 6.5).
	// Payload: FixSessionRequest. Result: FixSessionResult.
	RequestFixSession = "fix_session"
)

// Request is something Gunter needs Brine to do. Brine lists them with
// GET /v1/requests and answers with POST /v1/requests/ID.
type Request struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
	Created time.Time       `json:"created"`
}

// RequestResult answers a Request. Error set means Brine could not do it.
type RequestResult struct {
	OK     bool            `json:"ok"`
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}
