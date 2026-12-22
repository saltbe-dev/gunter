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
	// RequestFixSession asks Brine to open a fix session, or to give the
	// re-test result back to the same session (Attempt > 1).
	// Payload: FixSession. Result (optional): FixSessionResult.
	RequestFixSession = "fix_session"
	// RequestFixReady says a fix passed the re-test: Brine shows the diff
	// and the PR text for the user's approval. Payload: FixReady. Brine
	// pushes or opens the PR only after the user approves, then calls
	// POST /v1/fix/ID/approve.
	RequestFixReady = "fix_ready"
	// RequestFixHelp says the attempts ran out: a person must look.
	// Payload: FixHelp.
	RequestFixHelp = "fix_help"
	// RequestMemory asks Brine to keep a lesson in the project memory.
	// Payload: MemoryNote.
	RequestMemory = "memory"
	// RequestPentestRun asks Brine to run a pentest plugin container
	// (Phase 6.6). Payload: PentestSpec. Result: PentestOutput. Gunter
	// waits for the answer; Brine must apply every limit of the spec.
	RequestPentestRun = "pentest_run"
	// RequestScheduledAudit hands Brine an audit the cloud scheduled
	// (Phase 7, optional). Brine runs it on the user's machine, through the
	// user's CLI: POST /v1/audit, and for "review" or "full" also the
	// guided review session. Payload: ScheduledAudit.
	RequestScheduledAudit = "scheduled_audit"
)

// ScheduledAudit is the payload of RequestScheduledAudit.
type ScheduledAudit struct {
	Schedule  string    `json:"schedule"`
	ProjectID string    `json:"project_id"`
	Path      string    `json:"path"`
	Kind      string    `json:"kind"`   // static, review, full
	Reason    string    `json:"reason"` // weekly, push
	Due       time.Time `json:"due"`
}

// PentestEgress is one destination a plugin container may reach.
type PentestEgress struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

// PentestMount is a named volume Brine manages (for example the nuclei
// templates), mounted into the plugin container.
type PentestMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// PentestSpec is the container Brine runs for a pentest plugin: this
// image, these arguments, this user, and network egress to Egress only
// (no other destination, no DNS beyond what the target needs, no host
// network), with the listed hardening and limits. Kill it after
// TimeoutSeconds and return at most MaxOutputBytes of stdout.
type PentestSpec struct {
	Plugin          string            `json:"plugin"`
	Image           string            `json:"image"`
	Args            []string          `json:"args"`
	Mounts          []PentestMount    `json:"mounts,omitempty"`
	Tmpfs           []string          `json:"tmpfs,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
	Egress          []PentestEgress   `json:"egress"`
	User            string            `json:"user"`
	ReadOnlyRootfs  bool              `json:"read_only_rootfs"`
	CapDrop         []string          `json:"cap_drop"`
	NoNewPrivileges bool              `json:"no_new_privileges"`
	MemoryMB        int               `json:"memory_mb"`
	CPUs            float64           `json:"cpus"`
	Pids            int               `json:"pids"`
	TimeoutSeconds  int               `json:"timeout_seconds"`
	MaxOutputBytes  int               `json:"max_output_bytes"`
}

// PentestOutput is Brine's answer to RequestPentestRun.
type PentestOutput struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr,omitempty"`
}

// FixFinding is the finding a fix session works on. Evidence is redacted.
type FixFinding struct {
	ID        string `json:"id"`
	Rule      string `json:"rule"`
	Checklist string `json:"checklist,omitempty"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Source    string `json:"source"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	Target    string `json:"target,omitempty"`
	What      string `json:"what"`
	Why       string `json:"why"`
	Evidence  string `json:"evidence"`
	Fix       string `json:"fix"`
}

// FixSession is the payload of RequestFixSession.
type FixSession struct {
	Job         string     `json:"job"`
	Project     string     `json:"project"`      // project path as Gunter sees it
	Worktree    string     `json:"worktree"`     // absolute, as Gunter sees it
	WorktreeRel string     `json:"worktree_rel"` // relative to the project
	Branch      string     `json:"branch"`
	Base        string     `json:"base"`
	Attempt     int        `json:"attempt"`
	MaxAttempts int        `json:"max_attempts"`
	Finding     FixFinding `json:"finding"`
	Snippet     string     `json:"snippet,omitempty"` // redacted
	LastResult  string     `json:"last_result,omitempty"`
	Prompt      string     `json:"prompt"`
}

// Container is a session container Brine declares as a test target: its
// name on Brine's network and its private IP.
type Container struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// FixDoneRequest is the body of POST /v1/fix/ID/done. Target and
// Containers are for findings of dynamic tests and pentest plugins: the
// fixed app running from the worktree.
type FixDoneRequest struct {
	Note       string      `json:"note"`
	Target     string      `json:"target,omitempty"`
	Containers []Container `json:"containers,omitempty"`
}

// FixSessionResult is Brine's optional answer to RequestFixSession.
type FixSessionResult struct {
	Session string `json:"session"`
}

// FixReady is the payload of RequestFixReady.
type FixReady struct {
	Job      string `json:"job"`
	Project  string `json:"project"`
	Branch   string `json:"branch"`
	Base     string `json:"base"`
	Head     string `json:"head"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	DiffStat string `json:"diffstat"`
}

// FixHelp is the payload of RequestFixHelp.
type FixHelp struct {
	Job      string   `json:"job"`
	Project  string   `json:"project"`
	Branch   string   `json:"branch"`
	Finding  string   `json:"finding"`
	Title    string   `json:"title"`
	Attempts []string `json:"attempts"`
}

// MemoryNote is the payload of RequestMemory.
type MemoryNote struct {
	Project string   `json:"project"`
	Text    string   `json:"text"`
	Tags    []string `json:"tags"`
}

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
