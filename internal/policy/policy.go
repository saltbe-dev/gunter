// Package policy loads and evaluates Gunter's policy file. The file is JSON.
// A missing file means the built-in defaults; a file that exists but cannot
// be read, parsed or validated makes every decision DENY (fail closed).
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sync"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Action is a policy decision for a tool call or MCP surface.
type Action string

const (
	Allow           Action = "allow"
	Deny            Action = "deny"
	RequireApproval Action = "require_approval"
)

func (a Action) valid() bool { return a == Allow || a == Deny || a == RequireApproval }

// SuspiciousAction says what to do with results that look like prompt injection.
type SuspiciousAction string

const (
	Mark  SuspiciousAction = "mark"
	Block SuspiciousAction = "block"
)

// InstructionsAction says what to do with server instructions (initialize).
type InstructionsAction string

const (
	InstructionsAllow   InstructionsAction = "allow"   // pass unchanged
	InstructionsInspect InstructionsAction = "inspect" // strip when suspicious
	InstructionsStrip   InstructionsAction = "strip"   // always strip
)

// FirstSeen says what to do with a tool definition seen for the first time.
type FirstSeen string

const (
	FirstSeenPin     FirstSeen = "pin"     // trust on first use when no high finding
	FirstSeenApprove FirstSeen = "approve" // every new tool waits for approval
)

// Policy is the full policy document.
type Policy struct {
	Version int `json:"version"`
	// DefaultToolAction applies to tools with no rule. Default require_approval.
	DefaultToolAction Action `json:"default_tool_action,omitempty"`
	// Tools maps tool name patterns (path.Match syntax) to actions.
	Tools map[string]Action `json:"tools,omitempty"`
	// ApprovalTimeout is how long a call waits for a human answer. Default 120s.
	ApprovalTimeout Duration `json:"approval_timeout,omitempty"`
	// Results controls result inspection.
	Results *ResultsPolicy `json:"results,omitempty"`
	// Definitions controls definition pinning.
	Definitions *DefinitionsPolicy `json:"definitions,omitempty"`
	// Surfaces covers MCP features that do not go through tools/call.
	Surfaces *Surfaces `json:"surfaces,omitempty"`
	// Log controls the local audit log.
	Log *LogPolicy `json:"log,omitempty"`
	// Limits bounds sizes and waits.
	Limits *Limits `json:"limits,omitempty"`
	// Servers holds per-server overrides; keys are server names.
	Servers map[string]*ServerPolicy `json:"servers,omitempty"`
}

// ServerPolicy overrides the global policy for one server.
type ServerPolicy struct {
	DefaultToolAction Action            `json:"default_tool_action,omitempty"`
	Tools             map[string]Action `json:"tools,omitempty"`
	Results           *ResultsPolicy    `json:"results,omitempty"`
	Surfaces          *Surfaces         `json:"surfaces,omitempty"`
}

type ResultsPolicy struct {
	OnSuspicious  SuspiciousAction `json:"on_suspicious,omitempty"`
	RedactSecrets *bool            `json:"redact_secrets,omitempty"`
}

type DefinitionsPolicy struct {
	OnFirstSeen FirstSeen `json:"on_first_seen,omitempty"`
}

// Surfaces are the non-tool MCP features.
type Surfaces struct {
	Resources    Action             `json:"resources,omitempty"`    // resources/read
	Prompts      Action             `json:"prompts,omitempty"`      // prompts/get
	Sampling     Action             `json:"sampling,omitempty"`     // server -> client sampling/createMessage
	Elicitation  Action             `json:"elicitation,omitempty"`  // server -> client elicitation/create
	Roots        Action             `json:"roots,omitempty"`        // server -> client roots/list
	Completion   Action             `json:"completion,omitempty"`   // completion/complete
	Instructions InstructionsAction `json:"instructions,omitempty"` // initialize instructions
}

type LogPolicy struct {
	// Content enables logging of (always redacted, truncated) arguments and results.
	Content bool `json:"content,omitempty"`
}

type Limits struct {
	MaxMessageBytes int64    `json:"max_message_bytes,omitempty"`
	RequestTimeout  Duration `json:"request_timeout,omitempty"`
}

// Duration is a time.Duration encoded as a Go duration string.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"90s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	if v <= 0 {
		return errors.New("duration must be positive")
	}
	*d = Duration(v)
	return nil
}

// Defaults are applied to fields the file leaves empty.
const (
	DefaultApprovalTimeout = 120 * time.Second
	DefaultMaxMessageBytes = 4 << 20
	DefaultRequestTimeout  = 10 * time.Minute
	MaxPolicyFileBytes     = 1 << 20
)

// DefaultSurfaces is the documented default for non-tool features.
var DefaultSurfaces = Surfaces{
	Resources:    Allow, // results are inspected and redacted like tool results
	Prompts:      Allow, // prompt messages are inspected
	Sampling:     Deny,  // a server must not drive the client's model
	Elicitation:  RequireApproval,
	Roots:        Allow,
	Completion:   Allow,
	Instructions: InstructionsInspect,
}

// Default returns the built-in policy.
func Default() *Policy {
	p := &Policy{Version: 1}
	_ = p.validate()
	return p
}

// Parse decodes and validates a policy document.
func Parse(b []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("policy: trailing data")
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Version != 1 {
		return fmt.Errorf("unsupported version %d (want 1)", p.Version)
	}
	if p.DefaultToolAction == "" {
		p.DefaultToolAction = RequireApproval
	}
	if !p.DefaultToolAction.valid() {
		return fmt.Errorf("invalid default_tool_action %q", p.DefaultToolAction)
	}
	if err := validTools(p.Tools); err != nil {
		return err
	}
	if p.ApprovalTimeout == 0 {
		p.ApprovalTimeout = Duration(DefaultApprovalTimeout)
	}
	if p.Results == nil {
		p.Results = &ResultsPolicy{}
	}
	if err := fillResults(p.Results, &ResultsPolicy{OnSuspicious: Mark, RedactSecrets: ptr(true)}); err != nil {
		return err
	}
	if p.Definitions == nil {
		p.Definitions = &DefinitionsPolicy{}
	}
	switch p.Definitions.OnFirstSeen {
	case "":
		p.Definitions.OnFirstSeen = FirstSeenPin
	case FirstSeenPin, FirstSeenApprove:
	default:
		return fmt.Errorf("invalid definitions.on_first_seen %q", p.Definitions.OnFirstSeen)
	}
	if p.Surfaces == nil {
		p.Surfaces = &Surfaces{}
	}
	if err := fillSurfaces(p.Surfaces, &DefaultSurfaces); err != nil {
		return err
	}
	if p.Log == nil {
		p.Log = &LogPolicy{}
	}
	if p.Limits == nil {
		p.Limits = &Limits{}
	}
	if p.Limits.MaxMessageBytes == 0 {
		p.Limits.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if p.Limits.MaxMessageBytes < 1024 || p.Limits.MaxMessageBytes > 64<<20 {
		return errors.New("limits.max_message_bytes must be between 1 KiB and 64 MiB")
	}
	if p.Limits.RequestTimeout == 0 {
		p.Limits.RequestTimeout = Duration(DefaultRequestTimeout)
	}
	for name, s := range p.Servers {
		if s == nil {
			return fmt.Errorf("server %q: empty entry", name)
		}
		if s.DefaultToolAction == "" {
			s.DefaultToolAction = p.DefaultToolAction
		}
		if !s.DefaultToolAction.valid() {
			return fmt.Errorf("server %q: invalid default_tool_action %q", name, s.DefaultToolAction)
		}
		if err := validTools(s.Tools); err != nil {
			return fmt.Errorf("server %q: %w", name, err)
		}
		if s.Results == nil {
			s.Results = &ResultsPolicy{}
		}
		if err := fillResults(s.Results, p.Results); err != nil {
			return fmt.Errorf("server %q: %w", name, err)
		}
		if s.Surfaces == nil {
			s.Surfaces = &Surfaces{}
		}
		if err := fillSurfaces(s.Surfaces, p.Surfaces); err != nil {
			return fmt.Errorf("server %q: %w", name, err)
		}
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

func validTools(m map[string]Action) error {
	for pat, a := range m {
		if _, err := path.Match(pat, ""); err != nil {
			return fmt.Errorf("invalid tool pattern %q", pat)
		}
		if !a.valid() {
			return fmt.Errorf("tool %q: invalid action %q", pat, a)
		}
	}
	return nil
}

func fillResults(r, def *ResultsPolicy) error {
	if r.OnSuspicious == "" {
		r.OnSuspicious = def.OnSuspicious
	}
	if r.OnSuspicious != Mark && r.OnSuspicious != Block {
		return fmt.Errorf("invalid results.on_suspicious %q", r.OnSuspicious)
	}
	if r.RedactSecrets == nil {
		r.RedactSecrets = def.RedactSecrets
	}
	return nil
}

func fillSurfaces(s, def *Surfaces) error {
	for _, f := range []struct {
		v    *Action
		d    Action
		name string
	}{
		{&s.Resources, def.Resources, "resources"},
		{&s.Prompts, def.Prompts, "prompts"},
		{&s.Sampling, def.Sampling, "sampling"},
		{&s.Elicitation, def.Elicitation, "elicitation"},
		{&s.Roots, def.Roots, "roots"},
		{&s.Completion, def.Completion, "completion"},
	} {
		if *f.v == "" {
			*f.v = f.d
		}
		if !f.v.valid() {
			return fmt.Errorf("invalid surfaces.%s %q", f.name, *f.v)
		}
	}
	if s.Instructions == "" {
		s.Instructions = def.Instructions
	}
	switch s.Instructions {
	case InstructionsAllow, InstructionsInspect, InstructionsStrip:
	default:
		return fmt.Errorf("invalid surfaces.instructions %q", s.Instructions)
	}
	return nil
}

// ToolAction returns the action for a tool on a server. Exact names win over
// patterns; among patterns the longest wins; server rules win over global.
func (p *Policy) ToolAction(server, tool string) Action {
	if s, ok := p.Servers[server]; ok {
		if a, ok := match(s.Tools, tool); ok {
			return a
		}
		if a, ok := match(p.Tools, tool); ok {
			return a
		}
		return s.DefaultToolAction
	}
	if a, ok := match(p.Tools, tool); ok {
		return a
	}
	return p.DefaultToolAction
}

func match(m map[string]Action, tool string) (Action, bool) {
	if a, ok := m[tool]; ok {
		return a, true
	}
	best, bestLen, found := Action(""), -1, false
	for pat, a := range m {
		if ok, _ := path.Match(pat, tool); ok && len(pat) > bestLen {
			best, bestLen, found = a, len(pat), true
		}
	}
	return best, found
}

// ResultsFor returns the results policy for a server.
func (p *Policy) ResultsFor(server string) *ResultsPolicy {
	if s, ok := p.Servers[server]; ok {
		return s.Results
	}
	return p.Results
}

// SurfacesFor returns the surface policy for a server.
func (p *Policy) SurfacesFor(server string) *Surfaces {
	if s, ok := p.Servers[server]; ok {
		return s.Surfaces
	}
	return p.Surfaces
}

// Loader reads the policy file and reloads it when it changes. Any error is
// sticky until the file is fixed, and callers must treat it as DENY.
type Loader struct {
	path string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	cached  *Policy
	err     error
	checked time.Time
}

// NewLoader returns a loader for path.
func NewLoader(path string) *Loader { return &Loader{path: path} }

// Path returns the policy file path.
func (l *Loader) Path() string { return l.path }

// Get returns the current policy or an error. On error the caller must deny.
func (l *Loader) Get() (*Policy, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.cached != nil && now.Sub(l.checked) < 250*time.Millisecond {
		return l.cached, nil
	}
	l.checked = now
	fi, err := os.Stat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		l.cached, l.err, l.modTime, l.size = Default(), nil, time.Time{}, -1
		return l.cached, nil
	}
	if err != nil {
		return l.fail(err)
	}
	if l.cached != nil && l.err == nil && fi.ModTime().Equal(l.modTime) && fi.Size() == l.size {
		return l.cached, nil
	}
	if err := fsutil.CheckPrivate(l.path); err != nil {
		return l.fail(err)
	}
	b, err := fsutil.ReadFileLimit(l.path, MaxPolicyFileBytes)
	if err != nil {
		return l.fail(err)
	}
	p, err := Parse(b)
	if err != nil {
		return l.fail(err)
	}
	l.cached, l.err, l.modTime, l.size = p, nil, fi.ModTime(), fi.Size()
	return p, nil
}

func (l *Loader) fail(err error) (*Policy, error) {
	l.cached = nil
	l.err = fmt.Errorf("policy unavailable (%s): %w", l.path, err)
	return nil, l.err
}

// Example is a commented starting point written by "gunter init".
const Example = `{
  "version": 1,
  "default_tool_action": "require_approval",
  "approval_timeout": "120s",
  "tools": {
    "read_*": "allow",
    "list_*": "allow",
    "delete_*": "deny"
  },
  "results": { "on_suspicious": "mark", "redact_secrets": true },
  "definitions": { "on_first_seen": "pin" },
  "surfaces": {
    "resources": "allow",
    "prompts": "allow",
    "sampling": "deny",
    "elicitation": "require_approval",
    "roots": "allow",
    "completion": "allow",
    "instructions": "inspect"
  },
  "log": { "content": false },
  "limits": { "max_message_bytes": 4194304, "request_timeout": "10m" },
  "servers": {}
}
`
