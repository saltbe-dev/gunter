// Package state manages Gunter's on-disk state: the home directory layout,
// the local random key for keyed hashes, the kill switch, and tool
// definition pins. All folders are 0700 and all files 0600.
package state

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Home is the Gunter home directory.
type Home struct{ Dir string }

// DefaultHome returns $GUNTER_HOME, or ~/.gunter.
func DefaultHome() (Home, error) {
	if d := os.Getenv("GUNTER_HOME"); d != "" {
		return Home{Dir: d}, nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return Home{}, err
	}
	return Home{Dir: filepath.Join(h, ".gunter")}, nil
}

func (h Home) PolicyPath() string       { return filepath.Join(h.Dir, "policy.json") }
func (h Home) KeyPath() string          { return filepath.Join(h.Dir, "key") }
func (h Home) TokenPath() string        { return filepath.Join(h.Dir, "http-token") }
func (h Home) LogPath() string          { return filepath.Join(h.Dir, "audit.jsonl") }
func (h Home) KillDir() string          { return filepath.Join(h.Dir, "kill") }
func (h Home) PinsDir() string          { return filepath.Join(h.Dir, "pins") }
func (h Home) ApprovalsDir() string     { return filepath.Join(h.Dir, "approvals") }
func (h Home) RequestsDir() string      { return filepath.Join(h.Dir, "requests") }
func (h Home) IntelDir() string         { return filepath.Join(h.Dir, "intel") }
func (h Home) ProjectsDir() string      { return filepath.Join(h.Dir, "projects") }
func (h Home) OSVDir() string           { return filepath.Join(h.Dir, "osv") }
func (h Home) VerifyDir() string        { return filepath.Join(h.Dir, "verify") }
func (h Home) VendorsDir() string       { return filepath.Join(h.Dir, "vendors") }
func (h Home) FixDir() string           { return filepath.Join(h.Dir, "fix") }
func (h Home) CloudDir() string         { return filepath.Join(h.Dir, "cloud") }
func (h Home) AdminTokenPath() string   { return filepath.Join(h.Dir, "admin-token") }
func (h Home) BridgeConfigPath() string { return filepath.Join(h.Dir, "bridge.json") }
func (h Home) lockPath(n string) string { return filepath.Join(h.Dir, "locks", n+".lock") }

// Init creates the directory layout with private permissions.
func (h Home) Init() error {
	for _, d := range []string{h.Dir, h.KillDir(), h.PinsDir(), h.ApprovalsDir(), filepath.Join(h.Dir, "locks")} {
		if err := fsutil.EnsureDir(d); err != nil {
			return err
		}
	}
	return nil
}

// Lock takes a named cross-process lock inside the home.
func (h Home) Lock(name string) (func(), error) {
	if err := fsutil.EnsureDir(filepath.Join(h.Dir, "locks")); err != nil {
		return nil, err
	}
	return fsutil.Lock(h.lockPath(name))
}

var serverNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// ValidServerName reports whether name is usable as a server name (it is
// used in file names).
func ValidServerName(name string) error {
	if !serverNameRe.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("invalid server name %q: use letters, digits, '.', '_' or '-' (max 64)", name)
	}
	return nil
}

// Key returns the local random key used for keyed hashes, creating it once.
func (h Home) Key() ([]byte, error) {
	unlock, err := h.Lock("key")
	if err != nil {
		return nil, err
	}
	defer unlock()
	b, err := fsutil.ReadFileLimit(h.KeyPath(), 1024)
	if err == nil {
		if len(b) != 32 {
			return nil, errors.New("key file is corrupt")
		}
		if err := fsutil.CheckPrivate(h.KeyPath()); err != nil {
			return nil, err
		}
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileAtomic(h.KeyPath(), b); err != nil {
		return nil, err
	}
	return b, nil
}

// ---- kill switch ----

// KillInfo describes an engaged kill switch.
type KillInfo struct {
	Scope  string    `json:"scope"` // "global" or a server name
	Reason string    `json:"reason,omitempty"`
	Since  time.Time `json:"since"`
}

const globalKill = "_global"

func (h Home) killFile(server string) string {
	if server == "" {
		server = globalKill
	}
	return filepath.Join(h.KillDir(), server)
}

// Kill engages the kill switch globally (server == "") or for one server.
func (h Home) Kill(server, reason string) error {
	if server != "" {
		if err := ValidServerName(server); err != nil {
			return err
		}
	}
	scope := server
	if scope == "" {
		scope = "global"
	}
	b, _ := json.Marshal(KillInfo{Scope: scope, Reason: reason, Since: time.Now().UTC()})
	return fsutil.WriteFileAtomic(h.killFile(server), b)
}

// Unkill releases the kill switch.
func (h Home) Unkill(server string) error {
	err := os.Remove(h.killFile(server))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Killed reports whether traffic for server must be blocked. Any error
// other than "no kill file" counts as killed (fail closed).
func (h Home) Killed(server string) (bool, string) {
	for _, s := range []string{"", server} {
		_, err := os.Lstat(h.killFile(s))
		if err == nil {
			if s == "" {
				return true, "global kill switch engaged"
			}
			return true, "kill switch engaged for server " + server
		}
		if !errors.Is(err, os.ErrNotExist) {
			return true, "kill switch state unreadable"
		}
	}
	if _, err := os.Stat(h.KillDir()); err != nil {
		return true, "kill switch state unreadable"
	}
	return false, ""
}

// KillList returns the engaged kill switches.
func (h Home) KillList() ([]KillInfo, error) {
	ents, err := os.ReadDir(h.KillDir())
	if err != nil {
		return nil, err
	}
	var out []KillInfo
	for _, e := range ents {
		b, err := fsutil.ReadFileLimit(filepath.Join(h.KillDir(), e.Name()), 4096)
		if err != nil {
			continue
		}
		var k KillInfo
		if json.Unmarshal(b, &k) != nil {
			k = KillInfo{Scope: e.Name()}
		}
		out = append(out, k)
	}
	return out, nil
}

// ---- definition pins ----

// ToolStatus is the review state of a tool definition.
type ToolStatus string

const (
	// Pinned: the definition hash is approved; the tool is exposed.
	StatusPinned ToolStatus = "pinned"
	// Quarantined: first seen with high findings (or policy requires review).
	StatusQuarantined ToolStatus = "quarantined"
	// Changed: a pinned tool's definition changed; suspended until approved.
	StatusChanged ToolStatus = "changed"
	// Rejected: a human denied this definition hash.
	StatusRejected ToolStatus = "rejected"
)

// ToolRecord is the pin state of one tool of one server.
type ToolRecord struct {
	Status      ToolStatus       `json:"status"`
	PinnedHash  string           `json:"pinned_hash,omitempty"`
	CurrentHash string           `json:"current_hash"`
	Definition  json.RawMessage  `json:"definition"` // current (untrusted) definition, for review
	Findings    []detect.Finding `json:"findings,omitempty"`
	FirstSeen   time.Time        `json:"first_seen"`
	Updated     time.Time        `json:"updated"`
	ApprovedBy  string           `json:"approved_by,omitempty"`
}

// Exposed reports whether the tool may be listed and called.
func (r *ToolRecord) Exposed() bool {
	return r.Status == StatusPinned && r.PinnedHash == r.CurrentHash
}

// Pins is the pin file of one server.
type Pins struct {
	Version int                    `json:"version"`
	Server  string                 `json:"server"`
	Tools   map[string]*ToolRecord `json:"tools"`
}

// MaxPinsBytes bounds the pin file.
const MaxPinsBytes = 32 << 20

func (h Home) pinsPath(server string) string {
	return filepath.Join(h.PinsDir(), server+".json")
}

// LoadPins reads the pins of a server. A missing file is an empty set; any
// other failure is an error and callers must deny.
func (h Home) LoadPins(server string) (*Pins, error) {
	if err := ValidServerName(server); err != nil {
		return nil, err
	}
	b, err := fsutil.ReadFileLimit(h.pinsPath(server), MaxPinsBytes)
	if errors.Is(err, os.ErrNotExist) {
		return &Pins{Version: 1, Server: server, Tools: map[string]*ToolRecord{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pins for %s: %w", server, err)
	}
	var p Pins
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("pins for %s are corrupt: %w", server, err)
	}
	if p.Version != 1 || p.Server != server {
		return nil, fmt.Errorf("pins for %s are invalid", server)
	}
	if p.Tools == nil {
		p.Tools = map[string]*ToolRecord{}
	}
	return &p, nil
}

// UpdatePins runs fn on the server's pins under the server's lock and saves
// the result.
func (h Home) UpdatePins(server string, fn func(*Pins) error) error {
	if err := ValidServerName(server); err != nil {
		return err
	}
	unlock, err := h.Lock("pins-" + server)
	if err != nil {
		return err
	}
	defer unlock()
	p, err := h.LoadPins(server)
	if err != nil {
		return err
	}
	before, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := fn(p); err != nil {
		return err
	}
	after, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if string(before) == string(after) {
		return nil // unchanged: keep the mtime so watchers stay quiet
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(h.pinsPath(server), b)
}

// PinsModTime returns the pin file modification time (zero if missing).
func (h Home) PinsModTime(server string) time.Time {
	fi, err := os.Stat(h.pinsPath(server))
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// Servers lists servers that have a pin file.
func (h Home) Servers() ([]string, error) {
	ents, err := os.ReadDir(h.PinsDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if filepath.Ext(n) == ".json" {
			s := n[:len(n)-5]
			if ValidServerName(s) == nil {
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// OtherServersTools maps tool names exposed by servers other than self to the
// server name, for shadowing checks. Errors are ignored (best effort).
func (h Home) OtherServersTools(self string) map[string]string {
	out := map[string]string{}
	servers, _ := h.Servers()
	for _, s := range servers {
		if s == self {
			continue
		}
		p, err := h.LoadPins(s)
		if err != nil {
			continue
		}
		for name, r := range p.Tools {
			if r.Status == StatusPinned {
				out[name] = s
			}
		}
	}
	return out
}

// ApproveDefinition pins the tool's current definition hash. expectHash must
// match the current hash, so an approval never covers a definition the human
// did not see.
func (h Home) ApproveDefinition(server, tool, expectHash, by string) error {
	return h.UpdatePins(server, func(p *Pins) error {
		r, ok := p.Tools[tool]
		if !ok {
			return fmt.Errorf("unknown tool %q on server %q", tool, server)
		}
		if expectHash != "" && r.CurrentHash != expectHash {
			return errors.New("definition changed since it was shown; review it again")
		}
		r.PinnedHash = r.CurrentHash
		r.Status = StatusPinned
		r.ApprovedBy = by
		r.Updated = time.Now().UTC()
		return nil
	})
}

// RejectDefinition marks the tool's current definition as rejected.
func (h Home) RejectDefinition(server, tool, expectHash string) error {
	return h.UpdatePins(server, func(p *Pins) error {
		r, ok := p.Tools[tool]
		if !ok {
			return fmt.Errorf("unknown tool %q on server %q", tool, server)
		}
		if expectHash != "" && r.CurrentHash != expectHash {
			return errors.New("definition changed since it was shown; review it again")
		}
		r.Status = StatusRejected
		r.Updated = time.Now().UTC()
		return nil
	})
}
