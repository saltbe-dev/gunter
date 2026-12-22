// Package approval defines how Gunter asks a human to approve a tool call,
// and a local file-based implementation driven from the CLI. Other front
// ends (for example Brine) implement Approver themselves.
package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Request is one pending approval. ArgsPreview is redacted and truncated but
// still untrusted: sanitize it before display.
type Request struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"` // "call", "elicitation", ...
	Server      string    `json:"server"`
	Tool        string    `json:"tool"`
	ArgsHash    string    `json:"args_hash"` // keyed hash of the canonical arguments
	ArgsPreview string    `json:"args_preview,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
}

// Decision is a human answer. An approval covers exactly one request: the
// same arguments (ArgsHash), once.
type Decision struct {
	ID       string    `json:"id"`
	Approved bool      `json:"approved"`
	ArgsHash string    `json:"args_hash"`
	By       string    `json:"by,omitempty"`
	At       time.Time `json:"at"`
}

// Approver asks for a decision. Implementations must return a denial (or an
// error, which callers treat as denial) when ctx ends before an answer.
type Approver interface {
	Ask(ctx context.Context, req Request) (Decision, error)
}

// ErrTimeout is returned when no answer arrived in time.
var ErrTimeout = errors.New("approval timed out")

// Local stores requests as files in a private directory and polls for
// decisions written by "gunter approve" / "gunter deny".
type Local struct {
	Dir  string
	Poll time.Duration
}

var idRe = regexp.MustCompile(`^[a-f0-9]{8}$`)

func (l *Local) poll() time.Duration {
	if l.Poll > 0 {
		return l.Poll
	}
	return 100 * time.Millisecond
}

func (l *Local) pendingPath(id string) string  { return filepath.Join(l.Dir, id+".json") }
func (l *Local) decisionPath(id string) string { return filepath.Join(l.Dir, id+".decision") }

// NewID returns a short random request id.
func NewID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Ask writes the request and waits for a matching decision until ctx ends.
func (l *Local) Ask(ctx context.Context, req Request) (Decision, error) {
	if err := fsutil.EnsureDir(l.Dir); err != nil {
		return Decision{}, err
	}
	if req.ID == "" {
		for i := 0; ; i++ {
			id, err := NewID()
			if err != nil {
				return Decision{}, err
			}
			if _, err := os.Lstat(l.pendingPath(id)); errors.Is(err, os.ErrNotExist) {
				req.ID = id
				break
			}
			if i > 10 {
				return Decision{}, errors.New("cannot allocate approval id")
			}
		}
	}
	if dl, ok := ctx.Deadline(); ok && req.Expires.IsZero() {
		req.Expires = dl.UTC()
	}
	b, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return Decision{}, err
	}
	if err := fsutil.WriteFileAtomic(l.pendingPath(req.ID), b); err != nil {
		return Decision{}, err
	}
	defer os.Remove(l.pendingPath(req.ID))
	defer os.Remove(l.decisionPath(req.ID))
	t := time.NewTicker(l.poll())
	defer t.Stop()
	for {
		if d, ok := l.readDecision(req.ID); ok {
			if d.ID != req.ID || d.ArgsHash != req.ArgsHash {
				return Decision{ID: req.ID}, errors.New("decision does not match the request")
			}
			return d, nil
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return Decision{ID: req.ID}, ErrTimeout
			}
			return Decision{ID: req.ID}, ctx.Err()
		case <-t.C:
		}
	}
}

func (l *Local) readDecision(id string) (Decision, bool) {
	b, err := fsutil.ReadFileLimit(l.decisionPath(id), 4096)
	if err != nil {
		return Decision{}, false
	}
	var d Decision
	if json.Unmarshal(b, &d) != nil {
		return Decision{ID: id}, true // unreadable decision: treated as deny
	}
	return d, true
}

// List returns pending, unexpired requests, oldest first.
func (l *Local) List() ([]Request, error) {
	ents, err := os.ReadDir(l.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []Request
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || !idRe.MatchString(strings.TrimSuffix(name, ".json")) {
			continue
		}
		b, err := fsutil.ReadFileLimit(filepath.Join(l.Dir, name), 1<<20)
		if err != nil {
			continue
		}
		var r Request
		if json.Unmarshal(b, &r) != nil || r.ID+".json" != name {
			continue
		}
		if !r.Expires.IsZero() && now.After(r.Expires) {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// Get returns one pending request.
func (l *Local) Get(id string) (Request, error) {
	if !idRe.MatchString(id) {
		return Request{}, fmt.Errorf("invalid approval id %q", id)
	}
	b, err := fsutil.ReadFileLimit(l.pendingPath(id), 1<<20)
	if err != nil {
		return Request{}, fmt.Errorf("no pending approval %s", id)
	}
	var r Request
	if err := json.Unmarshal(b, &r); err != nil {
		return Request{}, err
	}
	if !r.Expires.IsZero() && time.Now().After(r.Expires) {
		return Request{}, fmt.Errorf("approval %s expired", id)
	}
	return r, nil
}

// Decide records a decision for a pending request.
func (l *Local) Decide(id string, approved bool, by string) error {
	r, err := l.Get(id)
	if err != nil {
		return err
	}
	d := Decision{ID: id, Approved: approved, ArgsHash: r.ArgsHash, By: by, At: time.Now().UTC()}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(l.decisionPath(id), b)
}
