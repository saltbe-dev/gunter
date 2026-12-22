// Package brinereq is the queue of things Gunter asks Brine to do (open a
// fix session, ...). Gunter never gets the container runtime and never
// connects into Brine: it writes a request here, Brine polls the admin API
// and answers. Requests are files in a private directory, like approvals.
package brinereq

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

	"github.com/saltbe-dev/gunter/bridge"
	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Queue stores requests in Dir.
type Queue struct {
	Dir  string
	Poll time.Duration
}

var idRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

// ValidID reports whether id has the request id format.
func ValidID(id string) bool { return idRe.MatchString(id) }

func (q *Queue) reqPath(id string) string { return filepath.Join(q.Dir, id+".json") }
func (q *Queue) resPath(id string) string { return filepath.Join(q.Dir, id+".result") }

// Submit queues a request and returns its id.
func (q *Queue) Submit(kind string, payload any) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	p, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	r := bridge.Request{ID: id, Kind: kind, Payload: p, Created: time.Now().UTC()}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return id, fsutil.WriteFileAtomic(q.reqPath(id), data)
}

// Wait blocks until Brine answers id or ctx ends; the request is removed
// either way.
func (q *Queue) Wait(ctx context.Context, id string) (bridge.RequestResult, error) {
	defer os.Remove(q.reqPath(id))
	defer os.Remove(q.resPath(id))
	poll := q.Poll
	if poll <= 0 {
		poll = 100 * time.Millisecond
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		if b, err := fsutil.ReadFileLimit(q.resPath(id), 4<<20); err == nil {
			var r bridge.RequestResult
			if err := json.Unmarshal(b, &r); err != nil {
				return bridge.RequestResult{}, fmt.Errorf("unreadable answer: %w", err)
			}
			return r, nil
		}
		select {
		case <-ctx.Done():
			return bridge.RequestResult{}, ctx.Err()
		case <-t.C:
		}
	}
}

// Ask submits and waits.
func (q *Queue) Ask(ctx context.Context, kind string, payload any) (bridge.RequestResult, error) {
	id, err := q.Submit(kind, payload)
	if err != nil {
		return bridge.RequestResult{}, err
	}
	return q.Wait(ctx, id)
}

// Pending lists unanswered requests, oldest first.
func (q *Queue) Pending() ([]bridge.Request, error) {
	ents, err := os.ReadDir(q.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []bridge.Request
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !idRe.MatchString(id) {
			continue
		}
		if _, err := os.Stat(q.resPath(id)); err == nil {
			continue
		}
		b, err := fsutil.ReadFileLimit(q.reqPath(id), 4<<20)
		if err != nil {
			continue
		}
		var r bridge.Request
		if json.Unmarshal(b, &r) != nil || r.ID != id {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// Answer records Brine's answer to a pending request.
func (q *Queue) Answer(id string, r bridge.RequestResult) error {
	if !idRe.MatchString(id) {
		return errors.New("invalid request id")
	}
	if _, err := os.Stat(q.reqPath(id)); err != nil {
		return errors.New("no pending request " + id)
	}
	if _, err := os.Stat(q.resPath(id)); err == nil {
		return errors.New("request already answered")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(q.resPath(id), b)
}

// Take returns Brine's answer to id without waiting. When answered, the
// request and its answer are removed.
func (q *Queue) Take(id string) (bridge.RequestResult, bool, error) {
	if !idRe.MatchString(id) {
		return bridge.RequestResult{}, false, errors.New("invalid request id")
	}
	b, err := fsutil.ReadFileLimit(q.resPath(id), 4<<20)
	if errors.Is(err, os.ErrNotExist) {
		return bridge.RequestResult{}, false, nil
	}
	if err != nil {
		return bridge.RequestResult{}, false, err
	}
	os.Remove(q.reqPath(id))
	os.Remove(q.resPath(id))
	var r bridge.RequestResult
	if err := json.Unmarshal(b, &r); err != nil {
		return bridge.RequestResult{}, true, fmt.Errorf("unreadable answer: %w", err)
	}
	return r, true, nil
}
