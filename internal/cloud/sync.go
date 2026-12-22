package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/saltbe-dev/gunter/bridge"
	"github.com/saltbe-dev/gunter/internal/brinereq"
	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/intel"
	"github.com/saltbe-dev/gunter/internal/metrics"
)

// State is kept in $GUNTER_HOME/cloud/state.json.
type State struct {
	LastSync   time.Time            `json:"last_sync,omitempty"`
	LastError  string               `json:"last_error,omitempty"`
	LastUpload time.Time            `json:"last_upload,omitempty"`
	IntelURL   string               `json:"intel_url,omitempty"`
	Queued     map[string]time.Time `json:"queued,omitempty"` // schedule id -> when handed to Brine
}

// Syncer runs one sync at a time.
type Syncer struct {
	Conn        CloudConnector
	Queue       *brinereq.Queue
	Intel       *intel.Store
	IntelClient func(intelURL string) *http.Client
	Projects    func() ([]*findings.Project, error)
	Metrics     func() (*metrics.Report, error)
	// InRoots says whether Brine allowed audits of a project path.
	InRoots   func(path string) bool
	StatePath string
	Now       func() time.Time
}

// LoadState reads the state.
func LoadState(path string) State {
	var s State
	if b, err := fsutil.ReadFileLimit(path, 1<<20); err == nil {
		json.Unmarshal(b, &s)
	}
	if s.Queued == nil {
		s.Queued = map[string]time.Time{}
	}
	return s
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Result says what one sync did.
type Result struct {
	IntelUpdated bool     `json:"intel_updated"`
	Queued       []string `json:"queued_schedules"`
	Skipped      []string `json:"skipped_schedules,omitempty"`
	Uploaded     bool     `json:"uploaded"`
}

// Sync talks to the cloud once.
func (s *Syncer) Sync(ctx context.Context) (*Result, error) {
	st := LoadState(s.StatePath)
	res, err := s.sync(ctx, &st)
	st.LastSync = s.now()
	st.LastError = ""
	if err != nil {
		st.LastError = err.Error()
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if werr := fsutil.WriteFileAtomic(s.StatePath, b); werr != nil && err == nil {
		err = werr
	}
	return res, err
}

func (s *Syncer) sync(ctx context.Context, st *State) (*Result, error) {
	res := &Result{Queued: []string{}}
	var errs []error
	// 1. real-time Intel channel
	if rc, err := s.Conn.Config(ctx); err != nil {
		errs = append(errs, err)
	} else if rc.IntelURL != "" && s.Intel != nil {
		var c *http.Client
		if s.IntelClient != nil {
			c = s.IntelClient(rc.IntelURL)
		}
		if _, changed, err := s.Intel.Update(ctx, c, rc.IntelURL); err != nil {
			errs = append(errs, errors.New("intel: "+err.Error()+" (the local copy is kept)"))
		} else {
			res.IntelUpdated = changed
			st.IntelURL = rc.IntelURL
		}
	}
	// 2. schedules: due runs go to Brine
	projects, err := s.Projects()
	if err != nil {
		return res, err
	}
	byID := map[string]*findings.Project{}
	for _, p := range projects {
		byID[p.ID] = p
	}
	now := s.now()
	for id, t := range st.Queued {
		if now.Sub(t) > 60*24*time.Hour {
			delete(st.Queued, id)
		}
	}
	if scheds, err := s.Conn.Schedules(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, sc := range scheds {
			if safe(sc.ID) == "" || sc.Due.After(now) {
				continue
			}
			if _, done := st.Queued[sc.ID]; done {
				continue
			}
			p := byID[sc.ProjectID]
			if p == nil || p.Path == "" || (s.InRoots != nil && !s.InRoots(p.Path)) {
				res.Skipped = append(res.Skipped, sc.ID)
				continue
			}
			if _, err := os.Stat(p.Path); err != nil {
				res.Skipped = append(res.Skipped, sc.ID)
				continue
			}
			kind := sc.Kind
			if kind != "review" && kind != "full" {
				kind = "static"
			}
			reason := sc.Reason
			if reason != "push" {
				reason = "weekly"
			}
			if _, err := s.Queue.Submit(bridge.RequestScheduledAudit, bridge.ScheduledAudit{
				Schedule: sc.ID, ProjectID: p.ID, Path: p.Path, Kind: kind, Reason: reason, Due: sc.Due}); err != nil {
				return res, err
			}
			st.Queued[sc.ID] = now
			res.Queued = append(res.Queued, sc.ID)
		}
	}
	// 3. history: findings and metrics only
	var m *metrics.Report
	if s.Metrics != nil {
		if m, err = s.Metrics(); err != nil {
			return res, err
		}
	}
	if err := s.Conn.Upload(ctx, Build(projects, m, now)); err != nil {
		errs = append(errs, err)
	} else {
		res.Uploaded = true
		st.LastUpload = now
	}
	return res, errors.Join(errs...)
}

// Run syncs every interval until ctx ends.
func (s *Syncer) Run(ctx context.Context, every time.Duration, log func(string)) {
	for {
		if _, err := s.Sync(ctx); err != nil && log != nil {
			log("cloud sync: " + err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
