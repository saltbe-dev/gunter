package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/saltbe-dev/gunter/internal/auditrun"
	"github.com/saltbe-dev/gunter/internal/brinereq"
	"github.com/saltbe-dev/gunter/internal/cloud"
	"github.com/saltbe-dev/gunter/internal/findings"
	"github.com/saltbe-dev/gunter/internal/metrics"
	"github.com/saltbe-dev/gunter/internal/serve"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

const cloudUsage = "usage: gunter cloud status | payload | login (key on stdin) | logout | sync"

func cloudKeyPath(home state.Home) string   { return filepath.Join(home.CloudDir(), "key") }
func cloudStatePath(home state.Home) string { return filepath.Join(home.CloudDir(), "state.json") }

func allProjects(r *auditrun.Runner) func() ([]*findings.Project, error) {
	return func() ([]*findings.Project, error) {
		ids, err := r.Store().List()
		if err != nil {
			return nil, err
		}
		var out []*findings.Project
		for _, id := range ids {
			p, err := r.Store().Load(id)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		return out, nil
	}
}

// payload builds exactly what an upload would send.
func cloudPayload(home state.Home, r *auditrun.Runner) (*cloud.History, error) {
	ps, err := allProjects(r)()
	if err != nil {
		return nil, err
	}
	m, err := computeMetrics(home, r, "")
	if err != nil {
		return nil, err
	}
	return cloud.Build(ps, m, time.Now().UTC()), nil
}

// newSyncer returns nil, nil when the connector is off.
func newSyncer(home state.Home, r *auditrun.Runner, cfg cloud.Config, inRoots func(string) bool) (*cloud.Syncer, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	conn, err := cloud.NewHTTP(cfg.URL, cloud.Key(cloudKeyPath(home)))
	if err != nil {
		return nil, err
	}
	return &cloud.Syncer{
		Conn: conn, Queue: &brinereq.Queue{Dir: home.RequestsDir()}, Intel: theIntel(home),
		IntelClient: conn.IntelClient, Projects: allProjects(r),
		Metrics: func() (*metrics.Report, error) { return computeMetrics(home, r, "") },
		InRoots: inRoots, StatePath: cloudStatePath(home),
	}, nil
}

func cmdCloud(home state.Home, args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(cloudUsage)
	}
	fs := flag.NewFlagSet("cloud "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", home.BridgeConfigPath(), "bridge configuration with the cloud section")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var cfg cloud.Config
	if fc, err := serve.LoadConfig(*cfgPath); err == nil {
		cfg = fc.CloudConfig()
	}
	if err := home.Init(); err != nil {
		return err
	}
	r, err := newRunner(home, false, nil)
	if err != nil {
		return err
	}
	switch args[0] {
	case "status":
		st := cloud.LoadState(cloudStatePath(home))
		on := "off"
		if cfg.Enabled {
			on = "on (" + termsafe.Clean(cfg.URL, 120) + ")"
		}
		key := "no"
		if cloud.Key(cloudKeyPath(home)) != "" {
			key = "yes"
		}
		fmt.Fprintf(out, "Cloud connector: %s. Saltbe key: %s.\n", on, key)
		if !st.LastSync.IsZero() {
			fmt.Fprintf(out, "Last sync %s; last upload %s.\n", st.LastSync.Format(time.RFC3339), st.LastUpload.Format(time.RFC3339))
		}
		if st.LastError != "" {
			fmt.Fprintf(out, "Last error: %s\n", termsafe.Clean(st.LastError, 300))
		}
		fmt.Fprintln(out, "Only findings and metrics are sent (see: gunter cloud payload). Everything else works the same with it off.")
		return nil
	case "payload":
		h, err := cloudPayload(home, r)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(h, "", "  ")
		_, err = out.Write(append(b, '\n'))
		return err
	case "login":
		line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("give the Saltbe key on stdin")
		}
		if err := cloud.SaveKey(cloudKeyPath(home), line); err != nil {
			return err
		}
		fmt.Fprintln(out, "Key saved.")
		return nil
	case "logout":
		if err := os.Remove(cloudKeyPath(home)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintln(out, "Key removed.")
		return nil
	case "sync":
		s, err := newSyncer(home, r, cfg, nil)
		if err != nil {
			return err
		}
		if s == nil {
			return errors.New(`the cloud connector is off ("cloud": {"enabled": true, "url": ...} in bridge.json)`)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		res, err := s.Sync(ctx)
		if res != nil {
			fmt.Fprintf(out, "Uploaded: %v. Intel updated: %v. Audits handed to Brine: %d.\n", res.Uploaded, res.IntelUpdated, len(res.Queued))
		}
		return err
	}
	return errors.New(cloudUsage)
}

func registerPhase7(svc *serve.Service, home state.Home, runner *auditrun.Runner) {
	inRoots := func(p string) bool { _, ok := svc.InRoots(p); return ok && len(svc.File().ProjectRoots) > 0 }
	cfg := svc.File().CloudConfig()
	if cfg.Enabled {
		go func() {
			// The key may arrive later (Brine signs the user in); retry.
			for {
				s, err := newSyncer(home, runner, cfg, inRoots)
				if err == nil && s != nil {
					s.Run(context.Background(), cfg.Interval(), func(m string) { fmt.Fprintln(os.Stderr, "gunter:", termsafe.Clean(m, 300)) })
					return
				}
				time.Sleep(time.Minute)
			}
		}()
	}
	svc.Handle("GET /v1/cloud", func(w http.ResponseWriter, r *http.Request) {
		st := cloud.LoadState(cloudStatePath(home))
		serve.WriteJSON(w, map[string]any{"enabled": cfg.Enabled, "url": cfg.URL, "key": cloud.Key(cloudKeyPath(home)) != "",
			"last_sync": st.LastSync, "last_upload": st.LastUpload, "last_error": st.LastError, "intel_url": st.IntelURL})
	})
	// POST /v1/cloud/key {"key"}: Brine stores the key after the user signs in to Saltbe.
	svc.Handle("POST /v1/cloud/key", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Key string }
		if err := readJSON(r, &body); err != nil {
			serve.Error(w, http.StatusBadRequest, "invalid body")
			return
		}
		if err := cloud.SaveKey(cloudKeyPath(home), body.Key); err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		serve.WriteJSON(w, map[string]bool{"ok": true})
	})
	svc.Handle("DELETE /v1/cloud/key", func(w http.ResponseWriter, r *http.Request) {
		os.Remove(cloudKeyPath(home))
		serve.WriteJSON(w, map[string]bool{"ok": true})
	})
	svc.Handle("GET /v1/cloud/payload", func(w http.ResponseWriter, r *http.Request) {
		h, err := cloudPayload(home, runner)
		if err != nil {
			serve.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		serve.WriteJSON(w, h)
	})
	svc.Handle("POST /v1/cloud/sync", func(w http.ResponseWriter, r *http.Request) {
		s, err := newSyncer(home, runner, cfg, inRoots)
		if err != nil {
			serve.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if s == nil {
			serve.Error(w, http.StatusForbidden, "the cloud connector is off")
			return
		}
		res, err := s.Sync(r.Context())
		if err != nil {
			serve.Error(w, http.StatusBadGateway, err.Error())
			return
		}
		serve.WriteJSON(w, res)
	})
}
