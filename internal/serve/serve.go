// Package serve runs Gunter as a service ("gunter serve"), the way Brine
// runs it in a container of its own (Phase 1.5): one listener with an MCP
// endpoint per guarded server (/mcp/NAME, MCP token) and the admin API for
// Brine (/v1/..., admin token). See package bridge for the contract.
package serve

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/saltbe-dev/gunter/internal/cloud"
	"github.com/saltbe-dev/gunter/internal/pentest"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/engine"
	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/httpproxy"
	"github.com/saltbe-dev/gunter/internal/intel"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// ServerConfig is one guarded MCP server in bridge.json. Exactly one of
// Upstream (streamable HTTP) or Command (stdio, run inside Gunter's own
// container) is set.
type ServerConfig struct {
	Upstream          string            `json:"upstream,omitempty"`
	UpstreamBearerEnv string            `json:"upstream_bearer_env,omitempty"`
	UpstreamHeaders   map[string]string `json:"upstream_headers,omitempty"` // header name -> env var
	Command           []string          `json:"command,omitempty"`
}

// FileConfig is $GUNTER_HOME/bridge.json.
type FileConfig struct {
	Listen string `json:"listen"`
	// AllowedHosts are Host names accepted besides loopback, for example the
	// container name on Brine's private network. Required to listen on a
	// non-loopback address.
	AllowedHosts []string                `json:"allowed_hosts,omitempty"`
	Servers      map[string]ServerConfig `json:"servers"`
	// IntelURL is where the Gunter Intel list is fetched (default: the free
	// channel). "off" disables automatic updates.
	IntelURL string `json:"intel_url,omitempty"`
	// IntelEvery is the update interval (default 6h).
	IntelEvery string `json:"intel_every,omitempty"`
	// ProjectRoots are the directories (inside Gunter's container) where
	// Brine mounts project code read-only for audits. Audits through the
	// admin API are refused outside them, and refused when this is empty.
	ProjectRoots []string `json:"project_roots,omitempty"`
	// Pentest configures the pentest plugins (off by default). Brine runs
	// their containers; Gunter never does.
	Pentest *pentest.Config `json:"pentest,omitempty"`
	// Cloud configures the optional cloud connector (off by default).
	Cloud *cloud.Config `json:"cloud,omitempty"`
}

// CloudConfig returns the connector configuration (zero value = off).
func (c *FileConfig) CloudConfig() cloud.Config {
	if c.Cloud == nil {
		return cloud.Config{}
	}
	return *c.Cloud
}

// PentestConfig returns the plugin configuration (zero value = off).
func (c *FileConfig) PentestConfig() pentest.Config {
	if c.Pentest == nil {
		return pentest.Config{}
	}
	return *c.Pentest
}

// LoadConfig reads and validates bridge.json. The file must be private.
func LoadConfig(path string) (*FileConfig, error) {
	b, err := fsutil.ReadFileLimit(path, 1<<20)
	if err != nil {
		return nil, err
	}
	if err := fsutil.CheckPrivate(path); err != nil {
		return nil, err
	}
	var c FileConfig
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, c.Validate()
}

// Validate checks the configuration.
func (c *FileConfig) Validate() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8930"
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if !httpproxy.IsLoopback(host) && len(c.AllowedHosts) == 0 {
		return errors.New("listen is not loopback: set allowed_hosts (the names clients use to reach Gunter)")
	}
	for _, h := range c.AllowedHosts {
		if h == "" || strings.ContainsAny(h, ":/ ") || h == "*" {
			return fmt.Errorf("invalid allowed host %q", h)
		}
	}
	if c.Cloud != nil && c.Cloud.Enabled {
		if _, err := cloud.CheckURL(c.Cloud.URL); err != nil {
			return err
		}
	}
	for name, s := range c.Servers {
		if err := state.ValidServerName(name); err != nil {
			return err
		}
		if (s.Upstream == "") == (len(s.Command) == 0) {
			return fmt.Errorf("server %s: set exactly one of upstream or command", name)
		}
		if s.Upstream != "" {
			u, err := url.Parse(s.Upstream)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
				return fmt.Errorf("server %s: upstream must be an http(s) URL without credentials", name)
			}
		}
	}
	return nil
}

// Config configures the service.
type Config struct {
	File       *FileConfig
	Home       state.Home
	MCPToken   string
	AdminToken string
	Version    string
	// NewEngine builds the engine for one server (one per stdio session).
	NewEngine func(server string) (*engine.Engine, error)
	Log       io.Writer
	// Intel is the local Gunter Intel copy; serve keeps it updated.
	Intel *intel.Store
}

// Service is a running "gunter serve".
type Service struct {
	cfg       Config
	port      string
	endpoints map[string]http.Handler
	kinds     map[string]string
	api       *api
	extra     []route
}

type route struct {
	pattern string
	fn      http.HandlerFunc
}

// File returns the configuration.
func (s *Service) File() *FileConfig { return s.cfg.File }

// InRoots reports whether dir is inside one of the project roots.
func (s *Service) InRoots(dir string) (string, bool) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	for _, r := range s.cfg.File.ProjectRoots {
		rr, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		if real, err := filepath.EvalSymlinks(rr); err == nil {
			rr = real
		}
		if rel, err := filepath.Rel(rr, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return abs, true
		}
	}
	return "", false
}

// WriteJSON and Error are helpers for extension routes.
func WriteJSON(w http.ResponseWriter, v any)            { writeJSON(w, v) }
func Error(w http.ResponseWriter, code int, msg string) { apiError(w, code, msg) }

// Handle adds an admin API route (used by later phases). Call before Serve.
func (s *Service) Handle(pattern string, fn http.HandlerFunc) {
	s.extra = append(s.extra, route{pattern, fn})
}

// New builds the service.
func New(cfg Config) (*Service, error) {
	if cfg.File == nil {
		return nil, errors.New("serve: no configuration")
	}
	if err := cfg.File.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.MCPToken) < 32 || len(cfg.AdminToken) < 32 {
		return nil, errors.New("serve: tokens must be at least 32 characters")
	}
	if subtle.ConstantTimeCompare([]byte(cfg.MCPToken), []byte(cfg.AdminToken)) == 1 {
		return nil, errors.New("serve: the MCP token and the admin token must differ")
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	s := &Service{cfg: cfg, endpoints: map[string]http.Handler{}, kinds: map[string]string{}}
	s.api = &api{svc: s}
	return s, nil
}

func headersFromEnv(sc ServerConfig) (http.Header, error) {
	h := http.Header{}
	if sc.UpstreamBearerEnv != "" {
		v := os.Getenv(sc.UpstreamBearerEnv)
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty", sc.UpstreamBearerEnv)
		}
		h.Set("Authorization", "Bearer "+v)
	}
	names := make([]string, 0, len(sc.UpstreamHeaders))
	for n := range sc.UpstreamHeaders {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := os.Getenv(sc.UpstreamHeaders[n])
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty", sc.UpstreamHeaders[n])
		}
		h.Add(n, v)
	}
	return h, nil
}

// Serve listens until ctx ends. ready receives the bound address.
func (s *Service) Serve(ctx context.Context, ready func(addr string)) error {
	ln, err := net.Listen("tcp", s.cfg.File.Listen)
	if err != nil {
		return err
	}
	_, s.port, _ = net.SplitHostPort(ln.Addr().String())
	for name, sc := range s.cfg.File.Servers {
		name, sc := name, sc
		if sc.Upstream != "" {
			hdr, err := headersFromEnv(sc)
			if err != nil {
				ln.Close()
				return fmt.Errorf("server %s: %w", name, err)
			}
			eng, err := s.cfg.NewEngine(name)
			if err != nil {
				ln.Close()
				return err
			}
			p, err := httpproxy.New(httpproxy.Config{Path: "/mcp/" + name, Upstream: sc.Upstream,
				Token: s.cfg.MCPToken, UpstreamHeaders: hdr, Log: s.cfg.Log, AllowedHosts: s.cfg.File.AllowedHosts}, eng)
			if err != nil {
				ln.Close()
				return err
			}
			p.Mount(ctx, s.port)
			s.endpoints[name] = p
			s.kinds[name] = "http"
		} else {
			ep := newStdioEndpoint(name, sc.Command, func() (*engine.Engine, error) { return s.cfg.NewEngine(name) }, s.cfg.Log)
			go ep.reap(ctx)
			s.endpoints[name] = ep
			s.kinds[name] = "stdio"
		}
	}
	if s.cfg.Intel != nil && s.cfg.File.IntelURL != "off" {
		go s.updateIntel(ctx)
	}
	if ready != nil {
		ready(ln.Addr().String())
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// checkHost defends against DNS rebinding and browser requests.
func (s *Service) checkHost(r *http.Request) bool {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || port != s.port || !httpproxy.HostAllowed(host, s.cfg.File.AllowedHosts) {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Scheme != "http" || u.Port() != s.port || !httpproxy.HostAllowed(u.Hostname(), s.cfg.File.AllowedHosts) {
			return false
		}
	}
	return true
}

func bearer(r *http.Request, token string) bool {
	h := r.Header.Get("Authorization")
	const pre = "Bearer "
	if len(h) <= len(pre) || !strings.EqualFold(h[:len(pre)], pre) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(h[len(pre):]), []byte(token)) == 1
}

// ServeHTTP routes /mcp/NAME to the server endpoints and /v1/ to the API.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.checkHost(r) {
		apiError(w, http.StatusForbidden, "bad Host or Origin")
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/mcp/"):
		if !bearer(r, s.cfg.MCPToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gunter"`)
			rpcError(w, http.StatusUnauthorized, "missing or invalid token")
			return
		}
		ep, ok := s.endpoints[strings.TrimPrefix(r.URL.Path, "/mcp/")]
		if !ok {
			rpcError(w, http.StatusNotFound, "unknown server")
			return
		}
		ep.ServeHTTP(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/"):
		if !bearer(r, s.cfg.AdminToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gunter-admin"`)
			apiError(w, http.StatusUnauthorized, "missing or invalid admin token")
			return
		}
		s.api.ServeHTTP(w, r)
	default:
		apiError(w, http.StatusNotFound, "not found")
	}
}

// updateIntel fetches the Gunter Intel list at start and then periodically.
// Failures keep the last verified copy (offline use).
func (s *Service) updateIntel(ctx context.Context) {
	u := s.cfg.File.IntelURL
	if u == "" {
		u = intel.DefaultURL
	}
	every, err := time.ParseDuration(s.cfg.File.IntelEvery)
	if err != nil || every < time.Minute {
		every = 6 * time.Hour
	}
	for {
		uctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		l, changed, err := s.cfg.Intel.Update(uctx, nil, u)
		cancel()
		switch {
		case err != nil:
			fmt.Fprintf(s.cfg.Log, "gunter: intel update failed (keeping the local copy): %s\n", termsafe.Clean(err.Error(), 300))
		case changed:
			fmt.Fprintf(s.cfg.Log, "gunter: intel list version %d installed (%d entries)\n", l.Version, len(l.Entries))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
