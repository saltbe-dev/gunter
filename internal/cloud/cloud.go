// Package cloud is the optional CloudConnector (Phase 7), off by default.
// With a Saltbe account key it:
//
//   - switches the Gunter Intel channel to the real-time one (the list is
//     still verified with the locally trusted keys, as always);
//   - fetches audit schedules (weekly, on push) and hands each due run to
//     Brine as a "scheduled_audit" request, so it runs on the user's own
//     Brine, through the user's CLI;
//   - uploads only findings and metrics for the cloud history: never code,
//     evidence, file paths, secrets or tokens.
//
// Nothing in the free features depends on it, and turning it off changes
// nothing else.
package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Config is the "cloud" section of bridge.json.
type Config struct {
	Enabled bool `json:"enabled"`
	// URL is the base of Saltbe's Gunter cloud API.
	URL string `json:"url,omitempty"`
	// Every is the sync interval (default 15m, at least 1m).
	Every string `json:"every,omitempty"`
}

// Interval returns the sync interval.
func (c Config) Interval() time.Duration {
	d, err := time.ParseDuration(c.Every)
	if err != nil || d < time.Minute {
		return 15 * time.Minute
	}
	return d
}

// CheckURL accepts https, or http on loopback (tests).
func CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, errors.New("cloud url must be an https URL without credentials or query")
	}
	if u.Scheme == "https" {
		return u, nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
		return u, nil
	}
	return nil, errors.New("cloud url must be https")
}

// Schedule is a planned audit.
type Schedule struct {
	ID        string    `json:"id"`
	ProjectID string    `json:"project_id"`
	Kind      string    `json:"kind"`   // static, review, full
	Reason    string    `json:"reason"` // weekly, push
	Due       time.Time `json:"due"`
}

// RemoteConfig is what the cloud tells Gunter.
type RemoteConfig struct {
	// IntelURL is the real-time Gunter Intel list.
	IntelURL string `json:"intel_url,omitempty"`
}

// CloudConnector is the interface of the spec.
type CloudConnector interface {
	Config(ctx context.Context) (RemoteConfig, error)
	Schedules(ctx context.Context) ([]Schedule, error)
	Upload(ctx context.Context, h *History) error
}

// HTTP is the connector for Saltbe's service.
type HTTP struct {
	Base   *url.URL
	Key    string
	Client *http.Client
}

// NewHTTP checks the URL and key.
func NewHTTP(raw, key string) (*HTTP, error) {
	u, err := CheckURL(raw)
	if err != nil {
		return nil, err
	}
	if len(key) < 16 || strings.ContainsAny(key, " \r\n\t") {
		return nil, errors.New("no valid Saltbe account key")
	}
	return &HTTP{Base: u, Key: key, Client: &http.Client{Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (h *HTTP) do(ctx context.Context, method, path string, body []byte, out any) error {
	u := strings.TrimRight(h.Base.String(), "/") + path
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.Key)
	req.Header.Set("User-Agent", "gunter-cloud-connector")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cloud: %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Config implements CloudConnector.
func (h *HTTP) Config(ctx context.Context) (RemoteConfig, error) {
	var c RemoteConfig
	return c, h.do(ctx, http.MethodGet, "/config", nil, &c)
}

// Schedules implements CloudConnector.
func (h *HTTP) Schedules(ctx context.Context) ([]Schedule, error) {
	var s []Schedule
	return s, h.do(ctx, http.MethodGet, "/schedules", nil, &s)
}

// Upload implements CloudConnector. The payload is checked once more right
// before it leaves.
func (h *HTTP) Upload(ctx context.Context, hist *History) error {
	b, err := json.Marshal(hist)
	if err != nil {
		return err
	}
	if err := CheckPayload(b); err != nil {
		return err
	}
	return h.do(ctx, http.MethodPost, "/history", b, nil)
}

// IntelClient returns an HTTP client that sends the key to the intel host
// only when it is the cloud's own host.
func (h *HTTP) IntelClient(intelURL string) *http.Client {
	iu, err := url.Parse(intelURL)
	if err != nil || iu.Host != h.Base.Host {
		return nil
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: keyTransport{host: h.Base.Host, key: h.Key}}
}

type keyTransport struct{ host, key string }

func (k keyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == k.host {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+k.key)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// Key reads the Saltbe account key: $GUNTER_CLOUD_KEY or the key file.
func Key(path string) string {
	if k := strings.TrimSpace(os.Getenv("GUNTER_CLOUD_KEY")); k != "" {
		return k
	}
	b, err := fsutil.ReadFileLimit(path, 4096)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// SaveKey stores the key (Brine does it after the user signs in to Saltbe).
func SaveKey(path, key string) error {
	key = strings.TrimSpace(key)
	if len(key) < 16 || len(key) > 512 || strings.ContainsAny(key, " \r\n\t") {
		return errors.New("invalid key")
	}
	return fsutil.WriteFileAtomic(path, []byte(key+"\n"))
}
