package dynamic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrOutOfScope is returned for any request outside the authorized target.
var ErrOutOfScope = errors.New("request outside the authorized target")

// ErrBudget is returned when the run used all its requests.
var ErrBudget = errors.New("request budget exhausted")

// Guard sends every request of a run. It allows only the target's scheme,
// host and port, dials only the addresses pinned at authorization, follows
// no redirects, and spaces requests to at most Rate per second.
type Guard struct {
	T        *Target
	Rate     float64 // requests per second
	Budget   int     // max requests per run
	Timeout  time.Duration
	Recorder func(method, url string) // optional, for logs and tests

	once   sync.Once
	client *http.Client
	mu     sync.Mutex
	last   time.Time
	used   int
	// Log of requests, for the report.
	Sent []string
}

func (g *Guard) init() {
	g.once.Do(func() {
		if g.Rate <= 0 {
			g.Rate = 5
		}
		if g.Budget <= 0 {
			g.Budget = 300
		}
		if g.Timeout <= 0 {
			g.Timeout = 15 * time.Second
		}
		port := g.T.URL.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[g.T.URL.Scheme]
		}
		allowed := map[netip.AddrPort]bool{}
		for _, a := range g.T.Addrs {
			p, _ := netip.ParseAddrPort(net.JoinHostPort(a.Unmap().String(), port))
			allowed[p] = true
		}
		d := &net.Dialer{Timeout: 10 * time.Second}
		tr := &http.Transport{
			Proxy: nil, // never through a proxy: the proxy would pick the address
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, p, err := net.SplitHostPort(addr)
				if err != nil || !strings.EqualFold(host, g.T.Host) || p != port {
					return nil, ErrOutOfScope
				}
				var lastErr error = ErrOutOfScope
				for ap := range allowed {
					c, err := d.DialContext(ctx, network, ap.String())
					if err == nil {
						return c, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: g.Timeout,
			MaxIdleConns:          2,
		}
		g.client = &http.Client{
			Transport: tr,
			Timeout:   g.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
}

// InScope reports whether u is on the target's origin.
func (g *Guard) InScope(u *url.URL) bool {
	return u.Scheme == g.T.URL.Scheme && strings.EqualFold(u.Hostname(), g.T.Host) && u.Port() == g.T.URL.Port() && u.User == nil
}

func (g *Guard) wait(ctx context.Context) error {
	g.mu.Lock()
	if g.used >= g.Budget {
		g.mu.Unlock()
		return ErrBudget
	}
	g.used++
	gap := time.Duration(float64(time.Second) / g.Rate)
	next := g.last.Add(gap)
	now := time.Now()
	if next.Before(now) {
		next = now
	}
	g.last = next
	g.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Until(next)):
		return nil
	}
}

// Response is a read response.
type Response struct {
	Status  int
	Header  http.Header
	Body    []byte
	Elapsed time.Duration
}

// Request describes one request.
type Request struct {
	Method string
	Path   string // path and query, relative to the target origin
	Header http.Header
	Body   []byte
}

// Do sends one request in scope. 429 and 503 answers slow the run down.
func (g *Guard) Do(ctx context.Context, r Request) (*Response, error) {
	g.init()
	ref, err := url.Parse(r.Path)
	if err != nil {
		return nil, err
	}
	u := g.T.URL.ResolveReference(ref)
	if !g.InScope(u) {
		return nil, ErrOutOfScope
	}
	if err := g.wait(ctx); err != nil {
		return nil, err
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", "Gunter-dynamic-test (authorized target)")
	if g.Recorder != nil {
		g.Recorder(r.Method, u.String())
	}
	g.mu.Lock()
	g.Sent = append(g.Sent, r.Method+" "+u.RequestURI())
	g.mu.Unlock()
	start := time.Now()
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 429 || resp.StatusCode == 503 {
		g.mu.Lock()
		g.Rate = g.Rate / 2
		if g.Rate < 0.2 {
			g.Rate = 0.2
		}
		g.mu.Unlock()
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: b, Elapsed: time.Since(start)}, nil
}

// Used returns how many requests were sent.
func (g *Guard) Used() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.used
}

func (g *Guard) String() string {
	return fmt.Sprintf("%s (%s, %s)", g.T.URL, g.T.Auth, g.T.Env)
}
