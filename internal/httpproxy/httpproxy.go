// Package httpproxy runs Gunter in front of a streamable-HTTP MCP server.
// Gunter listens on loopback only, checks Host and Origin, requires a bearer
// token, never forwards that token upstream, and does not follow redirects.
package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saltbe-dev/gunter/internal/engine"
	"github.com/saltbe-dev/gunter/internal/jsonrpc"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// Config configures the HTTP proxy.
type Config struct {
	Listen   string // loopback host:port
	Path     string // endpoint path, default /mcp
	Upstream string // upstream MCP endpoint URL
	Token    string // bearer token clients must present
	// UpstreamHeaders are added to every upstream request (for example the
	// upstream server's own Authorization). Never derived from client input.
	UpstreamHeaders http.Header
	Log             io.Writer
	// AllowedHosts are extra Host names accepted besides loopback (for
	// example the container name "gunter" on a private container network).
	// Used only by "gunter serve".
	AllowedHosts []string
}

// Proxy is the HTTP front end.
type Proxy struct {
	cfg      Config
	eng      *engine.Engine
	upstream *url.URL
	client   *http.Client
	port     string

	session atomic.Value // last Mcp-Session-Id seen, for engine refreshes
	proto   atomic.Value // last MCP-Protocol-Version seen
	seq     atomic.Int64

	mu      sync.Mutex
	streams map[chan *jsonrpc.Message]struct{}
}

// IsLoopback reports whether host (no port) is a loopback address.
func IsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// New validates the configuration and builds a proxy.
func New(cfg Config, eng *engine.Engine) (*Proxy, error) {
	// An empty Listen means the proxy is mounted on someone else's listener
	// (see Mount), which checks its own address.
	if cfg.Listen != "" {
		host, _, err := net.SplitHostPort(cfg.Listen)
		if err != nil {
			return nil, fmt.Errorf("listen address: %w", err)
		}
		if !IsLoopback(host) {
			return nil, fmt.Errorf("refusing to listen on %q: Gunter only listens on loopback", host)
		}
	}
	if len(cfg.Token) < 32 {
		return nil, errors.New("token must be at least 32 characters")
	}
	u, err := url.Parse(cfg.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("upstream must be an http(s) URL without credentials")
	}
	if cfg.Path == "" {
		cfg.Path = "/mcp"
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = eng.RequestTimeout()
	p := &Proxy{
		cfg: cfg, eng: eng, upstream: u,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		streams: map[chan *jsonrpc.Message]struct{}{},
	}
	p.session.Store("")
	p.proto.Store("")
	eng.SetUpstream(p)
	eng.SetNotifier(p.broadcast)
	return p, nil
}

// Serve listens and serves until ctx ends. ready, if not nil, receives the
// bound address.
func (p *Proxy) Serve(ctx context.Context, ready func(addr string)) error {
	if p.cfg.Listen == "" {
		return errors.New("no listen address")
	}
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return err
	}
	_, p.port, _ = net.SplitHostPort(ln.Addr().String())
	if ready != nil {
		ready(ln.Addr().String())
	}
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	go p.eng.Watch(ctx)
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Mount prepares the proxy to be served by someone else's listener (as in
// "gunter serve"): port is the listener's port, used by the Host checks.
// It starts the engine's watcher until ctx ends.
func (p *Proxy) Mount(ctx context.Context, port string) {
	p.port = port
	go p.eng.Watch(ctx)
}

// HostAllowed reports whether host (no port) may appear in Host or Origin.
func HostAllowed(host string, allowed []string) bool {
	if IsLoopback(host) {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

func (p *Proxy) logf(format string, args ...any) {
	if p.cfg.Log != nil {
		fmt.Fprintf(p.cfg.Log, "gunter: %s\n", termsafe.Clean(fmt.Sprintf(format, args...), 400))
	}
}

// checkHostOrigin defends against DNS rebinding and browser requests.
func (p *Proxy) checkHostOrigin(r *http.Request) error {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || port != p.port || !HostAllowed(host, p.cfg.AllowedHosts) {
		return errors.New("bad Host header")
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Scheme != "http" || u.Port() != p.port || !HostAllowed(u.Hostname(), p.cfg.AllowedHosts) {
			return errors.New("origin not allowed")
		}
	}
	return nil
}

func (p *Proxy) checkToken(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	const pre = "Bearer "
	if len(h) <= len(pre) || !strings.EqualFold(h[:len(pre)], pre) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(h[len(pre):]), []byte(p.cfg.Token)) == 1
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := jsonrpc.Marshal(jsonrpc.NewError(nil, jsonrpc.CodeInvalidRequest, "Gunter: "+msg))
	_, _ = w.Write(b)
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := p.checkHostOrigin(r); err != nil {
		httpError(w, http.StatusForbidden, err.Error())
		return
	}
	if !p.checkToken(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="gunter"`)
		httpError(w, http.StatusUnauthorized, "missing or invalid token")
		return
	}
	if r.URL.Path != p.cfg.Path {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		if !safeHeaderValue(sid) {
			httpError(w, http.StatusBadRequest, "invalid session id")
			return
		}
		p.session.Store(sid)
	}
	if pv := r.Header.Get("MCP-Protocol-Version"); pv != "" && safeHeaderValue(pv) {
		p.proto.Store(pv)
	}
	switch r.Method {
	case http.MethodPost:
		p.post(w, r)
	case http.MethodGet:
		p.get(w, r)
	case http.MethodDelete:
		p.del(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// upstreamRequest builds a request to the upstream server from scratch:
// only safe MCP headers are copied from the client; the client's
// Authorization (Gunter's own token) is never forwarded.
func (p *Proxy) upstreamRequest(ctx context.Context, method string, body []byte, from *http.Request) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.upstream.String(), rd)
	if err != nil {
		return nil, err
	}
	for k, vs := range p.cfg.UpstreamHeaders {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	sid, _ := p.session.Load().(string)
	pv, _ := p.proto.Load().(string)
	if from != nil {
		sid = from.Header.Get("Mcp-Session-Id")
		pv = from.Header.Get("MCP-Protocol-Version")
		if v := from.Header.Get("Last-Event-ID"); safeHeaderValue(v) {
			req.Header.Set("Last-Event-ID", v)
		}
	}
	if safeHeaderValue(sid) {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if safeHeaderValue(pv) {
		req.Header.Set("MCP-Protocol-Version", pv)
	}
	return req, nil
}

func (p *Proxy) do(req *http.Request) (*http.Response, error) {
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, fmt.Errorf("upstream answered with a redirect (%d); Gunter does not follow redirects", resp.StatusCode)
	}
	return resp, nil
}

func copySession(w http.ResponseWriter, resp *http.Response) {
	if sid := resp.Header.Get("Mcp-Session-Id"); safeHeaderValue(sid) {
		w.Header().Set("Mcp-Session-Id", sid)
	}
}

func writeJSON(w http.ResponseWriter, m *jsonrpc.Message) {
	b, err := jsonrpc.Marshal(m)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "encode")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (p *Proxy) post(w http.ResponseWriter, r *http.Request) {
	max := p.eng.MaxMessageBytes()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		httpError(w, http.StatusRequestEntityTooLarge, "message too large")
		return
	}
	m, err := jsonrpc.Parse(body)
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch m.Kind() {
	case jsonrpc.KindNotification, jsonrpc.KindResponse:
		var out *jsonrpc.Message
		if m.Kind() == jsonrpc.KindNotification {
			out = p.eng.ClientNotification(m)
		} else {
			out = p.eng.ClientResponse(m)
		}
		if out == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		b, _ := jsonrpc.Marshal(out)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		req, err := p.upstreamRequest(ctx, http.MethodPost, b, r)
		if err != nil {
			httpError(w, http.StatusBadGateway, "upstream request")
			return
		}
		resp, err := p.do(req)
		if err != nil {
			p.logf("upstream: %v", err)
			httpError(w, http.StatusBadGateway, "upstream unavailable")
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, max))
		resp.Body.Close()
		copySession(w, resp)
		if resp.StatusCode >= 400 {
			w.WriteHeader(resp.StatusCode)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	out := p.eng.ClientRequest(r.Context(), m)
	if out.Reply != nil {
		writeJSON(w, out.Reply)
		return
	}
	fb, err := jsonrpc.Marshal(out.Forward)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "encode")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), p.eng.RequestTimeout())
	defer cancel()
	req, err := p.upstreamRequest(ctx, http.MethodPost, fb, r)
	if err != nil {
		httpError(w, http.StatusBadGateway, "upstream request")
		return
	}
	resp, err := p.do(req)
	if err != nil {
		p.logf("upstream: %v", err)
		writeJSON(w, jsonrpc.NewError(m.ID, jsonrpc.CodeInternalError, "Gunter: upstream unavailable"))
		return
	}
	defer resp.Body.Close()
	copySession(w, resp)
	if resp.StatusCode >= 400 {
		// Pass the status (404 means the session expired) but not the
		// upstream body, which is untrusted.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		b, _ := jsonrpc.Marshal(jsonrpc.NewError(m.ID, jsonrpc.CodeInternalError, "Gunter: upstream returned HTTP "+strconv.Itoa(resp.StatusCode)))
		_, _ = w.Write(b)
		return
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch ct {
	case "application/json":
		b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err != nil || int64(len(b)) > max {
			writeJSON(w, jsonrpc.NewError(m.ID, jsonrpc.CodeInternalError, "Gunter: upstream response too large or unreadable"))
			return
		}
		rm, err := jsonrpc.Parse(b)
		if err != nil || rm.Kind() != jsonrpc.KindResponse || rm.IDKey() != m.IDKey() {
			writeJSON(w, jsonrpc.NewError(m.ID, jsonrpc.CodeInternalError, "Gunter: invalid upstream response"))
			return
		}
		writeJSON(w, p.eng.ServerResponse(ctx, out.Pending, rm))
	case "text/event-stream":
		p.relayStream(ctx, w, resp.Body, m, out.Pending, nil)
	default:
		writeJSON(w, jsonrpc.NewError(m.ID, jsonrpc.CodeInternalError, "Gunter: unsupported upstream content type"))
	}
}

// relayStream copies an upstream SSE stream to the client, passing every
// message through the engine. For POST streams, req/pend identify the
// request whose response ends the stream. inject, if set, carries
// Gunter-originated notifications for GET streams.
func (p *Proxy) relayStream(ctx context.Context, w http.ResponseWriter, body io.Reader, req *jsonrpc.Message, pend *engine.Pending, inject chan *jsonrpc.Message) {
	fl, ok := w.(http.Flusher)
	if !ok {
		httpError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	var wmu sync.Mutex
	send := func(m *jsonrpc.Message, id string) {
		b, err := jsonrpc.Marshal(m)
		if err != nil {
			return
		}
		wmu.Lock()
		defer wmu.Unlock()
		if id != "" {
			fmt.Fprintf(w, "id: %s\n", id)
		}
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
		fl.Flush()
	}
	if inject != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case m := <-inject:
					send(m, "")
				}
			}
		}()
	}
	br := bufio.NewReaderSize(body, 64<<10)
	max := p.eng.MaxMessageBytes()
	for {
		ev, err := readEvent(br, max+4096)
		if err != nil {
			if errors.Is(err, errEventTooLarge) {
				p.logf("upstream event over the size limit; closing stream")
			}
			if req != nil {
				send(jsonrpc.NewError(req.ID, jsonrpc.CodeInternalError, "Gunter: upstream stream ended without a response"), "")
			}
			return
		}
		if ev.Event != "" && ev.Event != "message" {
			continue
		}
		m, err := jsonrpc.Parse([]byte(ev.Data))
		if err != nil {
			p.logf("dropped invalid upstream event: %v", err)
			continue
		}
		switch m.Kind() {
		case jsonrpc.KindResponse:
			if req == nil || m.IDKey() != req.IDKey() {
				p.logf("dropped unexpected response on stream")
				continue
			}
			send(p.eng.ServerResponse(ctx, pend, m), ev.ID)
			return
		case jsonrpc.KindRequest:
			toClient, toServer := p.eng.ServerRequest(ctx, m)
			if toServer != nil {
				go p.postToUpstream(toServer)
			}
			if toClient != nil {
				send(toClient, ev.ID)
			}
		case jsonrpc.KindNotification:
			if out := p.eng.ServerNotification(ctx, m); out != nil {
				send(out, ev.ID)
			}
		}
	}
}

// postToUpstream sends Gunter's own answer to a server-initiated request.
func (p *Proxy) postToUpstream(m *jsonrpc.Message) {
	b, err := jsonrpc.Marshal(m)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := p.upstreamRequest(ctx, http.MethodPost, b, nil)
	if err != nil {
		return
	}
	resp, err := p.do(req)
	if err != nil {
		p.logf("upstream: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
}

func (p *Proxy) get(w http.ResponseWriter, r *http.Request) {
	if k, why := p.eng.Killed(); k {
		httpError(w, http.StatusForbidden, why)
		return
	}
	req, err := p.upstreamRequest(r.Context(), http.MethodGet, nil, r)
	if err != nil {
		httpError(w, http.StatusBadGateway, "upstream request")
		return
	}
	resp, err := p.do(req)
	if err != nil {
		p.logf("upstream: %v", err)
		httpError(w, http.StatusBadGateway, "upstream unavailable")
		return
	}
	defer resp.Body.Close()
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || ct != "text/event-stream" {
		w.WriteHeader(resp.StatusCode)
		return
	}
	copySession(w, resp)
	ch := make(chan *jsonrpc.Message, 16)
	p.mu.Lock()
	p.streams[ch] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.streams, ch)
		p.mu.Unlock()
	}()
	p.relayStream(r.Context(), w, resp.Body, nil, nil, ch)
}

func (p *Proxy) del(w http.ResponseWriter, r *http.Request) {
	req, err := p.upstreamRequest(r.Context(), http.MethodDelete, nil, r)
	if err != nil {
		httpError(w, http.StatusBadGateway, "upstream request")
		return
	}
	resp, err := p.do(req)
	if err != nil {
		httpError(w, http.StatusBadGateway, "upstream unavailable")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}

// broadcast sends a Gunter-originated notification on open GET streams.
func (p *Proxy) broadcast(m *jsonrpc.Message) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for ch := range p.streams {
		select {
		case ch <- m:
		default:
		}
	}
}

// Call implements engine.Upstream.
func (p *Proxy) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id, _ := json.Marshal(fmt.Sprintf("gunter-internal-%d", p.seq.Add(1)))
	m, err := jsonrpc.NewRequest(id, method, params)
	if err != nil {
		return nil, err
	}
	b, err := jsonrpc.Marshal(m)
	if err != nil {
		return nil, err
	}
	req, err := p.upstreamRequest(ctx, http.MethodPost, b, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream HTTP %d", resp.StatusCode)
	}
	max := p.eng.MaxMessageBytes()
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var rm *jsonrpc.Message
	switch ct {
	case "application/json":
		b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err != nil || int64(len(b)) > max {
			return nil, errors.New("upstream response too large")
		}
		rm, err = jsonrpc.Parse(b)
		if err != nil {
			return nil, err
		}
	case "text/event-stream":
		br := bufio.NewReader(resp.Body)
		for rm == nil {
			ev, err := readEvent(br, max+4096)
			if err != nil {
				return nil, err
			}
			x, err := jsonrpc.Parse([]byte(ev.Data))
			if err == nil && x.Kind() == jsonrpc.KindResponse && x.IDKey() == jsonrpc.IDKey(id) {
				rm = x
			}
		}
	default:
		return nil, errors.New("unsupported upstream content type")
	}
	if rm.IDKey() != jsonrpc.IDKey(id) {
		return nil, errors.New("mismatched upstream response")
	}
	if rm.Error != nil {
		return nil, fmt.Errorf("server error %d", rm.Error.Code)
	}
	return rm.Result, nil
}
