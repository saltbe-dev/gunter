package serve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saltbe-dev/gunter/internal/engine"
	"github.com/saltbe-dev/gunter/internal/jsonrpc"
	"github.com/saltbe-dev/gunter/internal/stdio"
)

// stdioEndpoint exposes a stdio MCP server as a streamable-HTTP endpoint.
// Each MCP session (each initialize) gets its own server process and its
// own engine, so sessions never share request ids or state.
type stdioEndpoint struct {
	name        string
	argv        []string
	newEngine   func() (*engine.Engine, error)
	errw        io.Writer
	maxSessions int
	idle        time.Duration

	mu       sync.Mutex
	sessions map[string]*stdioSession
}

type stdioSession struct {
	in      *io.PipeWriter
	maxBody int64
	timeout time.Duration
	done    chan struct{}
	last    atomic.Int64
	busy    atomic.Int32

	mu      sync.Mutex
	waiters map[string]chan []byte
	events  chan []byte
}

func newStdioEndpoint(name string, argv []string, newEngine func() (*engine.Engine, error), errw io.Writer) *stdioEndpoint {
	return &stdioEndpoint{name: name, argv: argv, newEngine: newEngine, errw: errw,
		maxSessions: 16, idle: 30 * time.Minute, sessions: map[string]*stdioSession{}}
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (ep *stdioEndpoint) start(ctx context.Context) (string, *stdioSession, error) {
	if !ep.makeRoom() {
		return "", nil, fmt.Errorf("too many sessions for %s", ep.name)
	}
	eng, err := ep.newEngine()
	if err != nil {
		return "", nil, err
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &stdioSession{in: inW, maxBody: eng.MaxMessageBytes(), timeout: 15 * time.Minute,
		done: make(chan struct{}), waiters: map[string]chan []byte{}, events: make(chan []byte, 64)}
	s.last.Store(time.Now().UnixNano())
	id := randomID()
	go func() {
		_, err := stdio.Run(ctx, eng, ep.argv, inR, outW, ep.errw)
		if err != nil {
			fmt.Fprintf(ep.errw, "gunter: %s: %v\n", ep.name, err)
		}
		outW.Close()
		inR.Close()
	}()
	go func() {
		s.readLoop(outR)
		close(s.done)
		ep.mu.Lock()
		delete(ep.sessions, id)
		ep.mu.Unlock()
	}()
	ep.mu.Lock()
	ep.sessions[id] = s
	ep.mu.Unlock()
	return id, s, nil
}

// spareAfter is how long a session must be idle before a new one may take
// its place.
const spareAfter = time.Minute

// makeRoom reports whether one more session fits. CLIs often die without
// ending their session, so when the endpoint is full the one idle for
// longest is closed; its client, if any, gets 404 and initialises again.
func (ep *stdioEndpoint) makeRoom() bool {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if len(ep.sessions) < ep.maxSessions {
		return true
	}
	oldest, last := "", time.Now().Add(-spareAfter).UnixNano()
	for id, s := range ep.sessions {
		if at := s.last.Load(); s.busy.Load() == 0 && at < last {
			oldest, last = id, at
		}
	}
	if oldest == "" {
		return false
	}
	ep.sessions[oldest].close()
	delete(ep.sessions, oldest)
	return true
}

func (s *stdioSession) readLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			s.dispatch(bytes.TrimSpace(line))
		}
		if err != nil {
			return
		}
	}
}

func (s *stdioSession) dispatch(line []byte) {
	m, err := jsonrpc.Parse(line)
	if err != nil {
		return
	}
	if m.Kind() == jsonrpc.KindResponse {
		s.mu.Lock()
		ch := s.waiters[m.IDKey()]
		delete(s.waiters, m.IDKey())
		s.mu.Unlock()
		if ch != nil {
			ch <- line
			return
		}
	}
	cp := append([]byte(nil), line...)
	select {
	case s.events <- cp:
	default: // nobody is listening on the GET stream: drop
	}
}

func (s *stdioSession) close() { _ = s.in.Close() }

// reap closes idle sessions until ctx ends.
func (ep *stdioEndpoint) reap(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			ep.mu.Lock()
			for _, s := range ep.sessions {
				s.close()
			}
			ep.mu.Unlock()
			return
		case <-t.C:
		}
		cut := time.Now().Add(-ep.idle).UnixNano()
		ep.mu.Lock()
		for _, s := range ep.sessions {
			if s.busy.Load() == 0 && s.last.Load() < cut {
				s.close()
			}
		}
		ep.mu.Unlock()
	}
}

func (ep *stdioEndpoint) session(r *http.Request) *stdioSession {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	return ep.sessions[r.Header.Get("Mcp-Session-Id")]
}

func (ep *stdioEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		ep.post(w, r)
	case http.MethodGet:
		ep.get(w, r)
	case http.MethodDelete:
		if s := ep.session(r); s != nil {
			s.close()
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		rpcError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (ep *stdioEndpoint) post(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20+1))
	if err != nil || len(body) > 4<<20 {
		rpcError(w, http.StatusRequestEntityTooLarge, "message too large")
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		rpcError(w, http.StatusBadRequest, "batches are not supported")
		return
	}
	m, err := jsonrpc.Parse(body)
	if err != nil {
		rpcError(w, http.StatusBadRequest, "invalid JSON-RPC message")
		return
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, body); err != nil {
		rpcError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	s := ep.session(r)
	sid := r.Header.Get("Mcp-Session-Id")
	if s == nil {
		if sid != "" {
			rpcError(w, http.StatusNotFound, "unknown session")
			return
		}
		if m.Method != "initialize" {
			rpcError(w, http.StatusBadRequest, "missing Mcp-Session-Id")
			return
		}
		sid, s, err = ep.start(context.WithoutCancel(r.Context()))
		if err != nil {
			rpcError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}
	if int64(compact.Len()) > s.maxBody {
		rpcError(w, http.StatusRequestEntityTooLarge, "message too large")
		return
	}
	s.last.Store(time.Now().UnixNano())
	s.busy.Add(1)
	defer s.busy.Add(-1)
	w.Header().Set("Mcp-Session-Id", sid)
	var ch chan []byte
	if m.Kind() == jsonrpc.KindRequest {
		ch = make(chan []byte, 1)
		s.mu.Lock()
		if _, dup := s.waiters[m.IDKey()]; dup {
			s.mu.Unlock()
			rpcError(w, http.StatusBadRequest, "duplicate request id")
			return
		}
		s.waiters[m.IDKey()] = ch
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.waiters, m.IDKey())
			s.mu.Unlock()
		}()
	}
	if _, err := s.in.Write(append(compact.Bytes(), '\n')); err != nil {
		rpcError(w, http.StatusBadGateway, "server unavailable")
		return
	}
	if ch == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	t := time.NewTimer(s.timeout)
	defer t.Stop()
	select {
	case resp := <-ch:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	case <-s.done:
		rpcError(w, http.StatusBadGateway, "the server exited")
	case <-t.C:
		rpcError(w, http.StatusGatewayTimeout, "request timed out")
	case <-r.Context().Done():
	}
}

func (ep *stdioEndpoint) get(w http.ResponseWriter, r *http.Request) {
	s := ep.session(r)
	if s == nil {
		rpcError(w, http.StatusNotFound, "unknown session")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		rpcError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	s.busy.Add(1)
	defer s.busy.Add(-1)
	for {
		select {
		case ev := <-s.events:
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", ev)
			fl.Flush()
		case <-s.done:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func rpcError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := jsonrpc.Marshal(jsonrpc.NewError(nil, jsonrpc.CodeInvalidRequest, "Gunter: "+msg))
	_, _ = w.Write(b)
}
