// Package stdio runs Gunter in front of an MCP server that speaks
// newline-delimited JSON-RPC over stdin/stdout: Gunter starts the server
// command itself and sits between it and the client.
package stdio

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saltbe-dev/gunter/internal/engine"
	"github.com/saltbe-dev/gunter/internal/jsonrpc"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// lineWriter writes one message per line, serialised.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) send(m *jsonrpc.Message) error {
	b, err := jsonrpc.Marshal(m)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b = append(b, '\n')
	_, err = l.w.Write(b)
	return err
}

// readLine reads one line of at most max bytes. Longer lines are consumed
// and reported with tooLong=true.
func readLine(r *bufio.Reader, max int64) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return buf, tooLong, nil
			}
			return nil, false, err
		}
		if !tooLong {
			if int64(len(buf)+len(chunk)) > max {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if !isPrefix {
			return buf, tooLong, nil
		}
	}
}

type pendingReq struct {
	p        *engine.Pending
	id       json.RawMessage
	deadline time.Time
}

// Proxy connects a client stream to a server stream through the engine.
type Proxy struct {
	eng    *engine.Engine
	client *lineWriter
	server *lineWriter
	errw   io.Writer

	mu       sync.Mutex
	pending  map[string]*pendingReq
	waiting  map[string]context.CancelFunc // client requests waiting on approval
	internal map[string]chan *jsonrpc.Message
	prefix   string
	seq      atomic.Int64
}

// NewProxy builds a proxy. clientOut receives messages for the client,
// serverIn receives messages for the server.
func NewProxy(eng *engine.Engine, clientOut, serverIn, errw io.Writer) *Proxy {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	p := &Proxy{
		eng: eng, client: &lineWriter{w: clientOut}, server: &lineWriter{w: serverIn}, errw: errw,
		pending: map[string]*pendingReq{}, waiting: map[string]context.CancelFunc{},
		internal: map[string]chan *jsonrpc.Message{}, prefix: "gunter-" + hex.EncodeToString(b) + "-",
	}
	eng.SetUpstream(p)
	eng.SetNotifier(func(m *jsonrpc.Message) { _ = p.client.send(m) })
	return p
}

func (p *Proxy) warn(format string, args ...any) {
	fmt.Fprintf(p.errw, "gunter: %s\n", termsafe.Clean(fmt.Sprintf(format, args...), 400))
}

// Call implements engine.Upstream: a Gunter-originated request to the server.
func (p *Proxy) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := fmt.Sprintf("%s%d", p.prefix, p.seq.Add(1))
	rawID, _ := json.Marshal(id)
	req, err := jsonrpc.NewRequest(rawID, method, params)
	if err != nil {
		return nil, err
	}
	ch := make(chan *jsonrpc.Message, 1)
	key := jsonrpc.IDKey(rawID)
	p.mu.Lock()
	p.internal[key] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.internal, key)
		p.mu.Unlock()
	}()
	if err := p.server.send(req); err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, fmt.Errorf("server error %d: %s", m.Error.Code, termsafe.Clean(m.Error.Message, 200))
		}
		return m.Result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ClientLoop reads client messages until EOF.
func (p *Proxy) ClientLoop(ctx context.Context, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	// On EOF, stop waiting for approvals (they become denials) first.
	defer wg.Wait()
	defer cancel()
	for {
		line, tooLong, err := readLine(br, p.eng.MaxMessageBytes())
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if tooLong {
			p.warn("dropped client message over the size limit")
			_ = p.client.send(jsonrpc.NewError(nil, jsonrpc.CodeInvalidRequest, "Gunter: message too large"))
			continue
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		m, err := jsonrpc.Parse(line)
		if err != nil {
			code := jsonrpc.CodeParseError
			if errors.Is(err, jsonrpc.ErrBatch) {
				code = jsonrpc.CodeInvalidRequest
			}
			_ = p.client.send(jsonrpc.NewError(nil, code, "Gunter: "+err.Error()))
			continue
		}
		switch m.Kind() {
		case jsonrpc.KindRequest:
			if strings.HasPrefix(jsonrpc.IDKey(m.ID), "s:"+p.prefix) {
				_ = p.client.send(jsonrpc.NewError(m.ID, jsonrpc.CodeInvalidRequest, "Gunter: reserved request id"))
				continue
			}
			if m.Method == "initialize" {
				p.handleClientRequest(ctx, m)
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.handleClientRequest(ctx, m)
			}()
		case jsonrpc.KindNotification:
			if m.Method == "notifications/cancelled" {
				p.cancelWaiting(m.Params)
			}
			if out := p.eng.ClientNotification(m); out != nil {
				_ = p.server.send(out)
			}
		case jsonrpc.KindResponse:
			if out := p.eng.ClientResponse(m); out != nil {
				_ = p.server.send(out)
			}
		}
	}
}

func (p *Proxy) cancelWaiting(params json.RawMessage) {
	var c struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &c) != nil {
		return
	}
	p.mu.Lock()
	cancel := p.waiting[jsonrpc.IDKey(c.RequestID)]
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (p *Proxy) handleClientRequest(ctx context.Context, m *jsonrpc.Message) {
	key := m.IDKey()
	rctx, cancel := context.WithCancel(ctx)
	p.mu.Lock()
	p.waiting[key] = cancel
	p.mu.Unlock()
	out := p.eng.ClientRequest(rctx, m)
	p.mu.Lock()
	delete(p.waiting, key)
	p.mu.Unlock()
	cancel()
	if out.Reply != nil {
		_ = p.client.send(out.Reply)
		return
	}
	p.mu.Lock()
	p.pending[key] = &pendingReq{p: out.Pending, id: m.ID, deadline: time.Now().Add(p.eng.RequestTimeout())}
	p.mu.Unlock()
	if err := p.server.send(out.Forward); err != nil {
		p.mu.Lock()
		delete(p.pending, key)
		p.mu.Unlock()
		_ = p.client.send(jsonrpc.NewError(m.ID, jsonrpc.CodeInternalError, "Gunter: server unavailable"))
	}
}

// ServerLoop reads server messages until EOF.
func (p *Proxy) ServerLoop(ctx context.Context, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, tooLong, err := readLine(br, p.eng.MaxMessageBytes())
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if tooLong {
			p.warn("dropped server message over the size limit")
			continue
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		m, err := jsonrpc.Parse(line)
		if err != nil {
			p.warn("dropped invalid server message: %v", err)
			continue
		}
		switch m.Kind() {
		case jsonrpc.KindResponse:
			key := m.IDKey()
			p.mu.Lock()
			ch, internal := p.internal[key]
			pr := p.pending[key]
			delete(p.pending, key)
			p.mu.Unlock()
			if internal {
				select {
				case ch <- m:
				default:
				}
				continue
			}
			if pr == nil {
				p.warn("dropped response to unknown request")
				continue
			}
			if out := p.eng.ServerResponse(ctx, pr.p, m); out != nil {
				_ = p.client.send(out)
			}
		case jsonrpc.KindRequest:
			go func() {
				toClient, toServer := p.eng.ServerRequest(ctx, m)
				if toServer != nil {
					_ = p.server.send(toServer)
				}
				if toClient != nil {
					_ = p.client.send(toClient)
				}
			}()
		case jsonrpc.KindNotification:
			if out := p.eng.ServerNotification(ctx, m); out != nil {
				_ = p.client.send(out)
			}
		}
	}
}

// Reap answers forwarded requests that exceeded the request timeout.
func (p *Proxy) Reap(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			var expired []*pendingReq
			p.mu.Lock()
			for k, pr := range p.pending {
				if now.After(pr.deadline) {
					expired = append(expired, pr)
					delete(p.pending, k)
				}
			}
			p.mu.Unlock()
			for _, pr := range expired {
				_ = p.client.send(jsonrpc.NewError(pr.id, jsonrpc.CodeInternalError, "Gunter: the server did not answer in time"))
			}
		}
	}
}

// FailPending answers every outstanding request (used when the server exits).
func (p *Proxy) FailPending(reason string) {
	p.mu.Lock()
	prs := make([]*pendingReq, 0, len(p.pending))
	for k, pr := range p.pending {
		prs = append(prs, pr)
		delete(p.pending, k)
	}
	p.mu.Unlock()
	for _, pr := range prs {
		_ = p.client.send(jsonrpc.NewError(pr.id, jsonrpc.CodeInternalError, "Gunter: "+reason))
	}
}

// Run starts the server command and proxies between stdin/stdout and it.
// It returns the server's exit code.
func Run(ctx context.Context, eng *engine.Engine, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(argv) == 0 {
		return 2, errors.New("no server command given")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = os.Environ()
	srvIn, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	srvOut, err := cmd.StdoutPipe()
	if err != nil {
		return 1, err
	}
	srvErr, err := cmd.StderrPipe()
	if err != nil {
		return 1, err
	}
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start server: %w", err)
	}
	p := NewProxy(eng, stdout, srvIn, stderr)
	go p.Reap(ctx)
	go eng.Watch(ctx)
	go copySanitized(stderr, srvErr)

	clientDone := make(chan struct{})
	go func() {
		_ = p.ClientLoop(ctx, stdin)
		_ = srvIn.Close()
		close(clientDone)
	}()
	_ = p.ServerLoop(ctx, srvOut)
	p.FailPending("the server exited")
	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-waitErr:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		werr = <-waitErr
	}
	cancel()
	code := 0
	if werr != nil {
		var ee *exec.ExitError
		if errors.As(werr, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	return code, nil
}

// copySanitized copies the server's stderr line by line with escape
// sequences and control characters neutralised.
func copySanitized(w io.Writer, r io.Reader) {
	br := bufio.NewReaderSize(r, 16<<10)
	for {
		line, _, err := readLine(br, 16<<10)
		if err != nil {
			return
		}
		fmt.Fprintf(w, "%s\n", termsafe.Clean(string(line), 4000))
	}
}
