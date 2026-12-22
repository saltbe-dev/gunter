package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to Gunter's admin API.
type Client struct {
	// BaseURL is Gunter's listener, for example "http://gunter:8930".
	BaseURL string
	// AdminToken is the content of $GUNTER_HOME/admin-token.
	AdminToken string
	// HTTP is optional; it must not follow redirects.
	HTTP *http.Client
}

// ErrUnavailable wraps every failure to reach Gunter or to get a valid
// answer. Callers treat it as "Gunter is down".
var ErrUnavailable = errors.New("gunter unavailable")

// APIError is an error answer from Gunter.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("gunter: %d %s", e.Status, e.Message) }

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.AdminToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%w: bad answer: %v", ErrUnavailable, err)
	}
	return nil
}

// Health checks that Gunter is up and its policy is readable.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var h Health
	err := c.do(ctx, http.MethodGet, "/v1/health", nil, &h)
	if err == nil && !h.OK {
		err = fmt.Errorf("%w: not ok", ErrUnavailable)
	}
	return h, err
}

// Status returns what the Gunter tab shows.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	return s, c.do(ctx, http.MethodGet, "/v1/status", nil, &s)
}

// Approvals lists pending approvals. With wait > 0 Gunter holds the request
// until there is at least one or wait passes (long poll, at most 60 s).
func (c *Client) Approvals(ctx context.Context, wait time.Duration) ([]Approval, error) {
	var out []Approval
	return out, c.do(ctx, http.MethodGet, "/v1/approvals?wait="+strconv.Itoa(int(wait/time.Second))+"s", nil, &out)
}

// Decide answers one approval.
func (c *Client) Decide(ctx context.Context, id string, d Decision) error {
	return c.do(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(id), d, nil)
}

// Tools lists tool definitions, for one server or all ("").
func (c *Client) Tools(ctx context.Context, server string) ([]Tool, error) {
	var out []Tool
	p := "/v1/tools"
	if server != "" {
		p += "?server=" + url.QueryEscape(server)
	}
	return out, c.do(ctx, http.MethodGet, p, nil, &out)
}

// ReviewTool approves (or rejects) the definition with the given hash.
func (c *Client) ReviewTool(ctx context.Context, server, tool string, approve bool, r ToolReview) error {
	action := "reject"
	if approve {
		action = "approve"
	}
	return c.do(ctx, http.MethodPost, "/v1/tools/"+url.PathEscape(server)+"/"+url.PathEscape(tool)+"/"+action, r, nil)
}

// Kill turns a kill switch on (Server "" = global).
func (c *Client) Kill(ctx context.Context, k KillRequest) error {
	return c.do(ctx, http.MethodPost, "/v1/kill", k, nil)
}

// Unkill turns a kill switch off.
func (c *Client) Unkill(ctx context.Context, k KillRequest) error {
	return c.do(ctx, http.MethodPost, "/v1/unkill", k, nil)
}

// Log returns the last n log entries (metadata only).
func (c *Client) Log(ctx context.Context, n int) ([]LogEntry, error) {
	var out []LogEntry
	return out, c.do(ctx, http.MethodGet, "/v1/log?n="+strconv.Itoa(n), nil, &out)
}

// Requests lists what Gunter asks Brine to do (long poll like Approvals).
func (c *Client) Requests(ctx context.Context, wait time.Duration) ([]Request, error) {
	var out []Request
	return out, c.do(ctx, http.MethodGet, "/v1/requests?wait="+strconv.Itoa(int(wait/time.Second))+"s", nil, &out)
}

// Answer completes a request.
func (c *Client) Answer(ctx context.Context, id string, r RequestResult) error {
	return c.do(ctx, http.MethodPost, "/v1/requests/"+url.PathEscape(id), r, nil)
}

// Texts returns the UI texts of the Gunter tab in lang (en, pt-BR, es, fr).
func (c *Client) Texts(ctx context.Context, lang string) (map[string]string, error) {
	var out map[string]string
	return out, c.do(ctx, http.MethodGet, "/v1/texts?lang="+url.QueryEscape(lang), nil, &out)
}

// Knowledge returns a knowledge pack (Markdown) to load into a CLI session.
func (c *Client) Knowledge(ctx context.Context, name string) (string, error) {
	return c.text(ctx, "/v1/knowledge/"+url.PathEscape(name))
}

// Audit runs the static audit of a project mounted in Gunter's container
// under one of its project_roots, and returns the report (JSON).
func (c *Client) Audit(ctx context.Context, path string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/audit?path="+url.QueryEscape(path), nil, &out)
}

// AuditPrompt returns what to load into the CLI session for the review.
func (c *Client) AuditPrompt(ctx context.Context, path string) (string, error) {
	return c.text(ctx, "/v1/audit/prompt?path="+url.QueryEscape(path))
}

// AuditImport sends the session's review (gunter-review/1).
func (c *Client) AuditImport(ctx context.Context, path string, review json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/audit/import?path="+url.QueryEscape(path), review, &out)
}

func (c *Client) text(ctx context.Context, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+path, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.AdminToken)
	resp, err := c.http().Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return "", &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	return string(b), nil
}

// VendorNew starts a vendor due diligence (Phase 6).
func (c *Client) VendorNew(ctx context.Context, name, domain string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/vendors", map[string]string{"name": name, "domain": domain}, &out)
}

// Vendors lists the assessments with their summaries.
func (c *Client) Vendors(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodGet, "/v1/vendors", nil, &out)
}

// VendorPrompt is the knowledge pack and the open items, for the CLI session.
func (c *Client) VendorPrompt(ctx context.Context, id string) (string, error) {
	return c.text(ctx, "/v1/vendors/"+url.PathEscape(id)+"/prompt")
}

// VendorImport sends what the session found (gunter-vendor/1).
func (c *Client) VendorImport(ctx context.Context, id string, items json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/vendors/"+url.PathEscape(id)+"/import", items, &out)
}

// VendorReport is the Markdown report.
func (c *Client) VendorReport(ctx context.Context, id string) (string, error) {
	return c.text(ctx, "/v1/vendors/"+url.PathEscape(id)+"/report")
}

// FixMode sets a project to "find" or "fix" (find + open fix sessions).
func (c *Client) FixMode(ctx context.Context, path, mode string) error {
	return c.do(ctx, http.MethodPost, "/v1/fix/mode?path="+url.QueryEscape(path), map[string]string{"mode": mode}, nil)
}

// FixStart opens a fix job for one finding. plan is needed for findings of
// dynamic tests.
func (c *Client) FixStart(ctx context.Context, path, finding string, plan json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	body := map[string]any{"finding": finding}
	if len(plan) > 0 {
		body["plan"] = plan
	}
	return out, c.do(ctx, http.MethodPost, "/v1/fix?path="+url.QueryEscape(path), body, &out)
}

// FixJobs lists fix jobs (path "" = all projects).
func (c *Client) FixJobs(ctx context.Context, path string) (json.RawMessage, error) {
	var out json.RawMessage
	q := ""
	if path != "" {
		q = "?path=" + url.QueryEscape(path)
	}
	return out, c.do(ctx, http.MethodGet, "/v1/fix"+q, nil, &out)
}

// FixDone tells Gunter the session finished: Gunter re-tests. Re-tests of
// dynamic and pentest findings can take minutes: give the client a longer
// HTTP timeout.
func (c *Client) FixDone(ctx context.Context, job string, d FixDoneRequest) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/fix/"+url.PathEscape(job)+"/done", d, &out)
}

// FixApprove records the user's approval of a re-tested fix. Call it only
// after the user said yes; Brine then merges or opens the PR.
func (c *Client) FixApprove(ctx context.Context, job, by string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/fix/"+url.PathEscape(job)+"/approve", map[string]string{"by": by}, &out)
}

// FixCancel stops a job and removes its worktree and branch.
func (c *Client) FixCancel(ctx context.Context, job, by string) error {
	return c.do(ctx, http.MethodPost, "/v1/fix/"+url.PathEscape(job)+"/cancel", map[string]string{"by": by}, nil)
}

// Pentest runs a pentest plugin (Phase 6.6) against an authorized target
// and records its findings in the project at path (optional). It blocks
// until Brine has answered the pentest_run request, so Brine's requests
// loop must run on its own goroutine.
func (c *Client) Pentest(ctx context.Context, path string, body map[string]any) (json.RawMessage, error) {
	var out json.RawMessage
	q := ""
	if path != "" {
		q = "?path=" + url.QueryEscape(path)
	}
	return out, c.do(ctx, http.MethodPost, "/v1/pentest"+q, body, &out)
}

// CloudStatus is GET /v1/cloud (Phase 7, optional connector).
func (c *Client) CloudStatus(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodGet, "/v1/cloud", nil, &out)
}

// CloudLogin stores the Saltbe account key after the user signed in.
func (c *Client) CloudLogin(ctx context.Context, key string) error {
	return c.do(ctx, http.MethodPost, "/v1/cloud/key", map[string]string{"key": key}, nil)
}

// CloudLogout removes the key.
func (c *Client) CloudLogout(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/v1/cloud/key", nil, nil)
}

// CloudPayload returns exactly what an upload sends (findings and metrics).
func (c *Client) CloudPayload(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodGet, "/v1/cloud/payload", nil, &out)
}

// CloudSync syncs now.
func (c *Client) CloudSync(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodPost, "/v1/cloud/sync", nil, &out)
}
