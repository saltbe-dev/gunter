package engine

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/intel"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// intelIndex returns the verified local Gunter Intel list, or nil. A copy
// that fails verification is not used and raises one alert.
func (e *Engine) intelIndex() *intel.Index {
	if e.cfg.Intel == nil {
		return nil
	}
	ix, err := e.cfg.Intel.Index()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	e.mu.Lock()
	changed := msg != e.intelErr
	e.intelErr = msg
	e.mu.Unlock()
	if err != nil {
		if changed {
			e.alert("ALERT Gunter Intel copy rejected, threat list not used: %v", err)
		}
		return nil
	}
	return ix
}

func (e *Engine) identity() intel.Identity {
	e.mu.Lock()
	defer e.mu.Unlock()
	id := e.cfg.Identity
	id.Name, id.Version = e.serverName, e.serverVersion
	return id
}

func intelReason(hits []intel.Entry) string {
	var parts []string
	for _, h := range hits {
		parts = append(parts, fmt.Sprintf("%s (%s): %s", h.ID, h.Severity, termsafe.Clean(h.Description, 160)))
	}
	return "listed in Gunter Intel: " + strings.Join(parts, "; ")
}

func blocking(hits []intel.Entry) []intel.Entry {
	var out []intel.Entry
	for _, h := range hits {
		if h.Blocks() {
			out = append(out, h)
		}
	}
	return out
}

// serverListed reports whether this server is a known threat (critical or
// high entries block; lower ones are only logged).
func (e *Engine) serverListed() (bool, string) {
	hits := blocking(e.intelIndex().MatchServer(e.identity()))
	if len(hits) == 0 {
		return false, ""
	}
	return true, "MCP server " + intelReason(hits)
}

// noteServerInfo records serverInfo from the initialize result.
func (e *Engine) noteServerInfo(res json.RawMessage) {
	var r struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if json.Unmarshal(res, &r) != nil {
		return
	}
	e.mu.Lock()
	e.serverName, e.serverVersion = r.ServerInfo.Name, r.ServerInfo.Version
	e.mu.Unlock()
}

func toolTexts(t *detect.Tool) []string {
	out := []string{t.Name, t.Title, t.Description}
	for _, raw := range []json.RawMessage{t.InputSchema, t.OutputSchema, t.Annotations} {
		if len(raw) > 0 {
			out = append(out, string(raw))
		}
	}
	return out
}

// toolIntel returns findings for a tool definition listed in Gunter Intel
// (by hash or pattern), and whether it must be blocked.
func (e *Engine) toolIntel(ix *intel.Index, t *detect.Tool, hash string) ([]detect.Finding, bool) {
	hits := ix.MatchTool(hash, toolTexts(t))
	if len(hits) == 0 {
		return nil, false
	}
	var fs []detect.Finding
	block := false
	for _, h := range hits {
		sev := detect.Medium
		if h.Blocks() {
			sev, block = detect.High, true
		}
		fs = append(fs, detect.Finding{Rule: "intel-listed", Severity: sev, Where: "definition",
			Detail: termsafe.Clean(h.ID+" "+h.Type+": "+h.Description, 200)})
	}
	return fs, block
}
