package bridge

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Mode says whether Brine routes session MCP servers through Gunter.
type Mode int

const (
	// Off: Brine behaves as without Gunter. MCP servers are used unchanged.
	Off Mode = iota
	// On: every session MCP server goes through Gunter. If Gunter is down,
	// those MCP servers are denied (fail closed), never used directly.
	On
)

// ErrDenied is returned by Route when Gunter is on but unavailable.
var ErrDenied = errors.New("gunter is on but not reachable: MCP server denied")

// MCPServer is a session MCP server as Brine configures it.
type MCPServer struct {
	Name string
	// URL for HTTP servers; empty for stdio servers.
	URL string
	// Command for stdio servers.
	Command []string
	Headers map[string]string
}

// Route returns the server a session must use. With Off it returns s
// unchanged. With On it returns Gunter's endpoint for s.Name (Gunter must be
// configured with the same server in bridge.json) and the MCP token header,
// after checking that Gunter is healthy; if not, it returns ErrDenied.
//
// mcpBase is the URL sessions use to reach Gunter (for example
// "http://gunter:8930"); mcpToken is $GUNTER_HOME/http-token.
func Route(ctx context.Context, mode Mode, c *Client, mcpBase, mcpToken string, s MCPServer) (MCPServer, error) {
	if mode == Off {
		return s, nil
	}
	if s.Name == "" {
		return MCPServer{}, errors.New("MCP server without a name")
	}
	h, err := c.Health(ctx)
	if err != nil || !h.OK {
		return MCPServer{}, fmt.Errorf("%w (%s)", ErrDenied, s.Name)
	}
	u, err := url.Parse(strings.TrimRight(mcpBase, "/") + "/mcp/" + url.PathEscape(s.Name))
	if err != nil {
		return MCPServer{}, err
	}
	return MCPServer{
		Name:    s.Name,
		URL:     u.String(),
		Headers: map[string]string{"Authorization": "Bearer " + mcpToken},
	}, nil
}
