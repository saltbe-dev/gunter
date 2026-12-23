package serve

import (
	"io"
	"testing"
	"time"
)

func TestFullEndpointDropsTheMostIdleSession(t *testing.T) {
	ep := newStdioEndpoint("x", nil, nil, io.Discard)
	ep.maxSessions = 3
	add := func(id string, idle time.Duration, busy int32) {
		_, in := io.Pipe()
		s := &stdioSession{in: in}
		s.last.Store(time.Now().Add(-idle).UnixNano())
		s.busy.Store(busy)
		ep.sessions[id] = s
	}
	add("busy", time.Hour, 1)
	add("old", 10*time.Minute, 0)
	add("older", 20*time.Minute, 0)
	if !ep.makeRoom() || ep.sessions["older"] != nil || len(ep.sessions) != 2 {
		t.Fatalf("sessions %v", ep.sessions)
	}
	add("new", 0, 0)
	if !ep.makeRoom() || ep.sessions["old"] != nil {
		t.Fatalf("sessions %v", ep.sessions)
	}
	add("new2", 0, 0)
	if ep.makeRoom() || ep.sessions["busy"] == nil {
		t.Fatal("a busy or recent session was closed")
	}
}
