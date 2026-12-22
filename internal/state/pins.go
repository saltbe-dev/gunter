package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/saltbe-dev/gunter/internal/canon"
	"github.com/saltbe-dev/gunter/internal/detect"
)

// DefinitionHash hashes the parts of a tool definition that shape model
// behaviour: name, title, description, input/output schema and annotations,
// encoded as canonical JSON.
func DefinitionHash(t *detect.Tool) (string, error) {
	v := map[string]any{"name": t.Name}
	if t.Title != "" {
		v["title"] = t.Title
	}
	if t.Description != "" {
		v["description"] = t.Description
	}
	for k, raw := range map[string]json.RawMessage{"inputSchema": t.InputSchema, "outputSchema": t.OutputSchema, "annotations": t.Annotations} {
		if len(raw) > 0 {
			v[k] = raw
		}
	}
	b, err := canon.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Observation is the outcome of observing one tool definition.
type Observation struct {
	Tool     string
	Hash     string
	Status   ToolStatus
	Event    string // "", "new", "pinned", "quarantined", "changed", "restored"
	Findings []detect.Finding
}

// Observe records a definition and returns its resulting status. When
// autoPin is true, a new definition without high findings is pinned on first
// use; otherwise it waits for approval.
func Observe(p *Pins, t *detect.Tool, raw json.RawMessage, findings []detect.Finding, autoPin bool) (Observation, error) {
	h, err := DefinitionHash(t)
	if err != nil {
		return Observation{}, err
	}
	now := time.Now().UTC()
	obs := Observation{Tool: t.Name, Hash: h, Findings: findings}
	r, ok := p.Tools[t.Name]
	if !ok {
		r = &ToolRecord{FirstSeen: now, CurrentHash: h, Definition: raw, Findings: findings, Updated: now}
		if autoPin && !detect.Suspicious(findings) {
			r.Status, r.PinnedHash, r.ApprovedBy = StatusPinned, h, "first-use"
			obs.Event = "pinned"
		} else {
			r.Status = StatusQuarantined
			obs.Event = "quarantined"
		}
		p.Tools[t.Name] = r
		obs.Status = r.Status
		return obs, nil
	}
	prev := r.CurrentHash
	if prev != h {
		r.CurrentHash, r.Definition, r.Findings, r.Updated = h, raw, findings, now
	}
	switch r.Status {
	case StatusPinned:
		if r.PinnedHash != h {
			r.Status = StatusChanged
			obs.Event = "changed"
		}
	case StatusChanged, StatusQuarantined:
		if r.PinnedHash != "" && r.PinnedHash == h {
			r.Status = StatusPinned
			obs.Event = "restored"
		}
	case StatusRejected:
		if prev != h {
			r.Status = StatusQuarantined
			if r.PinnedHash == h {
				r.Status = StatusPinned
			}
			obs.Event = "changed"
		}
	}
	obs.Status = r.Status
	return obs, nil
}
