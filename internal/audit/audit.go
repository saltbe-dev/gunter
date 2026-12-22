// Package audit writes Gunter's local log: one JSON object per line, with
// metadata only. Content (arguments, result text) is opt-in, and is always
// redacted and truncated before it is written.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Entry is one log record.
type Entry struct {
	Time       time.Time         `json:"time"`
	Server     string            `json:"server"`
	Direction  string            `json:"direction,omitempty"` // client->server, server->client
	Method     string            `json:"method,omitempty"`
	Tool       string            `json:"tool,omitempty"`
	Event      string            `json:"event"`    // call, result, definition, kill, ...
	Decision   string            `json:"decision"` // allow, deny, approved, marked, blocked, ...
	Reason     string            `json:"reason,omitempty"`
	Rules      []string          `json:"rules,omitempty"`
	ArgsHash   string            `json:"args_hash,omitempty"`
	Bytes      int               `json:"bytes,omitempty"`
	DurationMS int64             `json:"duration_ms,omitempty"`
	ApprovalID string            `json:"approval_id,omitempty"`
	Secrets    []SecretRecord    `json:"secrets,omitempty"`
	Findings   []detect.Finding  `json:"findings,omitempty"`
	Content    map[string]string `json:"content,omitempty"` // opt-in, redacted
}

// SecretRecord identifies a redacted secret: masked value plus a keyed hash
// (HMAC with the local random key), never the value or a plain hash.
type SecretRecord struct {
	Type      string `json:"type"`
	Masked    string `json:"masked"`
	KeyedHash string `json:"keyed_hash"`
}

// Logger appends entries to a file with mode 0600 and rotates it at MaxBytes.
type Logger struct {
	Path     string
	MaxBytes int64

	mu sync.Mutex
}

// MaxContentBytes bounds each logged content field.
const MaxContentBytes = 4096

// Log writes an entry. Logging errors are returned but must not let traffic
// through that would otherwise be blocked.
func (l *Logger) Log(e Entry) error {
	if l == nil || l.Path == "" {
		return nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	for k, v := range e.Content {
		red, _ := detect.Redact(v)
		if len(red) > MaxContentBytes {
			red = red[:MaxContentBytes] + "…[truncated]"
		}
		e.Content[k] = red
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	max := l.MaxBytes
	if max <= 0 {
		max = 20 << 20
	}
	if fi, err := os.Stat(l.Path); err == nil && fi.Size()+int64(len(b)) > max {
		_ = os.Rename(l.Path, l.Path+".1")
	}
	f, err := os.OpenFile(l.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, fsutil.FileMode)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Mode().Perm() != fsutil.FileMode {
		_ = f.Chmod(fsutil.FileMode)
	}
	_, err = f.Write(b)
	return err
}

// Secrets converts redaction results into log records using key.
func Secrets(found []detect.Secret, key []byte) []SecretRecord {
	out := make([]SecretRecord, 0, len(found))
	for _, s := range found {
		out = append(out, SecretRecord{Type: s.Type, Masked: s.Masked, KeyedHash: s.KeyedHash(key)})
	}
	return out
}
