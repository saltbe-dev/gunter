package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// DefaultURL is where the free channel is published.
const DefaultURL = "https://github.com/saltbe-dev/gunter-intel/releases/latest/download/free.json"

// MaxListBytes bounds a downloaded list.
const MaxListBytes = 16 << 20

// DefaultKeys are the publisher keys compiled into Gunter. Saltbe's release
// key goes here once it exists; until then keys come from the trusted keys
// file (see Store.KeysPath).
var DefaultKeys = ""

// Store keeps the verified local copy in Dir. The copy is one file holding
// the list and its signature, replaced atomically, and verified again every
// time it is loaded: a copy changed on disk is rejected like a bad download.
type Store struct {
	Dir string
	// Keys overrides the trusted keys (tests). Nil means DefaultKeys plus
	// the keys file.
	Keys []PublicKey

	mu       sync.Mutex
	cacheMod time.Time
	cacheIx  *Index
	cacheErr error
}

type bundle struct {
	List      []byte    `json:"list"`
	Signature string    `json:"signature"`
	Installed time.Time `json:"installed"`
	Source    string    `json:"source,omitempty"`
}

func (s *Store) bundlePath() string { return filepath.Join(s.Dir, "current.json") }

// KeysPath is the optional file of extra trusted publisher keys.
func (s *Store) KeysPath() string { return filepath.Join(s.Dir, "trusted-keys.pub") }

// TrustedKeys returns the keys signatures are checked against.
func (s *Store) TrustedKeys() ([]PublicKey, error) {
	if s.Keys != nil {
		return s.Keys, nil
	}
	keys, err := ParsePublicKeys(DefaultKeys)
	if err != nil {
		return nil, err
	}
	b, err := fsutil.ReadFileLimit(s.KeysPath(), 64<<10)
	if err == nil {
		if err := fsutil.CheckPrivate(s.KeysPath()); err != nil {
			return nil, err
		}
		extra, err := ParsePublicKeys(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.KeysPath(), err)
		}
		keys = append(keys, extra...)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no trusted Gunter Intel keys: add the publisher key to " + s.KeysPath())
	}
	return keys, nil
}

// verify checks signature and content.
func (s *Store) verify(list []byte, sig string) (*List, string, error) {
	keys, err := s.TrustedKeys()
	if err != nil {
		return nil, "", err
	}
	tc, err := Verify(keys, list, sig)
	if err != nil {
		return nil, "", fmt.Errorf("intel signature rejected: %w", err)
	}
	l, err := Parse(list)
	if err != nil {
		return nil, "", err
	}
	return l, tc, nil
}

func (s *Store) readBundle() (*bundle, error) {
	b, err := fsutil.ReadFileLimit(s.bundlePath(), 2*MaxListBytes+1<<20)
	if err != nil {
		return nil, err
	}
	var bd bundle
	if err := json.Unmarshal(b, &bd); err != nil {
		return nil, fmt.Errorf("intel copy unreadable: %w", err)
	}
	return &bd, nil
}

// Index returns the verified local list. With no list installed it returns
// (nil, nil): nothing is known, nothing matches. A copy that fails
// verification returns an error and must not be used.
func (s *Store) Index() (*Index, error) {
	fi, err := os.Stat(s.bundlePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if fi.ModTime().Equal(s.cacheMod) && (s.cacheIx != nil || s.cacheErr != nil) {
		return s.cacheIx, s.cacheErr
	}
	s.cacheMod = fi.ModTime()
	s.cacheIx, s.cacheErr = nil, nil
	bd, err := s.readBundle()
	if err != nil {
		s.cacheErr = err
		return nil, err
	}
	l, _, err := s.verify(bd.List, bd.Signature)
	if err != nil {
		s.cacheErr = err
		return nil, err
	}
	s.cacheIx = NewIndex(l)
	return s.cacheIx, nil
}

// Info describes the installed copy.
type Info struct {
	Installed bool      `json:"installed"`
	Version   int64     `json:"version,omitempty"`
	Channel   string    `json:"channel,omitempty"`
	Generated time.Time `json:"generated,omitempty"`
	Entries   int       `json:"entries,omitempty"`
	Since     time.Time `json:"installed_at,omitempty"`
	Source    string    `json:"source,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Status describes the local copy (for "gunter intel status" and health).
func (s *Store) Status() Info {
	ix, err := s.Index()
	if err != nil {
		return Info{Error: err.Error()}
	}
	if ix == nil {
		return Info{}
	}
	in := Info{Installed: true, Version: ix.List.Version, Channel: ix.List.Channel, Generated: ix.List.Generated, Entries: len(ix.List.Entries)}
	if bd, err := s.readBundle(); err == nil {
		in.Since, in.Source = bd.Installed, bd.Source
	}
	return in
}

// ErrDowngrade is returned for a list older than the installed one.
var ErrDowngrade = errors.New("intel list is older than the installed one")

// Install verifies list and sig and makes them the local copy. It refuses
// older versions (rollback) and a different list with the same version.
// It returns changed=false when the same list is already installed.
func (s *Store) Install(list []byte, sig, source string) (l *List, changed bool, err error) {
	l, _, err = s.verify(list, sig)
	if err != nil {
		return nil, false, err
	}
	if bd, err := s.readBundle(); err == nil {
		if cur, _, err := s.verify(bd.List, bd.Signature); err == nil {
			switch {
			case l.Version < cur.Version:
				return nil, false, fmt.Errorf("%w (%d < %d)", ErrDowngrade, l.Version, cur.Version)
			case l.Version == cur.Version && !bytes.Equal(list, bd.List):
				return nil, false, fmt.Errorf("a different list with the same version %d is already installed", l.Version)
			case l.Version == cur.Version:
				return l, false, nil
			}
		}
		// An installed copy that no longer verifies is replaced.
	}
	b, err := json.Marshal(bundle{List: list, Signature: sig, Installed: time.Now().UTC(), Source: source})
	if err != nil {
		return nil, false, err
	}
	if err := fsutil.WriteFileAtomic(s.bundlePath(), b); err != nil {
		return nil, false, err
	}
	return l, true, nil
}

// Update downloads the list at u and its signature at u+".minisig", and
// installs them. Without network the local copy stays as it is.
func (s *Store) Update(ctx context.Context, client *http.Client, u string) (*List, bool, error) {
	pu, err := url.Parse(u)
	if err != nil || pu.User != nil || pu.Host == "" {
		return nil, false, errors.New("invalid intel URL")
	}
	if pu.Scheme != "https" && !(pu.Scheme == "http" && isLoopback(pu.Hostname())) {
		return nil, false, errors.New("intel URL must be https")
	}
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 || r.URL.Scheme != "https" {
			return errors.New("refusing redirect")
		}
		return nil
	}
	list, err := fetch(ctx, &c, u, MaxListBytes)
	if err != nil {
		return nil, false, err
	}
	sig, err := fetch(ctx, &c, u+".minisig", 4096)
	if err != nil {
		return nil, false, err
	}
	return s.Install(list, string(sig), u)
}

func fetch(ctx context.Context, c *http.Client, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "gunter-intel-updater")
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("download %s: too large", u)
	}
	return b, nil
}

// TrustedCommentFor is what "gunter intel sign" writes as trusted comment.
func TrustedCommentFor(l *List, file string) string {
	return strings.Join([]string{
		"timestamp:" + time.Now().UTC().Format(time.RFC3339),
		"file:" + filepath.Base(file),
		"channel:" + l.Channel,
		fmt.Sprintf("version:%d", l.Version),
	}, "\t")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
