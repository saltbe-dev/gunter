package vendor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Store keeps assessments as DIR/SLUG.json.
type Store struct{ Dir string }

var validSlug = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])?$`)

func (s Store) path(slug string) (string, error) {
	if !validSlug.MatchString(slug) {
		return "", fmt.Errorf("invalid vendor id %q", slug)
	}
	return filepath.Join(s.Dir, slug+".json"), nil
}

// ErrNotFound means no assessment with that id.
var ErrNotFound = errors.New("no such vendor assessment")

// Load reads one assessment.
func (s Store) Load(slug string) (*Assessment, error) {
	p, err := s.path(slug)
	if err != nil {
		return nil, err
	}
	b, err := fsutil.ReadFileLimit(p, 4<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var a Assessment
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if a.Format != Format || a.Slug != slug {
		return nil, fmt.Errorf("%s: not a %s assessment for %s", p, Format, slug)
	}
	return &a, nil
}

// Save writes one assessment.
func (s Store) Save(a *Assessment) error {
	p, err := s.path(a.Slug)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p, append(b, '\n'))
}

// List returns all assessments.
func (s Store) List() ([]*Assessment, error) {
	ents, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Assessment
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".json") {
			continue
		}
		a, err := s.Load(strings.TrimSuffix(n, ".json"))
		if err != nil {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}
