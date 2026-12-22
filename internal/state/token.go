package state

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// EnsureToken reads a private token file under the home, creating it with
// 32 random bytes (hex) if it does not exist.
func (h Home) EnsureToken(path string) (string, error) {
	if err := h.Init(); err != nil {
		return "", err
	}
	b, err := fsutil.ReadFileLimit(path, 1024)
	if err == nil {
		if err := fsutil.CheckPrivate(path); err != nil {
			return "", err
		}
		t := strings.TrimSpace(string(b))
		if len(t) < 32 {
			return "", errors.New("token file is invalid")
		}
		return t, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	t := hex.EncodeToString(raw)
	if err := fsutil.WriteFileAtomic(path, []byte(t+"\n")); err != nil {
		return "", err
	}
	return t, nil
}
