package bridge

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// VerifyRelease checks that the file at path has the SHA-256 listed for
// name in a SHA256SUMS file (the format of "sha256sum": "HEX  NAME").
// Brine calls it before installing a release; any mismatch is an error.
//
// The SHA256SUMS file must come from a trusted place (the release page over
// HTTPS, or a hash pinned in Brine). A checksum downloaded next to a
// tampered binary proves nothing against someone who controls both.
func VerifyRelease(path, sums, name string) error {
	want, err := lookupSum(sums, name)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := h.Sum(nil)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return fmt.Errorf("checksum mismatch for %s: got %x", name, got)
	}
	return nil
}

func lookupSum(sums, name string) ([]byte, error) {
	sc := bufio.NewScanner(strings.NewReader(sums))
	var found []byte
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		if strings.TrimPrefix(f[1], "*") != name {
			continue
		}
		b, err := hex.DecodeString(f[0])
		if err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("invalid checksum line for %s", name)
		}
		if found != nil {
			return nil, fmt.Errorf("%s listed twice", name)
		}
		found = b
	}
	if found == nil {
		return nil, errors.New("no checksum listed for " + name)
	}
	return found, nil
}
