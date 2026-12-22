//go:build !unix

package fsutil

import "errors"

// Lock is not implemented on this platform; callers fail closed.
func Lock(path string) (func(), error) {
	return nil, errors.New("file locking is not supported on this platform")
}
