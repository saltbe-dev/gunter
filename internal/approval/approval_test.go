package approval

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalApproveDenyTimeout(t *testing.T) {
	l := &Local{Dir: filepath.Join(t.TempDir(), "a"), Poll: 10 * time.Millisecond}
	ask := func(decide func(id string)) (Decision, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() {
			for i := 0; i < 100; i++ {
				reqs, _ := l.List()
				if len(reqs) == 1 {
					decide(reqs[0].ID)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		return l.Ask(ctx, Request{Kind: "call", Server: "s", Tool: "t", ArgsHash: "h1", Created: time.Now()})
	}
	d, err := ask(func(id string) { l.Decide(id, true, "test") })
	if err != nil || !d.Approved {
		t.Fatalf("approve: %v %+v", err, d)
	}
	d, err = ask(func(id string) { l.Decide(id, false, "test") })
	if err != nil || d.Approved {
		t.Fatalf("deny: %v %+v", err, d)
	}
	// files are consumed: the approval cannot be reused
	ents, _ := os.ReadDir(l.Dir)
	if len(ents) != 0 {
		t.Fatalf("leftover files: %v", ents)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	d, err = l.Ask(ctx, Request{Kind: "call", ArgsHash: "h"})
	if !errors.Is(err, ErrTimeout) || d.Approved {
		t.Fatalf("timeout: %v %+v", err, d)
	}
	if err := l.Decide("zzzz", true, ""); err == nil {
		t.Fatal("invalid id accepted")
	}
	fi, _ := os.Stat(l.Dir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatal("dir mode")
	}
}
