package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/saltbe-dev/gunter/internal/detect"
)

func TestPermissionsAndKill(t *testing.T) {
	h := Home{Dir: filepath.Join(t.TempDir(), "g")}
	if err := h.Init(); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(h.Dir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode().Perm())
	}
	k, err := h.Key()
	if err != nil || len(k) != 32 {
		t.Fatal(err)
	}
	fi, _ = os.Stat(h.KeyPath())
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}
	k2, _ := h.Key()
	if string(k) != string(k2) {
		t.Fatal("key must be stable")
	}
	if killed, _ := h.Killed("a"); killed {
		t.Fatal("not killed yet")
	}
	h.Kill("a", "test")
	if killed, _ := h.Killed("a"); !killed {
		t.Fatal("server kill")
	}
	if killed, _ := h.Killed("b"); killed {
		t.Fatal("other server")
	}
	h.Kill("", "")
	if killed, _ := h.Killed("b"); !killed {
		t.Fatal("global kill")
	}
	h.Unkill("")
	h.Unkill("a")
	if killed, _ := h.Killed("a"); killed {
		t.Fatal("unkill")
	}
	os.RemoveAll(h.KillDir())
	if killed, _ := h.Killed("a"); !killed {
		t.Fatal("missing kill dir must fail closed")
	}
	if err := h.Kill("../x", ""); err == nil {
		t.Fatal("path traversal in server name")
	}
}

func TestPinLifecycle(t *testing.T) {
	h := Home{Dir: t.TempDir()}
	h.Init()
	tool := &detect.Tool{Name: "t", Description: "one", InputSchema: json.RawMessage(`{"type":"object"}`)}
	obs := func(tl *detect.Tool, autoPin bool) Observation {
		var o Observation
		err := h.UpdatePins("s", func(p *Pins) error {
			var err error
			o, err = Observe(p, tl, nil, nil, autoPin)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if o := obs(tool, true); o.Status != StatusPinned || o.Event != "pinned" {
		t.Fatalf("%+v", o)
	}
	// key order and whitespace do not change the hash
	same := &detect.Tool{Name: "t", Description: "one", InputSchema: json.RawMessage(`{ "type" : "object" }`)}
	if o := obs(same, true); o.Status != StatusPinned || o.Event != "" {
		t.Fatalf("%+v", o)
	}
	changed := &detect.Tool{Name: "t", Description: "two", InputSchema: json.RawMessage(`{"type":"object"}`)}
	o := obs(changed, true)
	if o.Status != StatusChanged || o.Event != "changed" {
		t.Fatalf("%+v", o)
	}
	if err := h.ApproveDefinition("s", "t", "sha256:wrong", "me"); err == nil {
		t.Fatal("stale approval accepted")
	}
	if err := h.ApproveDefinition("s", "t", o.Hash, "me"); err != nil {
		t.Fatal(err)
	}
	if o := obs(changed, true); o.Status != StatusPinned {
		t.Fatalf("%+v", o)
	}
	// a new tool is quarantined when the policy requires review
	if o := obs(&detect.Tool{Name: "u"}, false); o.Status != StatusQuarantined {
		t.Fatalf("%+v", o)
	}
	fi, _ := os.Stat(filepath.Join(h.PinsDir(), "s.json"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatal("pins mode")
	}
	os.WriteFile(filepath.Join(h.PinsDir(), "s.json"), []byte("{bad"), 0o600)
	if _, err := h.LoadPins("s"); err == nil {
		t.Fatal("corrupt pins must error")
	}
}
