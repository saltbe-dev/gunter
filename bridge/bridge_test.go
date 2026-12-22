package bridge

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestTextsComplete(t *testing.T) {
	keys := func(m map[string]string) []string {
		var k []string
		for x := range m {
			k = append(k, x)
		}
		sort.Strings(k)
		return k
	}
	en := strings.Join(keys(texts["en"]), ",")
	for _, l := range Languages {
		if got := strings.Join(keys(texts[l]), ","); got != en {
			t.Errorf("%s keys differ from en", l)
		}
		for k, v := range texts[l] {
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s/%s empty", l, k)
			}
			for _, ph := range []string{"{server}", "{tool}", "{n}", "{title}", "{version}"} {
				if strings.Contains(texts["en"][k], ph) != strings.Contains(v, ph) {
					t.Errorf("%s/%s placeholder %s mismatch", l, k, ph)
				}
			}
		}
	}
	if Texts("pt")["toggle.label"] != texts["pt-BR"]["toggle.label"] || Texts("xx")["status.ok"] != texts["en"]["status.ok"] {
		t.Error("language fallback")
	}
}

func TestVerifyRelease(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "gunter_linux_amd64")
	os.WriteFile(bin, []byte("binary"), 0o600)
	sum := sha256.Sum256([]byte("binary"))
	good := fmt.Sprintf("%x  gunter_linux_amd64\n%x  other\n", sum, sha256.Sum256([]byte("x")))
	if err := VerifyRelease(bin, good, "gunter_linux_amd64"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(bin, []byte("tampered"), 0o600)
	if err := VerifyRelease(bin, good, "gunter_linux_amd64"); err == nil {
		t.Fatal("tampered binary accepted")
	}
	if err := VerifyRelease(bin, good, "missing"); err == nil {
		t.Fatal("missing entry accepted")
	}
	dup := good + fmt.Sprintf("%x  gunter_linux_amd64\n", sum)
	if err := VerifyRelease(bin, dup, "gunter_linux_amd64"); err == nil {
		t.Fatal("duplicate entry accepted")
	}
}
