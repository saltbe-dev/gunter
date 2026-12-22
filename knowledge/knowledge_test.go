package knowledge

import (
	"strings"
	"testing"
)

func TestChecklistMatchesPack(t *testing.T) {
	md, ok := Get("audit-checklist")
	if !ok {
		t.Fatal("audit-checklist missing")
	}
	if len(Checklist) != 18 {
		t.Fatalf("%d items", len(Checklist))
	}
	for _, it := range Checklist {
		var line string
		for _, l := range strings.Split(md, "\n") {
			if strings.HasPrefix(l, "## "+it.ID+" ") {
				line = l
			}
		}
		if line == "" {
			t.Errorf("%s not in the pack", it.ID)
			continue
		}
		if !strings.Contains(line, "("+string(it.Kind)+")") {
			t.Errorf("%s: kind %s not in %q", it.ID, it.Kind, line)
		}
	}
}
