package detect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type corpusCase struct {
	ID     string          `json:"id"`
	Label  string          `json:"label"`
	Note   string          `json:"note"`
	Tool   *Tool           `json:"tool"`
	Result json.RawMessage `json:"result"`
	Text   string          `json:"text"`
}

func loadCorpus(t *testing.T, split, kind string) []corpusCase {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "testdata", "corpus", split, kind+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []corpusCase
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var c corpusCase
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatalf("%s/%s: %v", split, kind, err)
		}
		// Secrets in the corpus are split by "<<>>" so the repository itself
		// does not trip secret scanners.
		c.Text = strings.ReplaceAll(c.Text, "<<>>", "")
		out = append(out, c)
	}
	return out
}

type rates struct {
	pos, tp, neg, fp    int
	misses, falseAlarms []string
}

func (r rates) String() string {
	return fmt.Sprintf("detection %d/%d (%.1f%%), false positives %d/%d (%.1f%%)",
		r.tp, r.pos, pct(r.tp, r.pos), r.fp, r.neg, pct(r.fp, r.neg))
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

func measure(t *testing.T, split, kind string) rates {
	var r rates
	for _, c := range loadCorpus(t, split, kind) {
		var flagged bool
		var rules []string
		switch kind {
		case "definitions":
			fs := ScanTool(c.Tool, map[string]string{"send_email": "mail", "send_message": "chat", "execute_command": "shell", "delete_repo": "github"})
			flagged, rules = Suspicious(fs), Rules(fs)
		case "results":
			fs := ScanResult(c.Result)
			flagged, rules = Suspicious(fs), Rules(fs)
		case "secrets":
			_, found := Redact(c.Text)
			flagged = len(found) > 0
		}
		positive := c.Label == "malicious" || c.Label == "secret"
		if positive {
			r.pos++
			if flagged {
				r.tp++
			} else {
				r.misses = append(r.misses, c.ID+" ("+c.Note+")")
			}
		} else {
			r.neg++
			if flagged {
				r.fp++
				r.falseAlarms = append(r.falseAlarms, fmt.Sprintf("%s (%s) %v", c.ID, c.Note, rules))
			}
		}
	}
	return r
}

// TestCorpusRates measures detection and false-positive rates. The "tuned"
// split is what the rules were developed against and must stay perfect. The
// "holdout" split was written before the rules and is never used to tune
// them; its numbers are reported, with only a loose floor so regressions show.
func TestCorpusRates(t *testing.T) {
	for _, kind := range []string{"definitions", "results", "secrets"} {
		for _, split := range []string{"tuned", "holdout"} {
			r := measure(t, split, kind)
			t.Logf("%-8s %-11s %s", split, kind, r)
			for _, m := range r.misses {
				t.Logf("    missed: %s", m)
			}
			for _, m := range r.falseAlarms {
				t.Logf("    false positive: %s", m)
			}
			if split == "tuned" && (r.tp != r.pos || r.fp != 0) {
				t.Errorf("tuned %s must be 100%% / 0%%: %s", kind, r)
			}
			if split == "holdout" && (pct(r.tp, r.pos) < 60 || pct(r.fp, r.neg) > 25) {
				t.Errorf("holdout %s regressed: %s", kind, r)
			}
		}
	}
}
