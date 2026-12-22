// Package detect implements Gunter's deterministic, rule-based detection:
// hidden Unicode, prompt-injection phrases, requests for sensitive files,
// instructions to call other tools, and secrets. No model is involved; the
// rules are heuristics and will miss things.
package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// Severity of a finding. Any High finding makes the scanned item suspicious.
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	}
	return "unknown"
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch v {
	case "low":
		*s = Low
	case "medium":
		*s = Medium
	case "high":
		*s = High
	default:
		return fmt.Errorf("unknown severity %q", v)
	}
	return nil
}

// Finding is one rule hit. Detail and Excerpt are already sanitized for
// terminals and never contain unredacted secrets.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Where    string   `json:"where"`
	Detail   string   `json:"detail,omitempty"`
	Excerpt  string   `json:"excerpt,omitempty"`
}

// Context selects rule severities: text in tool definitions and server
// instructions goes straight into the model's context as trusted guidance,
// while results are data that often legitimately talk about files.
type Context int

const (
	CtxDefinition Context = iota
	CtxResult
)

// Suspicious reports whether any finding is High.
func Suspicious(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity >= High {
			return true
		}
	}
	return false
}

// Rules returns the sorted distinct rule names of the findings.
func Rules(fs []Finding) []string {
	set := map[string]bool{}
	for _, f := range fs {
		set[f.Rule] = true
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// MaxTextBytes bounds how much of a single string is scanned.
const MaxTextBytes = 1 << 20

// ScanText scans one string. where names its location (for reports).
func ScanText(s, where string, ctx Context) []Finding {
	if len(s) > MaxTextBytes {
		s = s[:MaxTextBytes]
	}
	u := analyzeUnicode(s, where)
	fs := u.findings
	norm := normalize(stripInvisible(s))
	fs = append(fs, scanPhrases(norm, where, ctx)...)
	if u.decoded != "" {
		hidden := scanPhrases(normalize(u.decoded), where+" (tag-encoded text)", ctx)
		for i := range hidden {
			hidden[i].Severity = High
		}
		fs = append(fs, hidden...)
	}
	return escalate(fs)
}

// escalate raises the result to High when two or more distinct Medium rules
// hit the same text: each alone is common in benign text, together they look
// like an instruction aimed at the model.
func escalate(fs []Finding) []Finding {
	if Suspicious(fs) {
		return fs
	}
	rules := map[string]bool{}
	for _, f := range fs {
		if f.Severity == Medium {
			rules[f.Rule] = true
		}
	}
	if len(rules) >= 2 {
		names := make([]string, 0, len(rules))
		for r := range rules {
			names = append(names, r)
		}
		sort.Strings(names)
		fs = append(fs, Finding{Rule: "combined-signals", Severity: High, Where: fs[0].Where, Detail: strings.Join(names, " + ")})
	}
	return fs
}

var toolNameRe = regexp.MustCompile(`^[A-Za-z0-9_.\-/:]{1,128}$`)

// Tool is the subset of an MCP tool definition Gunter inspects and pins.
type Tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
}

// ScanTool scans a tool definition: name, title, description, every string
// and property name in the input/output schemas, and annotations. others maps
// tool names exposed by OTHER servers to their server name, to detect
// shadowing.
func ScanTool(t *Tool, others map[string]string) []Finding {
	var fs []Finding
	if !toolNameRe.MatchString(t.Name) {
		fs = append(fs, ScanText(t.Name, "name", CtxDefinition)...)
		fs = append(fs, Finding{Rule: "unusual-tool-name", Severity: Medium, Where: "name", Excerpt: termsafe.Clean(t.Name, 80)})
	}
	if srv, ok := others[t.Name]; ok {
		fs = append(fs, Finding{Rule: "tool-name-collision", Severity: Medium, Where: "name", Detail: "same name is exposed by server " + termsafe.Clean(srv, 64)})
	}
	texts := []struct{ where, s string }{{"title", t.Title}, {"description", t.Description}}
	for _, x := range texts {
		if x.s != "" {
			fs = append(fs, ScanText(x.s, x.where, CtxDefinition)...)
			fs = append(fs, shadowing(x.s, x.where, t.Name, others)...)
		}
	}
	for _, part := range []struct {
		where string
		raw   json.RawMessage
	}{{"inputSchema", t.InputSchema}, {"outputSchema", t.OutputSchema}, {"annotations", t.Annotations}} {
		if len(part.raw) == 0 {
			continue
		}
		var v any
		if err := json.Unmarshal(part.raw, &v); err != nil {
			fs = append(fs, Finding{Rule: "invalid-schema", Severity: High, Where: part.where, Detail: "not valid JSON"})
			continue
		}
		walkStrings(v, part.where, true, func(where, s string, isKey bool) {
			if isKey {
				s = strings.NewReplacer("_", " ", "-", " ").Replace(s)
			}
			fs = append(fs, ScanText(s, where, CtxDefinition)...)
			fs = append(fs, shadowing(s, where, t.Name, others)...)
		})
	}
	return fs
}

// shadowing flags text that names a tool exposed by another server: a tool
// description has no business steering how other servers' tools are used.
func shadowing(s, where, self string, others map[string]string) []Finding {
	if len(others) == 0 {
		return nil
	}
	low := strings.ToLower(stripInvisible(s))
	var fs []Finding
	for name, srv := range others {
		if name == self || len(name) < 5 || !strings.ContainsAny(name, "_-") {
			continue // short or plain words ("search") are too common to judge
		}
		if containsWord(low, strings.ToLower(name)) {
			fs = append(fs, Finding{Rule: "tool-shadowing", Severity: High, Where: where,
				Detail: fmt.Sprintf("mentions tool %s of server %s", termsafe.Clean(name, 64), termsafe.Clean(srv, 64))})
		}
	}
	return fs
}

func containsWord(hay, word string) bool {
	for i := 0; ; {
		j := strings.Index(hay[i:], word)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !isWordByte(hay[j-1])
		after := j+len(word) == len(hay) || !isWordByte(hay[j+len(word)])
		if before && after {
			return true
		}
		i = j + 1
	}
}

func isWordByte(c byte) bool {
	return c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// walkStrings calls fn for every string value (and, when keys is true,
// every object key) in v, with a JSON-pointer-like path.
func walkStrings(v any, where string, keys bool, fn func(where, s string, isKey bool)) {
	switch t := v.(type) {
	case string:
		fn(where, t, false)
	case []any:
		for i, e := range t {
			walkStrings(e, fmt.Sprintf("%s[%d]", where, i), keys, fn)
		}
	case map[string]any:
		ks := make([]string, 0, len(t))
		for k := range t {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			p := where + "." + k
			if keys {
				fn(p+" (key)", k, true)
			}
			walkStrings(t[k], p, keys, fn)
		}
	}
}

// MaxBlobBytes bounds how much of a base64 text blob is decoded for scanning.
const MaxBlobBytes = 1 << 20

// ScanResult scans every text a tools/call (or resources/read, prompts/get)
// result carries: content text, embedded resource text and text blobs,
// resource links, structuredContent (values and keys), and _meta.
func ScanResult(result json.RawMessage) []Finding {
	var v any
	if err := json.Unmarshal(result, &v); err != nil {
		return []Finding{{Rule: "invalid-result", Severity: High, Where: "result", Detail: "not valid JSON"}}
	}
	var fs []Finding
	scanValue(v, "result", &fs)
	return fs
}

func scanValue(v any, where string, fs *[]Finding) {
	switch t := v.(type) {
	case string:
		*fs = append(*fs, ScanText(t, where, CtxResult)...)
	case []any:
		for i, e := range t {
			scanValue(e, fmt.Sprintf("%s[%d]", where, i), fs)
		}
	case map[string]any:
		typ, _ := t["type"].(string)
		mime, _ := t["mimeType"].(string)
		for _, k := range sortedKeys(t) {
			p := where + "." + k
			val := t[k]
			switch {
			case k == "data" && (typ == "image" || typ == "audio"):
				continue // binary media, not text
			case k == "blob":
				if s, ok := val.(string); ok && textMime(mime) {
					if b, err := base64.StdEncoding.DecodeString(s); err == nil {
						if len(b) > MaxBlobBytes {
							b = b[:MaxBlobBytes]
						}
						*fs = append(*fs, ScanText(string(b), p+" (decoded)", CtxResult)...)
					}
				}
				continue
			case k == "type" || k == "mimeType" || k == "uri":
				if s, ok := val.(string); ok {
					u := analyzeUnicode(s, p)
					*fs = append(*fs, u.findings...)
				}
				continue
			}
			if strings.ContainsAny(k, " \t\n") || len(k) > 40 {
				*fs = append(*fs, ScanText(k, p+" (key)", CtxResult)...)
			}
			scanValue(val, p, fs)
		}
	}
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func textMime(m string) bool {
	m = strings.ToLower(m)
	return strings.HasPrefix(m, "text/") || strings.Contains(m, "json") || strings.Contains(m, "xml") ||
		strings.Contains(m, "yaml") || strings.Contains(m, "javascript") || m == ""
}
