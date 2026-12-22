package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/findings"
)

// quotedAssign is how a hard-coded secret looks in source code: a literal,
// not an expression that reads it from somewhere.
var quotedAssign = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|credentials?)\w*["']?\s*[:=]+\s*["'][^"'\s]{8,}["']`)

// secretChecks reports secrets in a file. Values never leave this function:
// findings carry the type, a masked form and a keyed hash.
func secretChecks(f File, key []byte, out *[]findings.Finding) {
	l := lang(f.Rel)
	for i, line := range strings.Split(string(f.Data), "\n") {
		if len(line) > 4096 {
			line = line[:4096]
		}
		_, found := detect.Redact(line)
		for _, s := range found {
			if s.Type == "assigned-secret" && l != "env" && !quotedAssign.MatchString(line) {
				continue // code that reads a secret, not a secret
			}
			sev := "high"
			if s.Type == "private-key" || strings.HasPrefix(s.Type, "aws") {
				sev = "critical"
			}
			kh := s.KeyedHash(key)
			n := i + 1
			*out = append(*out, findings.Finding{
				ID:        findings.Fingerprint("hardcoded-secret", f.Rel, kh),
				Checklist: "GA-15", Rule: "hardcoded-secret", Title: "Secret in the source code (" + s.Type + ")",
				Severity: sev, Source: findings.SourceSecrets, File: f.Rel, Line: n,
				What:     fmt.Sprintf("A secret (%s) is written in %s.", s.Type, f.Rel),
				Why:      "Anyone with access to the code or its history can use it.",
				Evidence: fmt.Sprintf("%s:%d: %s", f.Rel, n, s.Masked),
				Fix:      "Remove it from the code, rotate it now (it is in the history), and read it from the environment or a secret manager: os.Getenv(\"API_KEY\").",
				Secret:   &findings.SecretRef{Type: s.Type, Masked: s.Masked, KeyedHash: kh},
			})
		}
	}
}
