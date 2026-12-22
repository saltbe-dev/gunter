package detect

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type secretRule struct {
	typ    string
	re     *regexp.Regexp
	group  int // capture group holding the secret value; 0 = whole match
	prefix int // number of leading characters that are a public type prefix
}

var secretRules = []secretRule{
	{typ: "private-key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)`), prefix: 0},
	{typ: "aws-access-key-id", re: regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|APKA)[0-9A-Z]{16}\b`), prefix: 4},
	{typ: "aws-secret-access-key", re: regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b`), group: 1},
	{typ: "github-token", re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`), prefix: 4},
	{typ: "github-token", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`), prefix: 11},
	{typ: "gitlab-token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), prefix: 6},
	{typ: "slack-token", re: regexp.MustCompile(`\bxox[abposre]-[A-Za-z0-9-]{10,}\b`), prefix: 5},
	{typ: "slack-webhook", re: regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9_/]{20,}`), prefix: 32},
	{typ: "stripe-key", re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), prefix: 8},
	{typ: "anthropic-key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`), prefix: 7},
	{typ: "openai-key", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}`), prefix: 3},
	{typ: "google-api-key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), prefix: 4},
	{typ: "npm-token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), prefix: 4},
	{typ: "huggingface-token", re: regexp.MustCompile(`\bhf_[A-Za-z]{34,}\b`), prefix: 3},
	{typ: "jwt", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), prefix: 3},
	{typ: "url-credentials", re: regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s:/@"'<>]{1,128}:([^\s@/"'<>]{3,256})@`), group: 1},
	{typ: "bearer-token", re: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{20,})`), group: 1},
	{typ: "assigned-secret", re: regexp.MustCompile(`(?i)\b[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key|credentials?)["']?\s*[:=]\s*["']?([^\s"',;{}<>]{8,256})`), group: 1},
}

var placeholderRe = regexp.MustCompile(`(?i)your|xxx|example|placeholder|changeme|change_me|redacted|dummy|\.\.\.|^\$|^env:|^\*+$|<|\{\{|here$|none|null|undefined|^true$|^false$|^required$`)

// Secret describes a redacted secret without its value.
type Secret struct {
	Type   string `json:"type"`
	Masked string `json:"masked"`
	value  string
}

// KeyedHash returns HMAC-SHA256(key, value) in hex: it lets you recognise
// the same secret again without storing it or a plain (guessable) hash.
func (s Secret) KeyedHash(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s.value))
	return hex.EncodeToString(m.Sum(nil))
}

func mask(v string, prefix int) string {
	if prefix > len(v) || prefix > 12 {
		prefix = 0
	}
	return fmt.Sprintf("%s****(%d chars)", v[:prefix], len(v))
}

type span struct {
	a, b   int
	typ    string
	prefix int
}

// Redact replaces secrets in s with [REDACTED:type] and returns what it found.
func Redact(s string) (string, []Secret) {
	var spans []span
	for _, r := range secretRules {
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			a, b := m[0], m[1]
			if r.group > 0 {
				a, b = m[2*r.group], m[2*r.group+1]
				if a < 0 {
					continue
				}
				v := s[a:b]
				if placeholderRe.MatchString(v) || (r.typ == "assigned-secret" && !looksSecret(v)) {
					continue
				}
			}
			spans = append(spans, span{a, b, r.typ, r.prefix})
		}
	}
	if len(spans) == 0 {
		return s, nil
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].a != spans[j].a {
			return spans[i].a < spans[j].a
		}
		return spans[i].b > spans[j].b
	})
	var out strings.Builder
	var found []Secret
	pos := 0
	for _, sp := range spans {
		if sp.a < pos {
			continue // overlaps an earlier, longer match
		}
		out.WriteString(s[pos:sp.a])
		v := s[sp.a:sp.b]
		out.WriteString("[REDACTED:" + sp.typ + "]")
		found = append(found, Secret{Type: sp.typ, Masked: mask(v, sp.prefix), value: v})
		pos = sp.b
	}
	out.WriteString(s[pos:])
	return out.String(), found
}

// looksSecret filters generic assignments: values must mix character
// classes or be long, so that "password: required" is not redacted.
func looksSecret(v string) bool {
	if strings.HasPrefix(v, "[REDACTED:") {
		return false
	}
	var lower, upper, digit, other bool
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	return classes >= 2 || len(v) >= 24
}
