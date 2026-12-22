// Package knowledge holds Gunter's knowledge packs: versioned Markdown that
// a Brine CLI session loads when the user asks for a security audit or a
// vendor due diligence. Gunter never calls a language model; the session
// does the work that needs judgment, guided by these packs.
package knowledge

import (
	"embed"
	"sort"
	"strings"
)

//go:embed *.md
var files embed.FS

// Names lists the packs.
func Names() []string {
	ents, _ := files.ReadDir(".")
	var out []string
	for _, e := range ents {
		out = append(out, strings.TrimSuffix(e.Name(), ".md"))
	}
	sort.Strings(out)
	return out
}

// Get returns one pack.
func Get(name string) (string, bool) {
	b, err := files.ReadFile(name + ".md")
	if err != nil {
		return "", false
	}
	return string(b), true
}

// Kind says how a checklist item is checked.
type Kind string

const (
	Code    Kind = "code"
	Dynamic Kind = "dynamic"
	Both    Kind = "both"
)

// Item is one checklist entry.
type Item struct {
	ID    string
	Title string
	Kind  Kind
	// Reliability marks items that are about reliability, not security.
	Reliability bool
}

// Checklist is the audit checklist, in order.
var Checklist = []Item{
	{"GA-01", "General: sensitive information and dev vs production", Both, false},
	{"GA-02", "Frontend: input validation, XSS, information leaks in the UI", Both, false},
	{"GA-03", "Backend: server-side validation, business logic, authorization", Code, false},
	{"GA-04", "SQL injection", Both, false},
	{"GA-05", "Weak authentication", Both, false},
	{"GA-06", "IDOR", Both, false},
	{"GA-07", "Passwords in the database", Code, false},
	{"GA-08", "Brute force", Dynamic, false},
	{"GA-09", "Long operations and uploads", Both, true},
	{"GA-10", "CSRF", Both, false},
	{"GA-11", "File upload without validation", Both, false},
	{"GA-12", "Vulnerable dependencies", Code, false},
	{"GA-13", "Tokens", Both, false},
	{"GA-14", "Rate limiting", Dynamic, false},
	{"GA-15", "Sensitive information exposed", Both, false},
	{"GA-16", "SSRF", Both, false},
	{"GA-17", "Cookies", Both, false},
	{"GA-18", "CORS", Both, false},
}

// ItemByID returns a checklist item.
func ItemByID(id string) (Item, bool) {
	for _, it := range Checklist {
		if it.ID == id {
			return it, true
		}
	}
	return Item{}, false
}
