// Package scan is Gunter's static audit: deterministic scanners over a
// project's files (dangerous code patterns, Go AST checks, secrets,
// dependencies against a local OSV database and Gunter Intel), plus
// adapters for external scanners when they are installed.
package scan

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// skipDirs are never walked: dependencies, build output, VCS and caches.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "dist": true, "build": true, ".next": true, "target": true,
	".gunter": true, ".idea": true, ".vscode": true, "coverage": true,
}

// MaxFileBytes bounds the files read.
const MaxFileBytes = 1 << 20

// File is one text file of the project.
type File struct {
	Rel  string // slash-separated path relative to the root
	Data []byte
}

// Walk returns the text files under root.
func Walk(root string) ([]File, error) {
	var out []File
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".cache")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // no symlinks: they may point outside the project
		}
		info, err := d.Info()
		if err != nil || info.Size() > MaxFileBytes || info.Size() == 0 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || isBinary(b) {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, File{Rel: filepath.ToSlash(rel), Data: b})
		return nil
	})
	return out, err
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// lang returns a short language name from the file extension.
func lang(rel string) string {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go":
		return "go"
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx":
		return "js"
	case ".py":
		return "py"
	case ".rb":
		return "rb"
	case ".php":
		return "php"
	case ".java", ".kt":
		return "java"
	case ".html", ".htm", ".vue", ".svelte":
		return "html"
	}
	base := strings.ToLower(filepath.Base(rel))
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return "env"
	}
	return ""
}

// lineOf returns the 1-based line of byte offset off.
func lineOf(b []byte, off int) int { return bytes.Count(b[:off], []byte("\n")) + 1 }

// lineText returns line n (1-based), trimmed.
func lineText(b []byte, n int) string {
	ls := bytes.Split(b, []byte("\n"))
	if n < 1 || n > len(ls) {
		return ""
	}
	return strings.TrimSpace(string(ls[n-1]))
}
