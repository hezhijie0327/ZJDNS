//go:build ignore

// Command audit-cjk reports tracked source files that contain CJK characters.
// The project's code — Go, scripts, configs and workflows — is English-only;
// Markdown documentation (README.md, docs/) and vendored material (third_party/,
// .patched/, mirrored RFCs) are exempt.
//
// Run from anywhere inside the repository:
//
//	go run scripts/audit-cjk.go
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

type violation struct {
	path string
	line int
	kind string
	text string
}

const maxTextRunes = 140

var auditExts = map[string]bool{
	".go":   true,
	".sh":   true,
	".ps1":  true,
	".json": true,
	".yml":  true,
	".yaml": true,
	".toml": true,
	".xml":  true,
	".mod":  true,
}

var auditNames = map[string]bool{
	"Dockerfile":         true,
	"scripts/pre-commit": true,
}

var skipPrefixes = []string{
	"third_party/",
	".patched/",
	"docs/rfc/",
}

func main() {
	root, err := gitRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "audit-cjk:", err)
		os.Exit(2)
	}
	files, err := trackedFiles(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "audit-cjk:", err)
		os.Exit(2)
	}
	violations := scan(root, files)
	if len(violations) == 0 {
		fmt.Println("audit-cjk: clean - no CJK in source code")
		return
	}
	fmt.Fprintf(os.Stderr, "audit-cjk: %d violation(s) - source code must be English-only:\n\n", len(violations))
	for _, v := range violations {
		fmt.Fprintf(os.Stderr, "  %s  %s:%d\n    %s\n", v.kind, v.path, v.line, v.text)
	}
	os.Exit(1)
}

func gitRoot() (string, error) {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", fmt.Errorf("git rev-parse --show-toplevel failed: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func trackedFiles(root string) ([]string, error) {
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files failed: %w", err)
	}
	var files []string
	for _, name := range bytes.Split(out, []byte{0}) {
		if len(name) > 0 {
			files = append(files, string(name))
		}
	}
	return files, nil
}

func scan(root string, files []string) []violation {
	var violations []violation
	for _, rel := range files {
		if !audited(rel) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			fmt.Fprintf(os.Stderr, "audit-cjk: read %s: %v\n", rel, err)
			os.Exit(2)
		}
		for i, line := range strings.Split(string(data), "\n") {
			kind := detectCJK(line)
			if kind == "" {
				continue
			}
			violations = append(violations, violation{
				path: rel,
				line: i + 1,
				kind: kind,
				text: truncate(strings.TrimSpace(line)),
			})
		}
	}
	return violations
}

func audited(rel string) bool {
	for _, prefix := range skipPrefixes {
		if strings.HasPrefix(rel, prefix) {
			return false
		}
	}
	if auditNames[rel] {
		return true
	}
	return auditExts[path.Ext(rel)]
}

func detectCJK(line string) string {
	for _, r := range line {
		switch {
		case unicode.Is(unicode.Han, r):
			return "Han"
		case isCJKPunctuation(r):
			return "CJK punctuation"
		}
	}
	return ""
}

func isCJKPunctuation(r rune) bool {
	return (r >= 0x3000 && r <= 0x303f) ||
		(r >= 0xff01 && r <= 0xff5e) ||
		(r >= 0xffe0 && r <= 0xffef)
}

func truncate(s string) string {
	runes := []rune(s)
	if len(runes) <= maxTextRunes {
		return s
	}
	return string(runes[:maxTextRunes]) + "..."
}
