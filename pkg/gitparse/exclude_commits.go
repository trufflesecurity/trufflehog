package gitparse

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// IsValidCommitOID reports whether s is a full Git commit object ID
// (40 hexadecimal characters for SHA-1 or 64 hexadecimal characters for SHA-256).
func IsValidCommitOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// LoadExcludedCommitsFile reads a file containing one full Git commit OID per line.
// Blank lines, comment lines starting with '#', surrounding whitespace, and duplicate
// entries are ignored. Hex case is normalized to lowercase.
//
// Returns an error if the file cannot be read or if any non-empty, non-comment line
// is not a valid 40- or 64-character hexadecimal commit OID (including the 1-based line number).
func LoadExcludedCommitsFile(path string) (map[string]struct{}, error) {
	if path == "" {
		return nil, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open exclude commits file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	excluded := make(map[string]struct{})
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !IsValidCommitOID(line) {
			return nil, fmt.Errorf("invalid commit OID in %q at line %d: %q (expected 40- or 64-character hex OID)", path, lineNum, line)
		}
		excluded[strings.ToLower(line)] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read exclude commits file %q: %w", path, err)
	}
	if len(excluded) == 0 {
		return nil, nil
	}
	return excluded, nil
}
