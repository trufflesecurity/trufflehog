package cleantemp

import (
	"errors"
	"fmt"
	regexp "github.com/wasilibs/go-re2"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mitchellh/go-ps"

	logContext "github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

const (
	defaultExecPath             = "trufflehog"
	defaultArtifactPrefixFormat = "%s-%d-"
)

// MkdirTemp returns a temporary directory path formatted as:
// trufflehog-<pid>-<randint>
func MkdirTemp() (string, error) {
	pid := os.Getpid()
	tmpdir := fmt.Sprintf(defaultArtifactPrefixFormat, defaultExecPath, pid)
	dir, err := os.MkdirTemp(os.TempDir(), tmpdir)
	if err != nil {
		return "", err
	}
	return dir, nil
}

// MkdirTempOutside creates a temporary directory with the standard
// trufflehog-<pid>-<randint> name in the first candidate base directory that
// is not inside excluded. This keeps a clone destination out of a local source
// repository when the system temp dir is bind-mounted over that repository.
func MkdirTempOutside(excluded string) (string, error) {
	prefix := fmt.Sprintf(defaultArtifactPrefixFormat, defaultExecPath, os.Getpid())
	var errs []error
	for _, base := range tempDirCandidates(excluded) {
		dir, err := os.MkdirTemp(base, prefix)
		if err == nil {
			return dir, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return "", fmt.Errorf("no temporary directory outside %q is available", excluded)
	}
	return "", errors.Join(errs...)
}

// tempDirCandidates returns candidate base directories in preference order,
// omitting duplicates and any directory that resolves inside excluded.
func tempDirCandidates(excluded string) []string {
	seen := make(map[string]bool)
	var candidates []string
	add := func(dir string) {
		if dir == "" || pathWithin(dir, excluded) {
			return
		}
		key := dir
		if resolved, err := resolvePath(dir); err == nil {
			key = resolved
		}
		if seen[key] {
			return
		}
		seen[key] = true
		candidates = append(candidates, dir)
	}
	add(os.TempDir())
	// /var/tmp is a conventional second temp location on Unix and is
	// typically outside a repository mounted at /tmp. Where it does not
	// exist or is not writable, the next candidate is used.
	add("/var/tmp")
	if home, err := os.UserHomeDir(); err == nil {
		add(home)
	}
	add(filepath.Dir(os.TempDir()))
	return candidates
}

// resolvePath returns an absolute, symlink-resolved path when possible,
// falling back to filepath.Abs if the path does not yet exist.
func resolvePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	return abs, nil
}

// pathWithin reports whether child is equal to or nested under parent. An
// empty parent matches nothing.
func pathWithin(child, parent string) bool {
	if parent == "" {
		return false
	}
	childAbs, err := resolvePath(child)
	if err != nil {
		return false
	}
	parentAbs, err := resolvePath(parent)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(parentAbs, childAbs)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// IsTempDir reports whether path is a temporary trufflehog directory created
// by MkdirTemp or MkdirTempOutside in one of the candidate temp bases.
func IsTempDir(path string) bool {
	if !trufflehogRE.MatchString(filepath.Base(path)) {
		return false
	}
	dir, err := resolvePath(filepath.Dir(path))
	if err != nil {
		return false
	}
	for _, base := range tempDirCandidates("") {
		baseResolved, err := resolvePath(base)
		if err != nil {
			continue
		}
		if dir == baseResolved {
			return true
		}
	}
	return false
}

// Unlike MkdirTemp, we only want to generate the filename string.
// The tempfile creation in trufflehog we're interested in
// is generally handled by "github.com/trufflesecurity/disk-buffer-reader"
func MkFilename() string {
	pid := os.Getpid()
	filename := fmt.Sprintf(defaultArtifactPrefixFormat, defaultExecPath, pid)
	return filename
}

// Only compile during startup.
var trufflehogRE = regexp.MustCompile(`^trufflehog-\d+-\d+$`)

// CleanTempArtifacts deletes orphaned temp directories and files that do not contain running PID values.
func CleanTempArtifacts(ctx logContext.Context) error {
	executablePath, err := os.Executable()
	if err != nil {
		executablePath = defaultExecPath
	}
	execName := filepath.Base(executablePath)

	var pids []string
	procs, err := ps.Processes()
	if err != nil {
		return fmt.Errorf("error getting jobs PIDs: %w", err)
	}

	for _, proc := range procs {
		if proc.Executable() == execName {
			pids = append(pids, strconv.Itoa(proc.Pid()))
		}
	}

	if len(pids) == 0 {
		ctx.Logger().V(5).Info("No trufflehog processes were found")
		return nil
	}

	for _, tempDir := range tempDirCandidates("") {
		dir, err := os.Open(tempDir)
		if err != nil {
			continue
		}

		for {
			entries, err := dir.ReadDir(1) // read only one entry
			if err != nil {
				if err == io.EOF {
					break
				}
				continue
			}
			entry := entries[0]

			if trufflehogRE.MatchString(entry.Name()) {

				// Mark these artifacts initially as ones that should be deleted.
				shouldDelete := true
				// Check if the name matches any live PIDs.
				// Potential race condition here if a PID is started and creates tmp data after the initial check.
				for _, pidval := range pids {
					if strings.Contains(entry.Name(), fmt.Sprintf("-%s-", pidval)) {
						shouldDelete = false
						break
					}
				}

				if shouldDelete {
					path := filepath.Join(tempDir, entry.Name())
					isDir := entry.IsDir()
					if isDir {
						err = os.RemoveAll(path)
					} else {
						err = os.Remove(path)
					}
					if err != nil {
						_ = dir.Close()
						return fmt.Errorf("error deleting temp artifact (dir: %v) %s: %w", isDir, path, err)
					}

					ctx.Logger().V(4).Info("Deleted orphaned temp artifact", "artifact", path)
				}
			}
		}
		_ = dir.Close()
	}

	return nil
}

// CleanTempDirsForLegacyJSON removes all directories that start with "trufflehog-"
// from either the provided clonePath (if not empty) or the OS temp directory.
func CleanTempDirsForLegacyJSON(baseDir string) error {
	// If no custom clone path was provided, clean repos from the OS temp directory
	// since that's where they were cloned during the scan.
	if baseDir == "" {
		baseDir = os.TempDir()
	}

	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "trufflehog-") {
			fullPath := filepath.Join(baseDir, entry.Name())
			if err := os.RemoveAll(fullPath); err != nil {
				return err
			}
		}
	}

	return nil
}
