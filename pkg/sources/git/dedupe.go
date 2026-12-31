package git

import (
	"crypto/sha256"

	"github.com/trufflesecurity/trufflehog/v3/pkg/gitparse"
)

// changeKey identifies one file change: the same path going from the same old
// blob to the same new blob. Two commits with the same key produce the same diff.
type changeKey [16]byte

// newChangeKey returns the key for diff, or false when git did not give the new
// blob's full name.
func newChangeKey(diff *gitparse.Diff) (changeKey, bool) {
	if diff.BlobHash == "" {
		return changeKey{}, false
	}
	h := sha256.New()
	for _, field := range []string{diff.OldBlobHash, diff.BlobHash, diff.PathB} {
		h.Write([]byte(field))
		h.Write([]byte{0})
	}
	var key changeKey
	copy(key[:], h.Sum(nil))
	return key, true
}

// seenChanges remembers the file changes one repo scan has already scanned, so
// the copies on other branches and pull requests can be skipped. A nil
// *seenChanges skips nothing.
type seenChanges struct {
	// commits maps each change to the commit that scanned it, numbered in scan
	// order. The hunks of a change arrive one by one with the same key, so only a
	// different commit counts as a repeat.
	commits map[changeKey]int64
	// failed holds the changes that were not scanned in full. The next copy is
	// scanned, because it may hold a secret the failed one did not get to.
	failed  map[changeKey]struct{}
	skipped int
}

func newSeenChanges() *seenChanges {
	return &seenChanges{
		commits: make(map[changeKey]int64),
		failed:  make(map[changeKey]struct{}),
	}
}

// skip reports whether an earlier commit already scanned diff's change. If not,
// it records commit as the one scanning it.
func (s *seenChanges) skip(diff *gitparse.Diff, commit int64) bool {
	if s == nil {
		return false
	}
	key, ok := newChangeKey(diff)
	if !ok {
		return false
	}
	first, seen := s.commits[key]
	if seen && first == commit {
		return false
	}
	if _, failed := s.failed[key]; seen && !failed {
		s.skipped++
		return true
	}
	s.commits[key] = commit
	delete(s.failed, key)
	return false
}

// markFailed records that diff was not scanned in full.
func (s *seenChanges) markFailed(diff *gitparse.Diff) {
	if s == nil {
		return
	}
	if key, ok := newChangeKey(diff); ok {
		s.failed[key] = struct{}{}
	}
}
