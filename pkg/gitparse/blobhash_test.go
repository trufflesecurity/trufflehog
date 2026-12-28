package gitparse

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBlobHashFromIndexLine(t *testing.T) {
	const (
		sha1   = "3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f"
		sha256 = "3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f3c4d5e6f708192a3b4c5d6e7"
		zeros  = "0000000000000000000000000000000000000000"
	)
	tests := map[string]struct {
		line string
		want string
	}{
		"modified with mode":   {"index " + zeros[:39] + "1.." + sha1 + " 100644", sha1},
		"new file, no mode":    {"index " + zeros + ".." + sha1, sha1},
		"sha256 repo":          {"index " + sha256 + ".." + sha256, sha256},
		"deleted file":         {"index " + sha1 + ".." + zeros, ""},
		"short names":          {"index 1a2b3c4..3c4d5e6 100644", ""},
		"no range":             {"index " + sha1, ""},
		"not hex":              {"index " + zeros + ".." + "zz" + sha1[2:], ""},
		"uppercase is not git": {"index " + zeros + ".." + "3C" + sha1[2:], ""},
		"nothing after index":  {"index  ", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, blobHashFromIndexLine([]byte(tt.line)))
		})
	}
}
