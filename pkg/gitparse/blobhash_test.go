package gitparse

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBlobHashesFromIndexLine(t *testing.T) {
	const (
		sha1   = "3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f"
		old1   = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
		sha256 = "3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f3c4d5e6f708192a3b4c5d6e7"
		zeros  = "0000000000000000000000000000000000000000"
	)
	tests := map[string]struct {
		line    string
		wantOld string
		wantNew string
	}{
		"modified with mode":   {"index " + old1 + ".." + sha1 + " 100644", old1, sha1},
		"new file, no mode":    {"index " + zeros + ".." + sha1, "", sha1},
		"sha256 repo":          {"index " + sha256 + ".." + sha256, sha256, sha256},
		"deleted file":         {"index " + sha1 + ".." + zeros, sha1, ""},
		"short names":          {"index 1a2b3c4..3c4d5e6 100644", "", ""},
		"no range":             {"index " + sha1, "", ""},
		"not hex":              {"index " + zeros + ".." + "zz" + sha1[2:], "", ""},
		"uppercase is not git": {"index " + zeros + ".." + "3C" + sha1[2:], "", ""},
		"nothing after index":  {"index  ", "", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			gotOld, gotNew := blobHashesFromIndexLine([]byte(tt.line))
			assert.Equal(t, tt.wantOld, gotOld, "old")
			assert.Equal(t, tt.wantNew, gotNew, "new")
		})
	}
}
