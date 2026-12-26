package version

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestActionImageVersion runs the script in action.yml with stubbed commands and checks which image it starts.
func TestActionImageVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the command stubs are shell scripts")
	}

	const (
		releaseSHA  = "6c05c4a00b91aa542267d8e32a8254774799d68d"
		untaggedSHA = "de08ba546b29b41af0a67d8eb5e2e85f60182a3c"
		listTags    = "printf '%s\\trefs/tags/%s\\n' " +
			"1111111111111111111111111111111111111111 v3.93.7 " +
			releaseSHA + " v3.93.8 " +
			untaggedSHA + " nightly"
	)

	data, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	require.NoError(t, err)
	var action struct {
		Inputs map[string]struct{ Default string }
		Runs   struct{ Steps []struct{ Run string } }
	}
	require.NoError(t, yaml.Unmarshal(data, &action))
	require.Len(t, action.Runs.Steps, 1)

	tests := []struct {
		name     string
		ref      string // github.action_ref
		version  string // version input, empty when the user does not set it
		lsRemote string // stubbed git ls-remote
		hangs    bool   // git ls-remote answers after the time limit
		want     string
		wantWarn bool
	}{
		{name: "release tag", ref: "v3.93.8", lsRemote: "exit 1", want: "3.93.8"},
		{name: "release SHA", ref: releaseSHA, lsRemote: listTags, want: "3.93.8"},
		{name: "SHA without a release", ref: untaggedSHA, lsRemote: listTags, want: "latest", wantWarn: true},
		{name: "SHA lookup fails", ref: releaseSHA, lsRemote: "exit 128", want: "latest", wantWarn: true},
		{name: "SHA lookup hangs", ref: releaseSHA, lsRemote: listTags, hangs: true, want: "latest", wantWarn: true},
		{name: "branch", ref: "main", lsRemote: "exit 1", want: "latest"},
		{name: "local action", ref: "", lsRemote: "exit 1", want: "latest"},
		{name: "explicit latest", ref: releaseSHA, version: "latest", lsRemote: listTags, want: "latest"},
		{name: "explicit digest", ref: "v3.93.8", version: "3.94.1@sha256:c6ca", lsRemote: "exit 1", want: "3.94.1@sha256:c6ca"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script, lsRemote := action.Runs.Steps[0].Run, tt.lsRemote
			if tt.hangs {
				// Shorten the time limit to keep the test fast.
				script = strings.Replace(script, "read -r -t 30 ", "read -r -t 1 ", 1)
				lsRemote = "exec 2>/dev/null; sleep 3; " + lsRemote
			}

			bin := t.TempDir()
			for name, stub := range map[string]string{
				"docker": `echo "docker $*"`,
				"git":    `case "$*" in *ls-remote*) ` + lsRemote + ` ;; *) echo stub ;; esac`,
				"jq":     "",
			} {
				require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+stub+"\n"), 0o755))
			}

			version := tt.version
			if version == "" {
				version = strings.ReplaceAll(action.Inputs["version"].Default, "${{ github.action_ref }}", tt.ref)
			}
			// The flags GitHub uses for "shell: bash".
			cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"HEAD=HEAD", "BASE=", "ARGS=", "IMAGE=image", "VERSION="+version,
			)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))
			assert.Contains(t, string(out), " image:"+tt.want+" git ")
			assert.Equal(t, tt.wantWarn, strings.Contains(string(out), "::warning::"), string(out))
		})
	}
}
