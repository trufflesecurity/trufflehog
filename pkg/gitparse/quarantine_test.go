package gitparse

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
)

func TestRepoPathQuarantineEnumerationErrorFailsClosed(t *testing.T) {
	t.Setenv("GIT_QUARANTINE_PATH", t.TempDir())
	notARepo := t.TempDir()

	p := NewParser()
	_, err := p.RepoPath(context.Background(), notARepo, "", "", nil, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "failed to enumerate quarantined commits")
}
