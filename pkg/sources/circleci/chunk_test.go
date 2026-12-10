package circleci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRemoveCircleSha1Line(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "removes line containing CIRCLE_SHA1",
			input: "export PATH=/usr/bin\nexport CIRCLE_SHA1=abcdef123456\necho done",
			want:  "export PATH=/usr/bin\necho done",
		},
		{
			name:  "no CIRCLE_SHA1 line present",
			input: "line one\nline two",
			want:  "line one\nline two",
		},
		{
			name:  "removes multiple CIRCLE_SHA1 lines",
			input: "a\nCIRCLE_SHA1=111\nb\nCIRCLE_SHA1=222\nc",
			want:  "a\nb\nc",
		},
		{
			name:  "empty input",
			input: "",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := removeCircleSha1Line([]byte(tt.input))
			assert.Equal(t, tt.want, string(got))
		})
	}
}

func TestJobLink(t *testing.T) {
	ref := jobRef{runNumber: 3, workflowID: "w1", jobNumber: 9}
	ref.proj.ID = "p1"
	ref.proj.Attributes.Name = "app"
	ref.proj.References.Org.ID = "o1"
	ref.proj.References.Org.Attributes.Name = "org"

	ref.proj.provider = "bitbucket"
	assert.Equal(t, "https://app.circleci.com/pipelines/bitbucket/org/app/3/workflows/w1/jobs/9", jobLink(ref))

	// Orgs with no VCS provider, like CircleCI-native ones, use IDs.
	ref.proj.provider = ""
	assert.Equal(t, "https://app.circleci.com/pipelines/circleci/o1/p1/3/workflows/w1/jobs/9", jobLink(ref))
}
