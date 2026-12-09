package circleci

import (
	"bytes"
	"fmt"
	"io"
	"net/url"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// jobRef is where a chunk came from, for its metadata and link.
type jobRef struct {
	proj       project
	runNumber  int
	workflowID string
	jobNumber  int
}

func (s *Source) newChunk(ref jobRef, stepName string) *sources.Chunk {
	return &sources.Chunk{
		SourceType: s.Type(),
		SourceName: s.name,
		SourceID:   s.SourceID(),
		JobID:      s.JobID(),
		SourceMetadata: &source_metadatapb.MetaData{
			Data: &source_metadatapb.MetaData_Circleci{
				Circleci: &source_metadatapb.CircleCI{
					VcsType:     ref.proj.provider,
					Username:    ref.proj.References.Org.Attributes.Name,
					Repository:  ref.proj.Attributes.Name,
					BuildNumber: int64(ref.jobNumber),
					BuildStep:   stepName,
					Link:        jobLink(ref),
				},
			},
		},
		SourceVerify: s.verify,
	}
}

// jobLink builds the job's page in the CircleCI app, or the run's page when
// there is no job (the config). GitHub and Bitbucket projects use names in the
// URL, CircleCI-native projects use IDs.
func jobLink(ref jobRef) string {
	org, proj := ref.proj.References.Org.ID, ref.proj.ID
	provider := ref.proj.provider
	switch provider {
	case "github", "bitbucket":
		org, proj = ref.proj.References.Org.Attributes.Name, ref.proj.Attributes.Name
	default:
		provider = "circleci"
	}
	link := fmt.Sprintf("https://app.circleci.com/pipelines/%s/%s/%s/%d",
		provider, url.PathEscape(org), url.PathEscape(proj), ref.runNumber)
	if ref.workflowID == "" {
		return link
	}
	return fmt.Sprintf("%s/workflows/%s/jobs/%d", link, ref.workflowID, ref.jobNumber)
}

func (s *Source) chunk(ctx context.Context, ref jobRef, stepName string, data io.Reader, chunksChan chan *sources.Chunk) error {
	chunkReader := sources.NewChunkReader()
	for res := range chunkReader(ctx, data) {
		if err := res.Error(); err != nil {
			return err
		}
		chunk := s.newChunk(ref, stepName)
		chunk.Data = res.Bytes()
		if err := common.CancellableWrite(ctx, chunksChan, chunk); err != nil {
			return err
		}
	}

	return nil
}

func removeCircleSha1Line(input []byte) []byte {
	// Split the input slice into a slice of lines.
	lines := bytes.Split(input, []byte("\n"))

	// Iterate over the lines and add the ones that don't contain "CIRCLE_SHA1=" to the result slice.
	result := make([][]byte, 0, len(lines))
	for _, line := range lines {
		if !bytes.Contains(line, []byte("CIRCLE_SHA1=")) {
			result = append(result, line)
		}
	}

	// Join the lines in the result slice and return the resulting slice.
	return bytes.Join(result, []byte("\n"))
}
