package circleci

import (
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/go-errors/errors"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/log"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

const (
	SourceType = sourcespb.SourceType_SOURCE_TYPE_CIRCLECI

	// maxRunAge limits how far back runs are scanned unless all history is
	// asked for. Old runs are mostly past CircleCI's output retention anyway.
	maxRunAge = 90 * 24 * time.Hour
)

type Source struct {
	name           string
	token          string
	sourceId       sources.SourceID
	jobId          sources.JobID
	verify         bool
	allOrgProjects bool
	allHistory     bool
	jobPool        *errgroup.Group
	sources.Progress
	client *http.Client
	sources.CommonSourceUnitUnmarshaller
}

// Ensure the Source satisfies the interfaces at compile time.
var _ sources.Source = (*Source)(nil)

var _ sources.SourceUnitUnmarshaller = (*Source)(nil)

// Type returns the type of source.
// It is used for matching source types in configuration and job input.
func (s *Source) Type() sourcespb.SourceType {
	return SourceType
}

func (s *Source) SourceID() sources.SourceID {
	return s.sourceId
}

func (s *Source) JobID() sources.JobID {
	return s.jobId
}

// Init returns an initialized CircleCI source.
func (s *Source) Init(ctx context.Context, name string, jobId sources.JobID, sourceId sources.SourceID, verify bool, connection *anypb.Any, concurrency int) error {
	s.name = name
	s.sourceId = sourceId
	s.jobId = jobId
	s.verify = verify
	s.jobPool = &errgroup.Group{}
	s.jobPool.SetLimit(concurrency)
	s.client = common.RetryableHTTPClientTimeout(30, common.WithAPILogHooks("circleci"))

	var conn sourcespb.CircleCI
	if err := anypb.UnmarshalTo(connection, &conn, proto.UnmarshalOptions{}); err != nil {
		return errors.WrapPrefix(err, "error unmarshalling connection", 0)
	}

	authType := "none"
	switch conn.Credential.(type) {
	case *sourcespb.CircleCI_Token:
		s.token = conn.GetToken()
		log.RedactGlobally(s.token)
		authType = "token"
	}
	s.allOrgProjects = conn.GetAllOrgProjects()
	s.allHistory = conn.GetAllHistory()

	ctx.Logger().V(1).Info("CircleCI source initialized", "auth_type", authType, "concurrency", concurrency,
		"all_org_projects", s.allOrgProjects, "all_history", s.allHistory)

	return nil
}

// Chunks emits chunks of bytes over a channel.
func (s *Source) Chunks(ctx context.Context, chunksChan chan *sources.Chunk, _ ...sources.ChunkingTarget) error {
	projects, err := s.listProjects(ctx)
	if err != nil {
		return fmt.Errorf("error getting projects: %w", err)
	}

	var since time.Time
	if !s.allHistory {
		since = time.Now().Add(-maxRunAge)
	}

	var countOfProjectsScanned atomic.Uint64
	scanErrs := sources.NewScanErrors()
	var total scanStats

	for _, proj := range projects {
		projectCtx := context.WithValues(ctx, "repository_name", proj.Attributes.Name, "org_name", proj.References.Org.Attributes.Name)

		s.jobPool.Go(func() error {
			projectCtx.Logger().V(2).Info("Scanning project")
			ps := &projectScan{proj: proj, since: since, chunks: chunksChan, errs: scanErrs, stats: &scanStats{}}
			if err := s.scanProject(projectCtx, ps); err != nil {
				projectCtx.Logger().Error(err, "Failed to list runs for project")
				scanErrs.Add(err)
			}
			total.add(ps.stats)

			scanCount := countOfProjectsScanned.Add(1)
			s.SetProgressComplete(
				int(scanCount),
				len(projects),
				fmt.Sprintf("Scanned %d/%d projects", scanCount, len(projects)),
				"", // resumption is not supported yet, see the README
			)

			projectCtx.Logger().V(2).Info("Finished scanning project",
				append([]any{"scanned", scanCount, "total", len(projects)}, ps.stats.logValues()...)...)

			return nil
		})
	}

	_ = s.jobPool.Wait()

	ctx.Logger().Info("Finished scanning CircleCI", append([]any{"projects", len(projects)}, total.logValues()...)...)
	if scanErrs.Count() > 0 {
		ctx.Logger().Error(scanErrs.Errors(), "Failed to scan some projects", "error_count", scanErrs.Count())
	}

	return nil
}

// listProjects lists the followed projects, or every project in the user's
// orgs when allOrgProjects is set. Each project gets its org's VCS provider.
func (s *Source) listProjects(ctx context.Context) ([]project, error) {
	ctx.Logger().V(1).Info("Listing projects", "all_org_projects", s.allOrgProjects)

	orgs, err := listAll[org](ctx, s, "/orgs", url.Values{"page[limit]": {"50"}})
	if err != nil {
		return nil, fmt.Errorf("listing orgs: %w", err)
	}
	providers := make(map[string]string, len(orgs))
	for _, o := range orgs {
		if o.Attributes.VCS != nil {
			providers[o.ID] = o.Attributes.VCS.Provider
		}
	}

	var projects []project
	if s.allOrgProjects {
		for _, o := range orgs {
			orgProjects, err := listAll[project](ctx, s, "/projects", url.Values{"filter[org_id]": {o.ID}, "page[limit]": {"50"}})
			if err != nil {
				return nil, fmt.Errorf("listing projects of org %s: %w", o.Attributes.Name, err)
			}
			projects = append(projects, orgProjects...)
		}
	} else {
		projects, err = listAll[project](ctx, s, "/projects", url.Values{"filter[following]": {"true"}, "page[limit]": {"50"}})
		if err != nil {
			return nil, err
		}
	}

	for i := range projects {
		projects[i].provider = providers[projects[i].References.Org.ID]
	}

	ctx.Logger().V(1).Info("Listed projects", "count", len(projects), "orgs", len(orgs))

	return projects, nil
}
