// Package terraformcloud scans state files stored in HCP Terraform (formerly
// Terraform Cloud) and Terraform Enterprise. State holds every attribute of
// every managed resource in plain text, including values Terraform marks as
// sensitive, so it is a common place for credentials to end up.
package terraformcloud

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/handlers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/log"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

const (
	SourceType = sourcespb.SourceType_SOURCE_TYPE_TERRAFORM_CLOUD

	// DefaultEndpoint is HCP Terraform's public endpoint.
	DefaultEndpoint = "https://app.terraform.io"

	// httpTimeout bounds a whole request, including reading the body, so it
	// must leave room for downloading large state files.
	httpTimeout = 5 * 60
	maxRetries  = 5
)

type Source struct {
	name             string
	sourceID         sources.SourceID
	jobID            sources.JobID
	verify           bool
	concurrency      int
	token            string
	endpoint         *url.URL
	organizations    []string
	includeWorkspace []string
	excludeWorkspace []string
	allStateVersions bool
	client           *http.Client
	sources.Progress
}

// Ensure the Source satisfies the interfaces at compile time.
var (
	_ sources.Source                 = (*Source)(nil)
	_ sources.SourceUnitEnumChunker  = (*Source)(nil)
	_ sources.SourceUnitUnmarshaller = (*Source)(nil)
)

// Type returns the type of source.
// It is used for matching source types in configuration and job input.
func (s *Source) Type() sourcespb.SourceType {
	return SourceType
}

func (s *Source) SourceID() sources.SourceID {
	return s.sourceID
}

func (s *Source) JobID() sources.JobID {
	return s.jobID
}

// Init returns an initialized Terraform Cloud source.
func (s *Source) Init(ctx context.Context, name string, jobID sources.JobID, sourceID sources.SourceID, verify bool, connection *anypb.Any, concurrency int) error {
	s.name = name
	s.sourceID = sourceID
	s.jobID = jobID
	s.verify = verify
	s.concurrency = max(concurrency, 1)

	var conn sourcespb.TerraformCloud
	if err := anypb.UnmarshalTo(connection, &conn, proto.UnmarshalOptions{}); err != nil {
		return fmt.Errorf("error unmarshalling connection: %w", err)
	}

	switch conn.GetCredential().(type) {
	case *sourcespb.TerraformCloud_Token:
		s.token = conn.GetToken()
	}
	if s.token == "" {
		return errors.New("the Terraform Cloud source requires an API token")
	}
	log.RedactGlobally(s.token)

	endpoint, err := parseEndpoint(conn.GetEndpoint())
	if err != nil {
		return err
	}
	s.endpoint = endpoint

	for _, pattern := range append(conn.GetIncludeWorkspaces(), conn.GetExcludeWorkspaces()...) {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("invalid workspace pattern %q: %w", pattern, err)
		}
	}
	s.organizations = conn.GetOrganizations()
	s.includeWorkspace = conn.GetIncludeWorkspaces()
	s.excludeWorkspace = conn.GetExcludeWorkspaces()
	s.allStateVersions = conn.GetAllStateVersions()

	s.client = common.RetryableHTTPClientTimeout(httpTimeout,
		common.WithAPILogHooks("terraformcloud"),
		common.WithBackoff(rateLimitBackoff),
		common.WithMaxRetries(maxRetries),
	)
	s.client.CheckRedirect = checkRedirect

	ctx.Logger().V(1).Info("initialized Terraform Cloud source",
		"endpoint", s.endpoint.String(),
		"organizations", len(s.organizations),
		"include_workspaces", len(s.includeWorkspace),
		"exclude_workspaces", len(s.excludeWorkspace),
		"all_state_versions", s.allStateVersions,
		"concurrency", s.concurrency)

	return nil
}

func parseEndpoint(raw string) (*url.URL, error) {
	if raw == "" {
		raw = DefaultEndpoint
	}
	u, err := url.Parse(raw)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("invalid Terraform Cloud endpoint: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid Terraform Cloud endpoint %q: must be an http(s) URL", u.Redacted())
	}
	// The API token must not travel unencrypted beyond this machine.
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("invalid Terraform Cloud endpoint %q: must use https unless it is on localhost", u.Redacted())
	}
	u.User = nil
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

// isLoopback reports whether host is localhost or a loopback address.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// shouldScan applies the workspace include and exclude patterns.
func (s *Source) shouldScan(name string) bool {
	matches := func(patterns []string) bool {
		for _, p := range patterns {
			if ok, _ := path.Match(p, name); ok {
				return true
			}
		}
		return false
	}
	if len(s.includeWorkspace) > 0 && !matches(s.includeWorkspace) {
		return false
	}
	return !matches(s.excludeWorkspace)
}

// Enumerate implements the SourceUnitEnumerator interface. It reports one unit
// per workspace. An organization that cannot be listed is reported to the
// UnitReporter and the rest of the enumeration continues.
func (s *Source) Enumerate(ctx context.Context, reporter sources.UnitReporter) error {
	orgs := s.organizations
	if len(orgs) == 0 {
		listed, err := listAll[organization](ctx, s, "organizations", nil)
		if err != nil {
			return reporter.UnitErr(ctx, fmt.Errorf("failed to list organizations (organization and team tokens cannot list organizations; name them explicitly): %w", err))
		}
		for _, o := range listed {
			orgs = append(orgs, o.ID)
		}
		ctx.Logger().V(1).Info("listed organizations", "count", len(orgs))
	}

	for _, org := range orgs {
		if common.IsDone(ctx) {
			return ctx.Err()
		}
		ctx := context.WithValues(ctx, "organization", org)

		var found, skipped int
		err := forEachPage(ctx, s, "organizations/"+org+"/workspaces", nil, func(page []workspace) (bool, error) {
			for _, ws := range page {
				if !s.shouldScan(ws.Attributes.Name) {
					skipped++
					continue
				}
				found++
				unit := Workspace{ID: ws.ID, Name: ws.Attributes.Name, Organization: org}
				if err := reporter.UnitOk(ctx, unit); err != nil {
					return false, err
				}
			}
			return true, nil
		})
		ctx.Logger().V(1).Info("listed workspaces", "count", found, "skipped", skipped)
		if err != nil {
			if common.IsDone(ctx) {
				return ctx.Err()
			}
			if errors.Is(err, errNotFound) {
				err = errors.New("organization not found or not readable with this token")
			}
			if err := reporter.UnitErr(ctx, fmt.Errorf("failed to list workspaces of organization %q: %w", org, err)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ChunkUnit implements the SourceUnitChunker interface. It scans the state of
// a single workspace, reporting any failure against that workspace so the rest
// of the scan carries on.
func (s *Source) ChunkUnit(ctx context.Context, unit sources.SourceUnit, reporter sources.ChunkReporter) error {
	ws, ok := unit.(Workspace)
	if !ok {
		return fmt.Errorf("unsupported unit type: %T", unit)
	}
	ctx = context.WithValues(ctx, "workspace_id", ws.ID)

	// A unit rebuilt from its ID alone has no name or organization, which
	// the state version listing and the chunk metadata need.
	if ws.Name == "" || ws.Organization == "" {
		resolved, err := s.resolveWorkspace(ctx, ws.ID)
		if err != nil {
			return s.unitErr(ctx, reporter, fmt.Errorf("failed to look up workspace %q: %w", ws.ID, err))
		}
		ws = resolved
	}
	ctx = context.WithValues(ctx, "organization", ws.Organization, "workspace", ws.Name)

	if !s.allStateVersions {
		var resp single[stateVersion]
		err := s.getJSON(ctx, "workspaces/"+ws.ID+"/current-state-version", nil, &resp)
		if errors.Is(err, errNotFound) {
			// The API answers 404 both when there is no state yet and when
			// the token may not read it, so the two cannot be told apart.
			ctx.Logger().V(1).Info("skipping workspace: no current state, or the token cannot read it")
			return nil
		}
		if err != nil {
			return s.unitErr(ctx, reporter, fmt.Errorf("failed to get current state version of workspace %q: %w", ws.Display(), err))
		}
		return s.chunkStateVersion(ctx, ws, resp.Data, reporter)
	}

	query := url.Values{
		"filter[workspace][name]":    {ws.Name},
		"filter[organization][name]": {ws.Organization},
	}
	var count int
	err := forEachPage(ctx, s, "state-versions", query, func(page []stateVersion) (bool, error) {
		for _, sv := range page {
			count++
			if err := s.chunkStateVersion(ctx, ws, sv, reporter); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	ctx.Logger().V(2).Info("listed state versions", "count", count)
	if err != nil {
		return s.unitErr(ctx, reporter, fmt.Errorf("failed to list state versions of workspace %q: %w", ws.Display(), err))
	}
	return nil
}

// unitErr reports err unless the context was cancelled, in which case the
// failure is not a fault of the unit.
func (s *Source) unitErr(ctx context.Context, reporter sources.ChunkReporter, err error) error {
	if common.IsDone(ctx) {
		return ctx.Err()
	}
	return reporter.ChunkErr(ctx, err)
}

func (s *Source) resolveWorkspace(ctx context.Context, id string) (Workspace, error) {
	var resp single[workspace]
	if err := s.getJSON(ctx, "workspaces/"+id, nil, &resp); err != nil {
		return Workspace{}, err
	}
	ws := Workspace{ID: resp.Data.ID, Name: resp.Data.Attributes.Name}
	if org := resp.Data.Relationships.Organization.Data; org != nil {
		ws.Organization = org.ID
	}
	if ws.ID == "" || ws.Name == "" || ws.Organization == "" {
		return Workspace{}, errors.New("incomplete workspace response")
	}
	return ws, nil
}

// chunkStateVersion downloads one state version and sends its chunks to the
// reporter. A failed download is reported and nil returned, so the caller
// carries on with the next version.
func (s *Source) chunkStateVersion(ctx context.Context, ws Workspace, sv stateVersion, reporter sources.ChunkReporter) error {
	ctx = context.WithValues(ctx, "state_version_id", sv.ID, "serial", sv.Attributes.Serial)
	if common.IsDone(ctx) {
		return ctx.Err()
	}
	if sv.Attributes.HostedStateDownloadURL == "" {
		ctx.Logger().V(3).Info("skipping state version without downloadable state", "status", sv.Attributes.Status)
		return nil
	}

	ctx.Logger().V(3).Info("downloading state")
	body, err := s.download(ctx, sv.Attributes.HostedStateDownloadURL)
	if err != nil {
		return s.unitErr(ctx, reporter, fmt.Errorf("failed to download state version %s of workspace %q: %w", sv.ID, ws.Display(), err))
	}
	defer func() { _ = body.Close() }()

	var createdAt string
	if !sv.Attributes.CreatedAt.IsZero() {
		createdAt = sv.Attributes.CreatedAt.UTC().Format(time.RFC3339)
	}
	chunkSkel := &sources.Chunk{
		SourceName: s.name,
		SourceID:   s.SourceID(),
		SourceType: s.Type(),
		JobID:      s.JobID(),
		SourceMetadata: &source_metadatapb.MetaData{
			Data: &source_metadatapb.MetaData_TerraformCloud{
				TerraformCloud: &source_metadatapb.TerraformCloud{
					Organization:   ws.Organization,
					Workspace:      ws.Name,
					WorkspaceId:    ws.ID,
					StateVersionId: sv.ID,
					Serial:         sv.Attributes.Serial,
					RunId:          sv.runID(),
					CreatedAt:      createdAt,
					Link:           s.stateLink(ws, sv.ID),
				},
			},
		},
		SourceVerify: s.verify,
	}

	if err := handlers.HandleFile(ctx, body, chunkSkel, reporter); err != nil {
		return s.unitErr(ctx, reporter, fmt.Errorf("failed to scan state version %s of workspace %q: %w", sv.ID, ws.Display(), err))
	}
	return nil
}

// stateLink is the UI page of a state version.
func (s *Source) stateLink(ws Workspace, stateVersionID string) string {
	return s.endpoint.JoinPath("app", ws.Organization, "workspaces", ws.Name, "states", stateVersionID).String()
}

// Chunks emits chunks of bytes over a channel. It is used when the source
// manager is not running in unit mode. Whatever could be enumerated is
// scanned, and any enumeration failure, such as an invalid token, is then
// returned so the scan is not mistaken for a complete one.
func (s *Source) Chunks(ctx context.Context, chunksChan chan *sources.Chunk, _ ...sources.ChunkingTarget) error {
	var units []Workspace
	var enumErrs []error
	collector := sources.VisitorReporter{
		VisitUnit: func(_ context.Context, unit sources.SourceUnit) error {
			units = append(units, unit.(Workspace))
			return nil
		},
		VisitErr: func(ctx context.Context, err error) error {
			ctx.Logger().Error(err, "failed to enumerate workspaces")
			enumErrs = append(enumErrs, err)
			return nil
		},
	}
	if err := s.Enumerate(ctx, collector); err != nil {
		return err
	}
	ctx.Logger().V(1).Info("enumerated workspaces", "count", len(units))

	reporter := sources.ChanReporter{Ch: chunksChan}
	var scanned atomic.Int64
	var group errgroup.Group
	group.SetLimit(s.concurrency)
	for _, unit := range units {
		if common.IsDone(ctx) {
			break
		}
		group.Go(func() error {
			if err := s.ChunkUnit(ctx, unit, reporter); err != nil {
				return err
			}
			n := scanned.Add(1)
			s.SetProgressComplete(int(n), len(units), fmt.Sprintf("Scanned workspace %s", unit.Display()), "")
			return nil
		})
	}
	err := group.Wait()
	// A cancelled scan stopped early, so it must not be reported as complete.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		return err
	}

	s.SetProgressComplete(len(units), len(units), fmt.Sprintf("Done scanning source %s", s.name), "")
	if len(enumErrs) > 0 {
		return fmt.Errorf("failed to enumerate some workspaces: %w", errors.Join(enumErrs...))
	}
	return nil
}

// UnmarshalSourceUnit implements the SourceUnitUnmarshaller interface. It
// accepts the persisted envelope carrying unit_data (round-trips the unit
// exactly), the envelope without unit_data (rebuilt from id), and a bare
// Workspace.
func (s *Source) UnmarshalSourceUnit(data []byte) (sources.SourceUnit, error) {
	var envelope unitEnvelope
	if err := json.Unmarshal(data, &envelope); err == nil && envelope.Kind == string(SourceUnitKindWorkspace) {
		if envelope.UnitData != "" {
			if decoded, err := base64.StdEncoding.DecodeString(envelope.UnitData); err == nil {
				var unit Workspace
				if json.Unmarshal(decoded, &unit) == nil && unit.ID != "" {
					return unit, nil
				}
			}
		}
		if envelope.ID != "" {
			return Workspace{ID: envelope.ID}, nil
		}
	}

	var unit Workspace
	if err := json.Unmarshal(data, &unit); err != nil {
		return nil, err
	}
	if unit.ID == "" {
		return nil, errors.New("not a Terraform Cloud workspace unit")
	}
	return unit, nil
}
