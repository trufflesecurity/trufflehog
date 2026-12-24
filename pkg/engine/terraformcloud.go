package engine

import (
	"runtime"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/sourcespb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources/terraformcloud"
)

// TerraformCloudConfig configures a scan of HCP Terraform (Terraform Cloud)
// or Terraform Enterprise state.
type TerraformCloudConfig struct {
	Endpoint          string
	Token             string
	Organizations     []string
	IncludeWorkspaces []string
	ExcludeWorkspaces []string
	AllStateVersions  bool
}

// ScanTerraformCloud scans the state files of HCP Terraform workspaces.
func (e *Engine) ScanTerraformCloud(ctx context.Context, cfg TerraformCloudConfig) (sources.JobProgressRef, error) {
	connection := &sourcespb.TerraformCloud{
		Endpoint:          cfg.Endpoint,
		Credential:        &sourcespb.TerraformCloud_Token{Token: cfg.Token},
		Organizations:     cfg.Organizations,
		IncludeWorkspaces: cfg.IncludeWorkspaces,
		ExcludeWorkspaces: cfg.ExcludeWorkspaces,
		AllStateVersions:  cfg.AllStateVersions,
	}

	var conn anypb.Any
	if err := anypb.MarshalFrom(&conn, connection, proto.MarshalOptions{}); err != nil {
		ctx.Logger().Error(err, "failed to marshal Terraform Cloud connection")
		return sources.JobProgressRef{}, err
	}

	sourceName := "trufflehog - terraform cloud"
	sourceID, jobID, _ := e.sourceManager.GetIDs(ctx, sourceName, terraformcloud.SourceType)
	ctx = withSourceFields(ctx, sourceName, terraformcloud.SourceType, sourceID, jobID)

	tfcSource := &terraformcloud.Source{}
	if err := tfcSource.Init(ctx, sourceName, jobID, sourceID, true, &conn, runtime.NumCPU()); err != nil {
		return sources.JobProgressRef{}, err
	}
	return e.sourceManager.EnumerateAndScan(ctx, sourceName, tfcSource)
}
