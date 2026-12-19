package terraformcloud

import (
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

const SourceUnitKindWorkspace sources.SourceUnitKind = "workspace"

// Workspace is the source unit the Terraform Cloud source enumerates. Its ID
// is the workspace ID (ws-...), which is stable across renames.
type Workspace struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitempty"`
	Organization string `json:"organization,omitempty"`
}

var _ sources.SourceUnit = Workspace{}

func (w Workspace) SourceUnitID() (string, sources.SourceUnitKind) {
	return w.ID, SourceUnitKindWorkspace
}

// Display returns organization/workspace, or the ID when the unit was
// rebuilt from its ID alone.
func (w Workspace) Display() string {
	if w.Name == "" || w.Organization == "" {
		return w.ID
	}
	return w.Organization + "/" + w.Name
}

// unitEnvelope is the JSON shape a host application persists for an
// enumerated unit between an enumerate pass and a later scan pass: the
// SourceUnit proto marshalled with encoding/json, where unit_data carries the
// original unit as base64-encoded bytes.
type unitEnvelope struct {
	ID       string `json:"id"`
	Kind     string `json:"kind,omitempty"`
	Display  string `json:"display,omitempty"`
	UnitData string `json:"unit_data,omitempty"`
}
