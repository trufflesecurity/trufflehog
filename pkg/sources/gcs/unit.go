package gcs

import (
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// SourceUnitKindBucket matches the S3 source's kind, so hosts can treat
// buckets from either object store the same way.
const SourceUnitKindBucket sources.SourceUnitKind = "bucket"

// GCSSourceUnit is a bucket, the unit the GCS source enumerates.
type GCSSourceUnit struct {
	Bucket string `json:"bucket"`
}

var _ sources.SourceUnit = GCSSourceUnit{}

// SourceUnitID returns the bucket name. GCS bucket names are globally unique,
// so the project ID is not needed to tell units apart.
func (u GCSSourceUnit) SourceUnitID() (string, sources.SourceUnitKind) {
	return u.Bucket, SourceUnitKindBucket
}

func (u GCSSourceUnit) Display() string {
	return u.Bucket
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
