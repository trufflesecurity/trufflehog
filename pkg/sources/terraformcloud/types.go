package terraformcloud

import "time"

// The HCP Terraform API follows JSON:API. Only the fields the source uses are
// decoded.

// pagination is the meta.pagination block of a list response.
type pagination struct {
	CurrentPage int  `json:"current-page"`
	NextPage    *int `json:"next-page"`
	TotalPages  int  `json:"total-pages"`
}

// listPage is one page of a list: {"data": [...], "meta": {"pagination": ...}}.
type listPage[T any] struct {
	Data []T `json:"data"`
	Meta struct {
		Pagination pagination `json:"pagination"`
	} `json:"meta"`
}

// single is a response holding one resource: {"data": {...}}.
type single[T any] struct {
	Data T `json:"data"`
}

type organization struct {
	ID string `json:"id"`
}

type relationshipData struct {
	Data *struct {
		ID string `json:"id"`
	} `json:"data"`
}

type workspace struct {
	ID         string `json:"id"`
	Attributes struct {
		Name string `json:"name"`
	} `json:"attributes"`
	Relationships struct {
		Organization relationshipData `json:"organization"`
	} `json:"relationships"`
}

type stateVersion struct {
	ID         string `json:"id"`
	Attributes struct {
		Serial    int64     `json:"serial"`
		Status    string    `json:"status"`
		CreatedAt time.Time `json:"created-at"`
		// HostedStateDownloadURL serves the raw state file. It is empty while
		// the state is pending upload or after its data has been deleted.
		HostedStateDownloadURL string `json:"hosted-state-download-url"`
	} `json:"attributes"`
	Relationships struct {
		Run relationshipData `json:"run"`
	} `json:"relationships"`
}

func (s stateVersion) runID() string {
	if s.Relationships.Run.Data == nil {
		return ""
	}
	return s.Relationships.Run.Data.ID
}
