package circleci

import "time"

// listPage is one page of a v3 list: {"data": [...], "page": {"next": ...}}.
type listPage[T any] struct {
	Data []T `json:"data"`
	Page struct {
		Next *string `json:"next"`
	} `json:"page"`
}

type org struct {
	ID         string `json:"id"`
	Attributes struct {
		Name string `json:"name"`
		VCS  *struct {
			Provider string `json:"provider"`
		} `json:"vcs"`
	} `json:"attributes"`
}

type project struct {
	ID         string `json:"id"`
	Attributes struct {
		Name string `json:"name"`
	} `json:"attributes"`
	References struct {
		Org struct {
			ID         string `json:"id"`
			Attributes struct {
				Name string `json:"name"`
			} `json:"attributes"`
		} `json:"org"`
	} `json:"references"`

	// provider is the org's VCS provider, filled in from the org list.
	provider string
}

type run struct {
	ID         string `json:"id"`
	Attributes struct {
		Number    int       `json:"number"`
		CreatedAt time.Time `json:"created_at"`
	} `json:"attributes"`
}

type workflow struct {
	ID string `json:"id"`
}

type job struct {
	ID         string `json:"id"`
	Attributes struct {
		Name    string  `json:"name"`
		Number  int     `json:"number"`
		Outcome *string `json:"outcome"`
	} `json:"attributes"`
}

type jobDetail struct {
	Data struct {
		Attributes struct {
			ParallelExecutions []struct {
				Steps []step `json:"steps"`
			} `json:"parallel_executions"`
		} `json:"attributes"`
	} `json:"data"`
}

type step struct {
	Num         int     `json:"num"`
	Name        string  `json:"name"`
	Command     *string `json:"command"`
	StdoutBytes *int    `json:"stdout_bytes"`
	StderrBytes *int    `json:"stderr_bytes"`
}

type artifact struct {
	Attributes struct {
		Path string `json:"path"`
		URL  string `json:"url"`
	} `json:"attributes"`
}

// pipelineConfig is the v2 config of a run. Only the source is scanned. The
// compiled config repeats it with orbs expanded.
type pipelineConfig struct {
	Source string `json:"source"`
}
