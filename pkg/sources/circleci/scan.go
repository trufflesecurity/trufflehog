package circleci

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-errors/errors"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/handlers"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// maxArtifactSize skips large artifacts, which are mostly build output.
const maxArtifactSize = 10 * 1024 * 1024

// projectScan holds what every step of one project's walk shares.
type projectScan struct {
	proj   project
	since  time.Time // zero means all history
	chunks chan *sources.Chunk
	errs   *sources.ScanErrors
	stats  *scanStats
}

// scanStats counts what a scan did, for the finish lines.
type scanStats struct {
	runs, configs, jobs, outputs, expired, artifacts atomic.Int64
}

func (st *scanStats) add(o *scanStats) {
	st.runs.Add(o.runs.Load())
	st.configs.Add(o.configs.Load())
	st.jobs.Add(o.jobs.Load())
	st.outputs.Add(o.outputs.Load())
	st.expired.Add(o.expired.Load())
	st.artifacts.Add(o.artifacts.Load())
}

func (st *scanStats) logValues() []any {
	return []any{"runs", st.runs.Load(), "configs", st.configs.Load(), "jobs", st.jobs.Load(), "outputs", st.outputs.Load(),
		"expired_skipped", st.expired.Load(), "artifacts", st.artifacts.Load()}
}

// scanProject walks a project's runs newest first, down to ps.since, and
// scans every job of every workflow in them.
func (s *Source) scanProject(ctx context.Context, ps *projectScan) error {
	err := forEachPage(ctx, s, "/runs", url.Values{"filter[project_id]": {ps.proj.ID}, "page[limit]": {"20"}}, func(runs []run) (bool, error) {
		for _, r := range runs {
			// Runs come newest first, so the first one past the cutoff ends the walk.
			if !ps.since.IsZero() && r.Attributes.CreatedAt.Before(ps.since) {
				ctx.Logger().V(4).Info("Stopping at run cutoff", "run_number", r.Attributes.Number,
					"created_at", r.Attributes.CreatedAt, "cutoff", ps.since)
				return false, nil
			}
			ps.stats.runs.Add(1)

			runCtx := context.WithValues(ctx, "run_number", r.Attributes.Number)
			if err := s.scanRun(runCtx, ps, r); err != nil {
				runCtx.Logger().Error(err, "Failed to scan run")
				ps.errs.Add(err)
			}
		}
		return true, nil
	})
	if errors.Is(err, errNotFound) {
		ctx.Logger().V(4).Info("Skipping project", "reason", "not found")
		return nil
	}

	return err
}

func (s *Source) scanRun(ctx context.Context, ps *projectScan, r run) error {
	workflows, err := listAll[workflow](ctx, s, "/workflows", url.Values{"filter[run_id]": {r.ID}, "page[limit]": {"20"}})
	if err != nil {
		return fmt.Errorf("listing workflows: %w", err)
	}
	ctx.Logger().V(3).Info("Scanning run", "created_at", r.Attributes.CreatedAt, "workflows", len(workflows))

	s.scanConfig(ctx, ps, r)

	for _, wf := range workflows {
		wfCtx := context.WithValues(ctx, "workflow_id", wf.ID)
		jobs, err := listAll[job](wfCtx, s, "/jobs", url.Values{"filter[workflow_id]": {wf.ID}})
		if err != nil {
			wfCtx.Logger().Error(err, "Failed to list jobs for workflow")
			ps.errs.Add(err)
			continue
		}

		for _, j := range jobs {
			// A job that never ran has no output, and its detail returns 404.
			if j.Attributes.Outcome != nil && *j.Attributes.Outcome == "not_run" {
				wfCtx.Logger().V(4).Info("Skipping job", "job_number", j.Attributes.Number, "job_name", j.Attributes.Name, "reason", "not run")
				continue
			}
			ps.stats.jobs.Add(1)
			ref := jobRef{proj: ps.proj, runNumber: r.Attributes.Number, workflowID: wf.ID, jobNumber: j.Attributes.Number}
			jobCtx := context.WithValues(wfCtx, "job_number", j.Attributes.Number, "job_name", j.Attributes.Name)
			s.scanJob(jobCtx, ps, ref, j.ID)
		}
	}

	return nil
}

// scanJob scans each step's command, stdout and stderr in every parallel
// execution of a job, then the job's artifacts.
func (s *Source) scanJob(ctx context.Context, ps *projectScan, ref jobRef, jobID string) {
	ctx.Logger().V(5).Info("Fetching job")
	var detail jobDetail
	err := s.getJSON(ctx, "/jobs/"+jobID, nil, &detail)
	if errors.Is(err, errNotFound) {
		ctx.Logger().V(4).Info("Skipping job", "reason", "not found")
		return
	}
	if err != nil {
		ctx.Logger().Error(err, "Failed to get job")
		ps.errs.Add(err)
		return
	}

	executions := detail.Data.Attributes.ParallelExecutions
	steps, outputs := 0, 0
	for _, exec := range executions {
		steps += len(exec.Steps)
		for _, st := range exec.Steps {
			outputs += hasOutput(st.StdoutBytes) + hasOutput(st.StderrBytes)
		}
	}
	// Streams with no bytes are never fetched, so outputs is less than twice steps.
	ctx.Logger().V(3).Info("Scanning job", "executions", len(executions), "steps", steps, "outputs", outputs)

	for execution, exec := range executions {
		for _, st := range exec.Steps {
			// Every execution runs the same command, so scan it once.
			if execution == 0 && st.Command != nil && *st.Command != "" {
				if err := s.chunk(ctx, ref, st.Name+" (command)", strings.NewReader(*st.Command), ps.chunks); err != nil {
					ctx.Logger().Error(err, "Failed to chunk step command", "step", st.Name)
					ps.errs.Add(err)
				}
			}

			s.scanStepOutput(ctx, ps, ref, jobID, execution, st, "stdout", st.StdoutBytes)
			s.scanStepOutput(ctx, ps, ref, jobID, execution, st, "stderr", st.StderrBytes)
		}
	}

	// A job with no executions, such as a release job, has no artifacts.
	if len(executions) > 0 {
		s.scanArtifacts(ctx, ps, ref, jobID)
	}
}

// scanConfig scans the config source a run was started with. It comes from
// the v2 API, since v3 only returns the config's file path.
func (s *Source) scanConfig(ctx context.Context, ps *projectScan, r run) {
	var cfg pipelineConfig
	err := s.getJSONFrom(ctx, v2BaseURL, "/pipeline/"+r.ID+"/config", nil, &cfg)
	if errors.Is(err, errNotFound) {
		ctx.Logger().V(4).Info("Skipping config", "reason", "not found")
		return
	}
	if err != nil {
		ctx.Logger().Error(err, "Failed to get config")
		ps.errs.Add(err)
		return
	}
	if cfg.Source == "" {
		ctx.Logger().V(4).Info("Skipping config", "reason", "empty")
		return
	}

	ps.stats.configs.Add(1)
	ref := jobRef{proj: ps.proj, runNumber: r.Attributes.Number}
	if err := s.chunk(ctx, ref, "config", strings.NewReader(cfg.Source), ps.chunks); err != nil {
		ctx.Logger().Error(err, "Failed to chunk config")
		ps.errs.Add(err)
	}
}

func hasOutput(size *int) int {
	if size == nil || *size == 0 {
		return 0
	}
	return 1
}

func (s *Source) scanStepOutput(ctx context.Context, ps *projectScan, ref jobRef, jobID string, execution int, st step, stream string, size *int) {
	if hasOutput(size) == 0 {
		return
	}

	ctx.Logger().V(4).Info("Scanning step output", "step", st.Name, "stream", stream, "execution", execution, "bytes", *size)
	query := url.Values{"filter[step_num]": {strconv.Itoa(st.Num)}, "filter[execution]": {strconv.Itoa(execution)}}
	data, err := s.getText(ctx, "/jobs/"+jobID+"/"+stream, query)
	if errors.Is(err, errOutputExpired) {
		ps.stats.expired.Add(1)
		ctx.Logger().V(4).Info("Skipping step output", "step", st.Name, "stream", stream, "execution", execution, "reason", "output expired")
		return
	}
	if err != nil {
		ctx.Logger().Error(err, "Failed to get step output", "step", st.Name, "stream", stream, "execution", execution)
		ps.errs.Add(err)
		return
	}
	ps.stats.outputs.Add(1)

	stepName := st.Name
	if stream == "stderr" {
		stepName += " (stderr)"
	}
	if err := s.chunk(ctx, ref, stepName, bytes.NewReader(removeCircleSha1Line(data)), ps.chunks); err != nil {
		ctx.Logger().Error(err, "Failed to chunk step output", "step", st.Name, "stream", stream, "execution", execution)
		ps.errs.Add(err)
	}
}

func (s *Source) scanArtifacts(ctx context.Context, ps *projectScan, ref jobRef, jobID string) {
	artifacts, err := listAll[artifact](ctx, s, "/jobs/"+jobID+"/artifacts", nil)
	if errors.Is(err, errNotFound) {
		// The list returns 404 when a job stored no artifacts.
		ctx.Logger().V(4).Info("Skipping artifacts", "reason", "no artifacts")
		return
	}
	if err != nil {
		ctx.Logger().Error(err, "Failed to list artifacts")
		ps.errs.Add(err)
		return
	}

	for _, a := range artifacts {
		path := a.Attributes.Path
		// The artifact URL may be signed, so it is never logged.
		ctx.Logger().V(4).Info("Scanning artifact", "path", path)
		err := s.scanArtifact(ctx, ref, a, ps.chunks)
		switch {
		case errors.Is(err, errOutputExpired):
			ps.stats.expired.Add(1)
			ctx.Logger().V(4).Info("Skipping artifact", "path", path, "reason", "output expired")
		case err != nil:
			ctx.Logger().Error(err, "Failed to scan artifact", "path", path)
			ps.errs.Add(err)
		default:
			ps.stats.artifacts.Add(1)
		}
	}
}

func (s *Source) scanArtifact(ctx context.Context, ref jobRef, a artifact, chunksChan chan *sources.Chunk) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Attributes.URL, http.NoBody)
	if err != nil {
		// The error would carry the URL, which may be signed.
		return errors.New("invalid artifact URL")
	}
	if isCircleCIHost(req.URL.Hostname()) {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("downloading artifact: %w", redactURLError(err))
	}
	// Close without draining. A drain would download a skipped or capped
	// artifact in full, and the connection is not worth keeping for that.
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound:
		return errOutputExpired
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("unexpected status code: %d while downloading artifact", resp.StatusCode)
	case resp.ContentLength > maxArtifactSize:
		ctx.Logger().V(4).Info("Skipping artifact", "path", a.Attributes.Path, "reason", "too large", "size", resp.ContentLength)
		return nil
	}

	chunkSkel := s.newChunk(ref, "artifact: "+a.Attributes.Path)
	return handlers.HandleFile(ctx, io.LimitReader(resp.Body, maxArtifactSize), chunkSkel, sources.ChanReporter{Ch: chunksChan})
}

// isCircleCIHost limits where the token is sent when downloading artifacts.
func isCircleCIHost(host string) bool {
	for _, domain := range []string{"circleci.com", "circle-artifacts.com"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

// redactURLError drops the URL from a client error, since it may be signed.
func redactURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
