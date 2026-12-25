# CircleCI Source

## Overview

The CircleCI source enables TruffleHog to scan CircleCI build data for secrets, credentials, and sensitive data. It uses the CircleCI v3 API (CircleCI Cloud only). By default it scans the projects the token's user follows, walking the last 90 days of runs, their jobs, each step's output and command, and each job's artifacts.

## CircleCI Fundamentals

### What is CircleCI?

CircleCI is a continuous integration and delivery (CI/CD) platform that automates building, testing, and deploying software. Pipelines are triggered by VCS events (e.g., a GitHub or Bitbucket push) and run a sequence of jobs and steps defined in a project's `config.yml`.

### Key CircleCI Terminology

| Term | Description |
|------|-------------|
| **Project** | A repository connected to CircleCI, identified by VCS type, org/username, and repo name |
| **Run** | One execution of a project's pipeline (called a pipeline in the CircleCI app), with an incrementing number |
| **Workflow** | A group of jobs inside a run |
| **Job** | A defined unit of work within a workflow (e.g., `build`, `test`, `deploy`), with a number that increments per project |
| **Parallel execution** | A copy of a job when it runs with `parallelism` above 1. Each has its own output |
| **Step** | An individual command executed within a job |
| **Artifact** | A file a job stored with `store_artifacts` |
| **API Token** | A personal or project token used to authenticate against the CircleCI API |

## Features

- **Project Discovery**: Lists the projects the token's user follows, or with `--all-org-projects` every project in the user's orgs
- **Run History Scanning**: Pages through each project's runs, the last 90 days by default or all of them with `--all-history`
- **Step Output Scanning**: Scans stdout and stderr of every step in every parallel execution
- **Step Command Scanning**: Scans the command each step ran
- **Artifact Scanning**: Downloads and scans each job's artifacts up to 10MB, unpacking archives
- **Config Scanning**: Scans the config source each run was started with
- **Concurrent Processing**: Projects are scanned in parallel using a bounded worker pool
- **CIRCLE_SHA1 Redaction**: Strips the `CIRCLE_SHA1=` environment line from scanned output to avoid noisy commit-SHA false positives

## Configuration

### Authentication

CircleCI only supports token-based authentication.

**CLI Usage:**
```bash
trufflehog circleci --token cci_xxxxxxxxxxxxxxxxxxxx
```

The v3 API takes the token as a Bearer token. Use a personal API token.

The token can also be provided via the `CIRCLECI_TOKEN` environment variable:

```bash
export CIRCLECI_TOKEN=cci_xxxxxxxxxxxxxxxxxxxx
trufflehog circleci
```

**YAML Configuration:**

This is the correct shape for a CircleCI entry in a `--config` file:

```yaml
sources:
- connection:
    '@type': type.googleapis.com/sources.CircleCI
    token: "cci_xxxxxxxxxxxxxxxxxxxx"
    allOrgProjects: false
    allHistory: false
  name: circleci-scan
  type: SOURCE_TYPE_CIRCLECI
  verify: true
```

Note: as of this writing, `pkg/config/config.go` does not have a case for `SOURCE_TYPE_CIRCLECI` in its source loader, so a config file entry like the one above will fail to load with `got unexpected source type`. Use the CLI flags or environment variable above until that is added.

## How Scanning Works

### Scanning Process

All calls go to `https://circleci.com/api/v3`, except the run config, which comes from `https://circleci.com/api/v2` (see below). Lists are paged with `page[cursor]`.

1. **Orgs**: `GET /orgs`, for each org's VCS provider
2. **Projects**: `GET /projects?filter[following]=true`, or with `--all-org-projects` `GET /projects?filter[org_id]=...` per org
3. **Runs**: per project, `GET /runs?filter[project_id]=...`, newest first, stopping at the first run older than 90 days unless `--all-history` is set
4. **Config**: per run, v2 `GET /api/v2/pipeline/:run_id/config`
5. **Workflows and jobs**: `GET /workflows?filter[run_id]=...`, then `GET /jobs?filter[workflow_id]=...`. Jobs that did not run (`outcome: not_run`) are skipped
6. **Job detail**: `GET /jobs/:id` for each parallel execution's steps, their commands, and their output sizes
7. **Step output**: `GET /jobs/:id/stdout` and `GET /jobs/:id/stderr` with `filter[step_num]` and `filter[execution]`, skipped when the size is 0
8. **Artifacts**: `GET /jobs/:id/artifacts`, then each artifact's URL. Jobs with no parallel executions, such as release jobs, are skipped
9. **Chunk Generation**: Emits chunks tagged with the org's VCS provider, org name, project name, job number, step name, and a link to the job

The step name in the metadata tells the chunk kinds apart: `config`, `build` (stdout), `build (stderr)`, `build (command)`, and `artifact: <path>`. A `config` chunk has build number 0 and links to the run, not a job.

### Why the config comes from API v2

The v3 API returns only the config's file path for a run, not its content. The v2 endpoint `GET /api/v2/pipeline/{pipeline-id}/config` still returns it, accepts the same Bearer token, and a v2 pipeline ID is the same as a v3 run ID. So this one call uses v2. Only the `source` field (the config as written) is scanned. The `compiled` field repeats it with orbs expanded, so it is not scanned. If CircleCI adds config to v3 or retires v2, this call should move.

### What Gets Scanned

- **Step Output**: stdout and stderr of each step, in each parallel execution
- **Step Commands**: the command each step ran, once per job
- **Artifacts**: files stored with `store_artifacts`, up to 10MB each
- **Config**: the config source each run was started with, from API v2

### What Doesn't Get Scanned

- **Environment variables**: context variables come back masked (last four characters only), and v2 masks project variables. Project variables are not scanned
- **Checkout keys**: not in the v3 API
- **CircleCI Server**: the v3 API is Cloud only
- Lines containing `CIRCLE_SHA1=` (explicitly stripped before scanning)

## Usage Examples

### Scanning Followed Projects (last 90 days)

```bash
trufflehog circleci --token cci_xxxxxxxxxxxxxxxxxxxx
```

### Scanning Every Project in Your Orgs, All History

```bash
trufflehog circleci --token cci_xxxxxxxxxxxxxxxxxxxx --all-org-projects --all-history
```

A full history scan makes many API calls, about four per job plus two per step. Old runs often return expired output, which is skipped.

### Scanning Using an Environment Variable Token

```bash
export CIRCLECI_TOKEN=cci_xxxxxxxxxxxxxxxxxxxx
trufflehog circleci
```

## Debug Logs

Without debug, the scan logs one `Finished scanning CircleCI` line with the project, run, config, job, output and artifact totals, and the number of expired outputs skipped. Failures are logged as errors.

With debug on for this source, the scan logs:

- `V(1)`: `CircleCI source initialized` with the auth type (never the token), `all_org_projects` and `all_history`, and `Listing projects` and `Listed projects` with the project and org counts.
- `V(2)`: `Scanning project` and `Finished scanning project` for each project. The finish line has the same counts as the total line, for that project.
- `V(3)`: `Scanning run` with its workflow count, and `Scanning job` with its parallel executions, steps, and how many outputs it will fetch. Streams with no bytes are not fetched.
- `V(4)`: `Listed page` with the API path, item count and `has_next` (never the cursor), `Stopping at run cutoff` with the run's date and the cutoff, `Scanning step output` with the step, stream, execution and size, `Scanning artifact` with its path, `Skipping project`, `Skipping config`, `Skipping job`, `Skipping step output`, `Skipping artifacts` and `Skipping artifact` with a `reason` (not found, empty, not run, output expired, no artifacts, too large), `API request failed` (with `api=circleci`) for any response of 400 or above, and `Retrying API request` for each retry.
- `V(5)`: `Fetching job`.

Lines carry `repository_name`, `org_name`, `run_number`, `workflow_id`, `job_number` and `job_name` where they apply. Artifact URLs may be signed, so they are never logged, only their path in the API lines. The token is only sent to circleci.com and circle-artifacts.com hosts. Output and artifacts that return 403 or 404 have expired under CircleCI's retention and are skipped. Other failures to list runs, workflows or jobs, fetch a job or config, or get output are logged as errors at the default level.

## TODO

- **Resumption**: a stopped scan starts over from the first project. Planned: keep the in-progress projects in the resume info (the GitLab source's pattern), and later a run checkpoint per project for `--all-history` scans of large projects.

## Troubleshooting

### Common Issues

**Issue**: `invalid credentials, status 401` when listing projects
**Solution**: Verify the token is correct and has not been revoked. Regenerate a personal API token from CircleCI account settings if needed.

---

**Issue**: Older builds are not scanned
**Solution**: Only the last 90 days of runs are scanned by default. Add `--all-history` to scan them all.

---

**Issue**: A project is missing from the scan
**Solution**: By default only projects the token's user follows are scanned. Add `--all-org-projects` to scan every project in the user's orgs.

---

**Issue**: Slow scanning with many projects
**Solution**: Increase concurrency via the `concurrency` setting used when initializing the source; scanning is parallelized per project.


