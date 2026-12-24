# Terraform Cloud Source

## Overview

The Terraform Cloud source scans Terraform state stored in HCP Terraform (formerly Terraform Cloud) or a self-hosted Terraform Enterprise instance. State holds every attribute of every managed resource in plain text. That includes values Terraform marks as `sensitive`, such as generated passwords, access keys, private keys and connection strings, so state is a common place for credentials to end up.

By default the source scans the **current** state version of every workspace it can see. With `--all-state-versions` it scans each workspace's full state history. Older versions can still hold secrets that have since been removed from or rotated out of the current state.

## What it finds

Not every state holds secrets: that depends on the resources a workspace manages. TruffleHog finds credentials that have a recognizable format, and verification shows which of them still work:

- Keys and tokens issued by providers and services, such as `aws_iam_access_key` secrets, `google_service_account_key` keys, Azure storage connection strings, and GitHub or Slack tokens, whether a resource created them or a secrets data source read them.
- Private keys and certificates, such as `tls_private_key` output and Kubernetes cluster credentials.
- With `--all-state-versions`, credentials that were removed from the configuration but never revoked.

Generated passwords, such as `random_password` results or database master passwords, are stored in state too, but they have no recognizable format, so TruffleHog does not report them.

## Usage

```bash
# Every organization a user token can see
trufflehog terraformcloud --token=$TFE_TOKEN

# Specific organizations and workspaces
trufflehog terraformcloud --org=acme --include-workspaces='prod-*' --exclude-workspaces='*-sandbox'

# Full state history
trufflehog terraformcloud --org=acme --all-state-versions

# Terraform Enterprise
trufflehog terraformcloud --endpoint=https://tfe.example.com --org=acme
```

| Flag | Description |
|------|-------------|
| `--endpoint` | Instance URL. Defaults to `https://app.terraform.io`. Also read from `TFE_ADDRESS`. Must be HTTPS, except on `localhost` or a loopback address. |
| `--token` | API token. Also read from `TFE_TOKEN`, or from the Terraform CLI's `TF_TOKEN_<host>` variable for the endpoint (for example `TF_TOKEN_app_terraform_io` or `TF_TOKEN_APP_TERRAFORM_IO`, matched case-insensitively as the CLI does). |
| `--org` | Organization to scan. Repeatable. Defaults to every organization a user token can list. |
| `--include-workspaces` | Only scan workspaces whose name matches this glob. Repeatable. |
| `--exclude-workspaces` | Skip workspaces whose name matches this glob. Repeatable. |
| `--all-state-versions` | Scan every state version, not only the current one. |

The source can also be configured in a `--config` file with the type `SOURCE_TYPE_TERRAFORM_CLOUD`.

## Tokens

Any of the HCP Terraform API token types work, as long as they can read state:

- **User tokens** see every organization and workspace the user can. They are the only tokens that can list organizations, so they are the only ones that work without `--org`.
- **Team tokens** see the workspaces the team can read state of. Pass `--org`.
- **Organization tokens** have restricted permissions. If state requests fail with one, use a team or user token instead. Pass `--org`.

The token needs the **read state versions** permission (or higher) on each workspace. The API answers 404 both for a workspace that has no state yet and, in many cases, for one whose state the token may not read. Such workspaces are skipped and logged at `--log-level=1`. If a workspace you expected was skipped, check the token's permissions on it.

## How it works

1. List organizations (`GET /api/v2/organizations`) unless `--org` was given.
2. List each organization's workspaces (`GET /api/v2/organizations/:org/workspaces`) and apply the include and exclude patterns. Each workspace is one source unit.
3. For each workspace, get the current state version (`GET /api/v2/workspaces/:id/current-state-version`), or with `--all-state-versions` list them all (`GET /api/v2/state-versions`).
4. Download each version's raw state from its `hosted-state-download-url` and scan it.

Workspaces without state, and state versions that are still pending or whose data was deleted, are skipped. Download URLs are signed. The API token is only sent along with a download to the endpoint's own host, or for HCP Terraform to `archivist.terraform.io`, and never over a redirect from HTTPS to HTTP. A state download larger than 512 MiB is reported as an error, not scanned.

Requests that are rate limited (HTTP 429) are retried after the `X-RateLimit-Reset` interval the API returns.

## Metadata

Each finding carries:

| Field | Description |
|-------|-------------|
| `organization` | Organization name |
| `workspace` / `workspace_id` | Workspace name and ID |
| `state_version_id` / `serial` | The state version scanned and its serial |
| `run_id` | The run that created the state version, if any |
| `created_at` | When the state version was created |
| `link` | The state version's page in the UI |

## Not scanned yet

- Workspace variables and variable sets. Sensitive variables are write-only in the API, but non-sensitive ones can still hold secrets.
- Run plan and apply logs.
