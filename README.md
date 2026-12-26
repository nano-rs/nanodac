# nanodac - Detection-as-Code for nano/spool

nanodac brings GitOps workflows to security detection engineering for **nano/spool** (`v2.5.0-rc.1+`) and **OCSF 1.10.0** events normalized by **nano/etch**. Write detection rules as YAML files, validate them in CI/CD, and deploy them to nano/spool with peer review and version control.

## Why Detection-as-Code?

- **Version Control** - Track every change to detection logic with git history
- **Peer Review** - Require pull request approval before rules go live
- **CI/CD Automation** - Validate and deploy detections automatically
- **IDE Integration** - Write rules with AI assistance in Cursor/Kiro via MCP
- **Reproducibility** - Environment parity with infrastructure-as-code practices
- **Rollback** - Instant recovery by reverting commits

## Quick Start

```bash
# Initialize a new detection repository
npx @nano-rs/dac-cli init

# Validate all detection files
npx @nano-rs/dac-cli validate

# Test a detection against historical data
npx @nano-rs/dac-cli test detections/brute_force_ssh.yaml

# Preview changes before deploying
npx @nano-rs/dac-cli sync --dry-run

# Deploy to nano
npx @nano-rs/dac-cli sync
```

## Installation

```bash
# Using npm
npm install -g @nano-rs/dac-cli

# Or use npx without installing
npx @nano-rs/dac-cli <command>
```

## Detection File Format

Detection files use YAML frontmatter with the query in the document body:

```yaml
---
title: brute_force_ssh
description: Detects SSH brute force attempts from a single source IP
author: security-team
severity: high
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
mitre_tactics: TA0006
mitre_techniques: T1110
risk_score: auto
risk_entity: src_endpoint.ip
tags:
  - authentication
  - brute_force

ai_triage_hints:
  ignore_when:
    - "Source IP is a known security scanner"
    - "User is a service account with expected auth patterns"
  suspicious_when:
    - "Multiple usernames targeted from same IP"
    - "Activity occurs outside business hours"
  context: "SSH brute force can trigger on legitimate password recovery attempts. Check if user recently requested password reset."
---
class_uid=3002
  | where status_id=2
  | stats count() as attempts,
          values(user.name) as targeted_users,
          min(time) as first_attempt,
          max(time) as last_attempt
    by src_endpoint.ip
  | where attempts > 10
```

## Configuration

Create `nanodac.config.yaml` in your repository root:

```yaml
# nano/spool API endpoint
apiUrl: https://nano.example.com:3000

# Search service endpoint (optional, defaults to apiUrl; port 3002 in local dev)
searchUrl: https://nano.example.com:3002

# Directory containing detection files
detectionsDir: ./detections

# Default values for new rules
defaults:
  severity: medium
  mode: staging
  detection_mode: scheduled
```

Set your API key via environment variable:

```bash
export NANOSIEM_API_KEY=your-api-key-here
```

### Required API Key Permissions

Your API key needs the following nano/spool permissions depending on which features you use:

| Permission | Required for | Commands / Tools |
|---|---|---|
| `detections:view` | List, get, test, validate, format, stats, matches | `test`, `diff`, `sync --dry-run`, most MCP tools |
| `detections:create` | Create rules, test ad-hoc queries | `sync` (create), `create_detection` |
| `detections:edit` | Update existing rules | `sync` (update), `update_detection` |
| `detections:promote` | Promote, demote, pause, resume, trigger | `promote_detection`, `demote_detection`, `trigger_detection` |
| `detections:delete` | Delete rules | `sync --delete-orphans` |
| `detections:export` | Export all rules | `exportRules` client method |
| `rule_repositories:view` | Browse nano's first-party rule repositories | `list_repositories`, `browse_repository` |
| `rule_repositories:import` | Import rules from repos | `import_rule` |

**Minimum for CLI usage:** `detections:view` + `detections:create` + `detections:edit`

**Full access (recommended):** All `detections:*` permissions + `rule_repositories:view` + `rule_repositories:import`

## CLI Commands

### `nanodac init`

Initialize a new detection repository with example files and configuration.

```bash
nanodac init
nanodac init --directory ./my-detections
```

### `nanodac validate`

Validate detection files for syntax errors, schema compliance, and best practices.

```bash
# Validate all detections
nanodac validate

# Validate specific files
nanodac validate detections/malware/*.yaml

# Strict mode (treat warnings as errors)
nanodac validate --strict

# Online validation (local OCSF 1.10.0 checks + live nano/spool /api/rules/validate)
nanodac validate --online
```

**Validation checks:**
- YAML frontmatter syntax and required fields (`title`, `severity`, `mode`, `detection_mode`, `query`)
- Canonical **OCSF 1.10.0** field paths (`class_uid`, `category_uid`, `activity_id`, `severity_id`, nested paths like `src_endpoint.ip`, `actor.user.name`, `process.cmd_line`, `http_request.url.hostname`) with warnings on invalid or legacy flat UDM columns
- **nano/spool** Tier-0 in-flight real-time vs Tier-1 scheduled eligibility
- MITRE ATT&CK format (`TA####` / `T####[.###]`)
- Cron expression validity (5- or 6-field) and lookback period format

### `nanodac test`

Test a detection against historical data to see what it would match.

```bash
# Test with default 7-day lookback
nanodac test detections/brute_force_ssh.yaml

# Test last 24 hours
nanodac test detections/brute_force_ssh.yaml --hours 24

# Show all matching events (up to 1000)
nanodac test detections/brute_force_ssh.yaml --all

# Show specific fields only
nanodac test detections/brute_force_ssh.yaml --fields src_endpoint.ip,user,attempts

# Compact output format
nanodac test detections/brute_force_ssh.yaml --compact
```

### `nanodac diff`

Compare local detection files against what's deployed in NanoSIEM.

```bash
# Show summary of differences
nanodac diff

# Detailed diff output
nanodac diff --verbose
```

### `nanodac sync`

Deploy detection files to NanoSIEM.

```bash
# Preview changes without deploying
nanodac sync --dry-run

# Deploy changes
nanodac sync

# Skip confirmation prompts
nanodac sync --force

# Full sync - delete remote rules not in local files
nanodac sync --delete-orphans
```

## GitHub Actions Integration

Add detection validation and deployment to your CI/CD pipeline.

### Example Workflow

Create `.github/workflows/detection-sync.yml`:

```yaml
name: Detection Sync

on:
  push:
    branches: [main]
    paths: ['detections/**']
  pull_request:
    paths: ['detections/**']

jobs:
  validate:
    name: Validate Detections
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request'
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4

      - name: Validate detections
        uses: ./.github/actions/nanodac
        with:
          nanosiem-url: ${{ secrets.NANOSIEM_URL }}
          api-key: ${{ secrets.NANOSIEM_API_KEY }}
          action: validate
          github-token: ${{ secrets.GITHUB_TOKEN }}

  deploy:
    name: Deploy Detections
    runs-on: ubuntu-latest
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    steps:
      - uses: actions/checkout@v4

      - name: Deploy detections
        uses: ./.github/actions/nanodac
        with:
          nanosiem-url: ${{ secrets.NANOSIEM_URL }}
          api-key: ${{ secrets.NANOSIEM_API_KEY }}
          action: deploy
```

### Action Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `nanosiem-url` | NanoSIEM API URL | Yes | - |
| `api-key` | NanoSIEM API key | Yes | - |
| `search-url` | Search service URL | No | - |
| `detections-dir` | Detection files directory | No | `detections` |
| `action` | Action: `validate`, `deploy`, or `both` | No | `both` |
| `strict` | Treat warnings as errors | No | `false` |
| `dry-run` | Preview changes without deploying | No | `false` |
| `delete-orphans` | Delete orphaned remote detections | No | `false` |
| `github-token` | Token for PR comments | No | `github.token` |

### Action Outputs

| Output | Description |
|--------|-------------|
| `validation-result` | `valid` or `invalid` |
| `created-count` | Number of detections created |
| `updated-count` | Number of detections updated |
| `deleted-count` | Number of detections deleted |

## MCP Server for AI-Assisted Detection Writing

The nanodac MCP server integrates with AI coding assistants like Cursor and Kiro.

### Setup for Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "nanodac": {
      "command": "node",
      "args": ["/path/to/nanodac/packages/mcp-server/dist/index.js"],
      "env": {
        "NANOSIEM_API_URL": "https://nanosiem.example.com:3001",
        "NANOSIEM_SEARCH_URL": "https://nanosiem.example.com:3002",
        "NANOSIEM_API_KEY": "your-api-key"
      }
    }
  }
}
```

### Setup for Kiro

Add to `.kiro/settings/mcp.json`:

```json
{
  "mcpServers": {
    "nanodac": {
      "command": "node",
      "args": ["./nanodac/packages/mcp-server/dist/index.js"]
    }
  }
}
```

### Available MCP Tools

| Tool | Description |
|------|-------------|
| `list_detections` | List all detections from nano |
| `get_detection` | Get a single detection by ID or name |
| `create_detection` | Create a new detection from YAML content |
| `update_detection` | Update an existing detection |
| `validate_detection` | Validate detection syntax locally |
| `validate_query` | Server-side query validation (effective mode, field refs) |
| `test_detection` | Test query against historical data (supports grouped bucketing) |
| `promote_detection` | Promote rule lifecycle (staging -> live -> alerting) |
| `demote_detection` | Demote rule (alerting -> live) |
| `trigger_detection` | Manually trigger a rule to execute now |
| `search` | Execute ad-hoc search queries |
| `get_schema` | Read the nano v2 OCSF field catalog and detection file format |
| `generate_hints` | Start enterprise triage-hint generation from a saved detection |
| `get_hint_job` | Read async triage hint status and result |
| `create_issue` | Create a GitHub issue for tracking |
| `list_issues` | List GitHub issues in the repository |
| `create_branch` | Create a git branch for detection development |
| `write_detection_file` | Write detection YAML to disk |
| `commit_and_push` | Commit and push detection changes |
| `create_pull_request` | Create PR with issue linking |
| `list_repositories` | List the rule repositories nano provides (first-party only; third-party repositories are refused) |
| `browse_repository` | Browse rules in a rule repository |
| `import_rule` | Import a rule from a rule repository |
| `get_coverage` | Detection coverage analysis |

### AI Prompts

The MCP server includes prompts for common detection engineering tasks:

- **new_detection_workflow** - Complete workflow from idea to PR (see below)
- **generate_detection** - Create a detection from a threat description
- **tune_detection** - Optimize a noisy detection
- **explain_detection** - Explain what a detection does

### AI-Driven Detection Workflow

Just say: **"Let's create a new detection for PowerShell encoded commands"**

The AI will automatically:
1. Create a GitHub issue to track the work
2. Create a feature branch (`detect/powershell-encoded-commands`)
3. Generate the detection with proper MITRE mappings and triage hints
4. Write the file to `detections/`
5. Validate syntax and test against historical data
6. **STOP and ask for your approval**

After you approve:
7. Commit and push the changes
8. Create a PR with "Closes #X" to link the issue
9. Add "awaiting-review" label

When the PR is merged, the linked issue closes automatically.

## Example Workflow: Peer-Reviewed Detection Changes

### 1. Create a feature branch

```bash
git checkout -b detect/lateral-movement-psexec
```

### 2. Write or modify detections

```yaml
# detections/lateral_movement/psexec_execution.yaml
---
title: psexec_remote_execution
description: Detects PsExec usage for lateral movement
author: jane.doe
severity: high
mode: staging
...
---
class_uid=1007
  | where activity_id=1
  | where process.name CONTAINS "psexec"
  | stats count() by device.hostname, dst_endpoint.hostname, actor.user.name
```

### 3. Test locally

```bash
# Validate the detection
nanodac validate detections/lateral_movement/psexec_execution.yaml

# Test against historical data
nanodac test detections/lateral_movement/psexec_execution.yaml --days 14
```

### 4. Create a pull request

```bash
git add detections/lateral_movement/psexec_execution.yaml
git commit -m "feat(detection): add PsExec lateral movement detection"
git push -u origin detect/lateral-movement-psexec
```

### 5. CI validates the detection

The GitHub Action runs automatically:
- Validates YAML syntax and schema
- Tests query against NanoSIEM
- Posts results as PR comment

### 6. Team reviews and approves

Reviewers can:
- Check detection logic
- Verify MITRE mappings
- Suggest threshold adjustments
- Request additional context

### 7. Merge deploys to production

Once approved and merged to main:
- Detection is automatically deployed
- Starts in `staging` mode for bake-in
- Analyst can promote to `alerting` when ready

## Issue Tracking Integration

Track detection improvements with GitHub issues:

```bash
# Create an issue for a noisy detection
nanodac issue create --title "Tune brute_force_ssh detection" \
  --body "False positives from security scanners" \
  --labels detection,tuning

# List open detection issues
nanodac issue list --labels detection
```

Uses the GitHub CLI (`gh`) to create and manage issues in your repository.

## Directory Structure

Recommended repository layout:

```
detections/
├── authentication/
│   ├── brute_force_ssh.yaml
│   ├── failed_mfa.yaml
│   └── impossible_travel.yaml
├── lateral_movement/
│   ├── psexec_execution.yaml
│   └── wmi_process_creation.yaml
├── malware/
│   ├── known_bad_hashes.yaml
│   └── suspicious_powershell.yaml
└── data_exfiltration/
    ├── large_upload.yaml
    └── cloud_storage_access.yaml
nanodac.config.yaml
.github/
└── workflows/
    └── detection-sync.yml
```

## Best Practices

### Detection Naming

- Use snake_case for titles: `brute_force_ssh`, `lateral_movement_psexec`
- Group related detections in subdirectories
- Prefix experimental rules: `wip_` or `test_`

### Mode Progression

1. **staging** - New detections start here for silent monitoring
2. **live** - Promoted after bake-in period, generates signals
3. **alerting** - Full production, generates alerts and cases

### AI Triage Hints

Include `ai_triage_hints` to help analysts and AI systems:

```yaml
ai_triage_hints:
  ignore_when:
    - "Source is a known security tool"
    - "Activity is during maintenance window"
  suspicious_when:
    - "Multiple hosts affected simultaneously"
    - "Activity outside business hours"
  context: "Additional background for analysts investigating this alert."
```

### Testing Before Deployment

Always test detections against historical data:

```bash
# Check for excessive matches (potential false positives)
nanodac test detections/new_rule.yaml --days 30 --all | wc -l

# Review sample matches
nanodac test detections/new_rule.yaml --limit 10
```

## Packages

| Package | Description |
|---------|-------------|
| `@nano-rs/dac-core` | Schema, parser, validator, API client |
| `@nano-rs/dac-cli` | Command-line interface |
| `@nano-rs/dac-mcp-server` | MCP server for AI assistants |
| `@nano-rs/dac-github-action` | GitHub Action for CI/CD |

## License

MIT

## nano/spool & OCSF 1.10.0 contract (`v2.5.0-rc.1+`)

nanodac targets **nano/spool** (`v2.5.0-rc.1+`) with native **OCSF 1.10.0** events normalized by **nano/etch** and queried through nPL (`logs`, `spans`, `metrics`, and `risk` datasets).
Content repositories default to `main`; legacy UDM/ClickHouse content on `legacy/clickhouse` is unsupported.
`get_schema` reads the active OCSF field catalog (`/api/schema/fields`). Use canonical OCSF `1.10.0` discriminators (`class_uid=`, `category_uid=`, `activity_id=`, `severity_id=`, `metadata.log_source=`) and nested paths such as `src_endpoint.ip`, `actor.user.name`, `user.name`, `process.cmd_line`, `http_request.url.hostname`, `query.hostname`, and `time` in queries.
The first search page reports an exact `total_count`; later pages may report a monotonic estimate.
Advance `offset` by the returned row count and retain the first-page total for display.
Real-time rules (`detection_mode: real-time`) run on nano/spool's native **Tier-0 in-flight engine** (`< 50 ms`, zero materialized views, 100% immune to late-arriving logs) for stateless single-event filters and stateless transforms (`| where`, `| eval`, `| risk`, `| rename`, `| table`, `| fields`). Stateful queries (`| stats`, `| timechart`, `| prevalence`, `| join`, etc.) and non-logs datasets (`dataset: risk`, `spans`, `metrics`) run on the **Tier-1 scheduled engine** with 72-hour late-arrival back-checks.
`generate_hints` starts an asynchronous metadata-based job; use `get_hint_job` for its result.
Standalone Sigma AI conversion is removed; import curated OCSF nPL rules from the content repository instead.
