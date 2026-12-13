/**
 * MCP Prompts for AI-assisted nano/spool detection engineering (OCSF 1.10.0)
 */

/** Prompt definitions */
export const PROMPTS = [
  {
    name: 'new_detection_workflow',
    description:
      'Complete workflow: create issue, branch, OCSF 1.10.0 detection file, validate, test, and prepare for PR. Use this when creating a new detection from scratch.',
    arguments: [
      {
        name: 'threat_description',
        description:
          'Description of what to detect (e.g., "PowerShell encoded commands", "brute force SSH attacks")',
        required: true,
      },
      {
        name: 'assignee',
        description: 'GitHub username to assign the issue/PR to',
        required: false,
      },
    ],
  },
  {
    name: 'generate_detection',
    description:
      'Generate a nano/spool OCSF 1.10.0 detection rule from a threat description (with Tier-0 real-time vs Tier-1 scheduled guidance)',
    arguments: [
      {
        name: 'threat_description',
        description: 'Description of the threat to detect',
        required: true,
      },
      {
        name: 'severity',
        description:
          'Detection severity (critical, high, medium, low, informational)',
        required: false,
      },
      {
        name: 'data_sources',
        description:
          'Available data sources (e.g., "Windows Sysmon via nano/etch, Squid Proxy Logs")',
        required: false,
      },
    ],
  },
  {
    name: 'tune_detection',
    description:
      'Suggest tuning for a nano/spool OCSF 1.10.0 detection to reduce false positives',
    arguments: [
      {
        name: 'detection_content',
        description: 'Current detection file content (YAML)',
        required: true,
      },
      {
        name: 'false_positive_patterns',
        description: 'Known false positive patterns observed',
        required: false,
      },
    ],
  },
  {
    name: 'explain_detection',
    description:
      'Explain what a nano/spool OCSF 1.10.0 detection rule does in plain English',
    arguments: [
      {
        name: 'detection_content',
        description: 'Detection file content to explain',
        required: true,
      },
    ],
  },
  {
    name: 'suggest_hints',
    description: 'Suggest AI triage hints for a nano/spool detection',
    arguments: [
      {
        name: 'detection_content',
        description: 'Detection file content',
        required: true,
      },
      {
        name: 'environment_context',
        description:
          'Context about the environment (e.g., "Healthcare org with HIPAA compliance")',
        required: false,
      },
    ],
  },
];

/** Handle prompt requests */
export function handlePrompt(
  name: string,
  args: Record<string, string | undefined>
): { messages: Array<{ role: 'user'; content: { type: 'text'; text: string } }> } {
  switch (name) {
    case 'new_detection_workflow':
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: newDetectionWorkflowPrompt(args),
            },
          },
        ],
      };

    case 'generate_detection':
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: generateDetectionPrompt(args),
            },
          },
        ],
      };

    case 'tune_detection':
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: tuneDetectionPrompt(args),
            },
          },
        ],
      };

    case 'explain_detection':
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: explainDetectionPrompt(args),
            },
          },
        ],
      };

    case 'suggest_hints':
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: suggestHintsPrompt(args),
            },
          },
        ],
      };

    default:
      throw new Error(`Unknown prompt: ${name}`);
  }
}

function generateDetectionPrompt(args: Record<string, string | undefined>): string {
  return `Generate a nano/spool detection rule (OCSF 1.10.0, v2.5.0-rc.1+) for the following threat:

## Threat Description
${args.threat_description || 'No description provided'}

## Requirements
- Use YAML frontmatter format with these fields: title, description, author, severity, mode, detection_mode, schedule (for scheduled rules), lookback, alert_mode, mitre_tactics, mitre_techniques, tags, ai_triage_hints (plus optional dataset, alert_cooldown_minutes)
- Target **OCSF 1.10.0** events normalized by nano/etch and stored in **nano/spool**
- Start queries with canonical OCSF 1.10.0 discriminators (\`class_uid=\`, \`category_uid=\`, \`activity_id=\`, \`severity_id=\`, or \`metadata.log_source=\`) and canonical nested OCSF paths (\`src_endpoint.ip\`, \`dst_endpoint.ip\`, \`actor.user.name\`, \`user.name\`, \`device.hostname\`, \`process.name\`, \`process.cmd_line\`, \`process.parent_process.cmd_line\`, \`http_request.url.hostname\`, \`query.hostname\`, \`file.path\`, \`traffic.bytes_out\`)
- NEVER use legacy flat/ClickHouse UDM columns (\`src_ip\`, \`dest_ip\`, \`command_line\`, \`process_name\`, \`dns_query\`, \`url_domain\`, \`host\`, \`event_id\`)
- Common OCSF 1.10.0 classes: \`1001\` (file_activity), \`1007\` (process_activity), \`2004\` (detection_finding), \`3002\` (authentication), \`3003\` (authorize_session), \`4001\` (network_activity), \`4002\` (http_activity), \`4003\` (dns_activity), \`4015\` (dns_zone_transfer_activity)
- Available nPL commands: \`where\`, \`eval\`, \`stats\`, \`timechart\`, \`table\`, \`fields\`, \`rename\`, \`sort\`, \`head\`, \`tail\`, \`prevalence\`, \`lookup\`, \`risk\`
- Use \`| risk score=X entity=field factor="description"\` for Risk-Based Alerting (RBA)
- Severity: ${args.severity || 'medium'}
- Include \`ai_triage_hints\` with \`ignore_when\` (benign patterns) and \`suspicious_when\` (true positive indicators)
${args.data_sources ? `\n## Available Data Sources\n${args.data_sources}` : ''}

## CRITICAL: Choosing Tier-0 Real-Time vs Tier-1 Scheduled on nano/spool
nano/spool runs a 2-tier detection engine with zero materialized views:
- **Tier-0 Real-Time (\`detection_mode: real-time\`)**: Stateless single-event filters and stateless piped transforms (\`| where\`, \`| eval\`, \`| risk\`, \`| rename\`, \`| table\`, \`| fields\`). Evaluated **in-flight at ingest (< 50 ms)** and **100% immune to late-arriving logs**. Use Tier-0 for atomic, high-fidelity single-event threats (encoded PowerShell, Cobalt Strike named pipes, LSASS minidump, suspicious LOLBins). Note: \`class_uid=2004\` (detection_finding) is never re-evaluated by Tier-0 rules to prevent feedback loops.
- **Tier-1 Scheduled (\`detection_mode: scheduled\`)**: Required whenever a rule uses stateful or cross-event stages (\`| stats\`, \`| timechart\`, \`| eventstats\`, \`| prevalence\`, \`| join\`, \`| dedup\`, \`| top\`, \`| rare\`, \`| sort\`, \`| head\`) or non-logs datasets (\`dataset: risk\`, \`spans\`, \`metrics\`). Runs on cron schedule with 72-hour late-arrival back-checks. Use Tier-1 for brute-force counts, lateral movement fanout, exfiltration byte thresholds, and low-prevalence domains.

## CRITICAL: Alert Output Must Be Actionable
Alerts must contain enough context for analysts to investigate WITHOUT running follow-up queries.

BAD - Only stats output (analyst gets just numbers):
\`\`\`
class_uid=3002 | where status_id=2 | stats count() by src_endpoint.ip | where count > 10
\`\`\`

GOOD - Include contextual OCSF 1.10.0 fields for investigation:
\`\`\`
class_uid=3002
  | where status_id=2
  | stats count() as attempts,
          values(user.name) as targeted_users,
          values(dst_endpoint.hostname) as targeted_hosts,
          min(time) as first_seen,
          max(time) as last_seen
    by src_endpoint.ip
  | where attempts > 10
\`\`\`

ALWAYS include in stats aggregations:
- Time context: \`min(time) as first_seen, max(time) as last_seen\`
- Target context: \`values(user.name)\`, \`values(dst_endpoint.ip)\`, \`values(http_request.url.url_string)\`, \`values(query.hostname)\`
- Source context: \`values(device.hostname)\`, \`values(actor.user.name)\`, \`values(process.name)\`
- Specific triggering artifacts (\`process.cmd_line\`, \`process.parent_process.cmd_line\`, \`file.path\`)

## CRITICAL: Threshold Selection — Favor Lower, Catch More
Always choose the LOWEST threshold that stays operationally quiet. Start low — SOC can tune up.

Recommended thresholds:
- Command-line length: \`> 50\` not \`> 100\` or \`> 200\`
- Entropy: \`> 4.0\` not \`> 5.0\`
- Failed logins: \`> 5\` not \`> 50\`
- Distinct ports (scan): \`> 20\` not \`> 100\`
- Bytes out (exfil): \`> 10MB\` not \`> 100MB\`
- Distinct dest IPs (lateral): \`> 3\` not \`> 10\`
- TGS requests (kerberoast): \`> 10\` not \`> 100\`

Process hunting — use full LOLBin list on \`class_uid=1007\`:
\`process.name IN ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "wmic.exe")\`

Use \`process.cmd_line\` for length/entropy/pattern checks, not \`process.name\`.
Always include \`process.parent_process.cmd_line\` and \`actor.user.name\` in output for parent-child context.

## Format (Tier-0 Real-Time Example)
\`\`\`yaml
---
title: snake_case_realtime_name
description: Atomic single-event threat evaluated in-flight on nano/spool Tier-0 (< 50 ms)
author: your_name
severity: high
mode: staging
detection_mode: real-time
mitre_tactics: TA0002
mitre_techniques: T1059.001
tags:
  - endpoint
  - ocsf
ai_triage_hints:
  ignore_when:
    - "Benign condition 1"
  suspicious_when:
    - "Suspicious condition 1"
  context: "Additional context for analysts"
---
class_uid=1007
| where activity_id=1
| where process.name IN ("powershell.exe", "pwsh.exe") AND process.cmd_line CONTAINS "-enc"
| risk score=75 entity=device.hostname factor="Encoded PowerShell execution"
| table time, device.hostname, actor.user.name, process.name, process.cmd_line, process.parent_process.cmd_line, risk_score, risk_factors
\`\`\`

## Format (Tier-1 Scheduled Example)
\`\`\`yaml
---
title: snake_case_scheduled_name
description: Aggregation or prevalence threat evaluated on nano/spool Tier-1 scheduler
author: your_name
severity: medium
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
alert_mode: grouped
mitre_tactics: TAxxxx
mitre_techniques: Txxxx
tags:
  - category
  - ocsf
ai_triage_hints:
  ignore_when:
    - "Benign condition 1"
  suspicious_when:
    - "Suspicious condition 1"
  context: "Additional context for analysts"
---
class_uid=3002
| where status_id=2
| stats count() as failed_attempts,
        values(user.name) as targeted_users,
        min(time) as first_seen,
        max(time) as last_seen
  by src_endpoint.ip
| where failed_attempts > 10
| risk score=50 entity=src_endpoint.ip factor="Base detection"
| table src_endpoint.ip, targeted_users, failed_attempts, first_seen, last_seen, risk_score, risk_factors
\`\`\`

Generate the detection:`;
}

function tuneDetectionPrompt(args: Record<string, string | undefined>): string {
  return `Tune this nano/spool OCSF 1.10.0 detection to reduce false positives:

## Current Detection
\`\`\`yaml
${args.detection_content || 'No detection content provided'}
\`\`\`

## Known False Positive Patterns
${args.false_positive_patterns || 'Not specified - suggest common exclusions based on the detection type'}

## Tuning Options
1. Add exclusion conditions with \`where\` clauses using canonical OCSF 1.10.0 paths (e.g., \`| where NOT src_endpoint.ip IN ("10.1.1.50")\` or \`| where NOT actor.user.name STARTSWITH "svc_"\`)
2. Adjust thresholds in Tier-1 aggregation queries (e.g., increase count or distinct-entity threshold)
3. Add prevalence filtering for rare artifacts (\`| prevalence enrich=true window=24h | where host_count < 3\`, note: requires \`detection_mode: scheduled\`)
4. Add \`alert_cooldown_minutes\` (0-10080) to suppress per-entity re-fire storms on Tier-1 scheduled rules
5. Update \`ai_triage_hints\` with \`ignore_when\` patterns for known benign activity
6. Consider whether a stateless rule can run on nano/spool Tier-0 (\`detection_mode: real-time\`) or requires Tier-1 (\`detection_mode: scheduled\`)

## Guidelines
- Use canonical OCSF 1.10.0 dotted field paths (never legacy flat UDM columns)
- Be specific with exclusions — use exact values when possible
- Preserve detection of actual threats — don't over-tune
- Consider time-based patterns (business hours vs after hours)
- Add comments explaining why each exclusion is added

Provide the tuned detection with explanations for each change:`;
}

function explainDetectionPrompt(args: Record<string, string | undefined>): string {
  return `Explain this nano/spool OCSF 1.10.0 detection rule in plain English:

\`\`\`yaml
${args.detection_content || 'No detection content provided'}
\`\`\`

Provide:
1. **Plain English Summary** - What this detection is looking for
2. **nano/spool Execution Tier** - Whether it runs on Tier-0 in-flight real-time (< 50 ms) or Tier-1 scheduled (and why)
3. **OCSF 1.10.0 Scope** - Which OCSF classes/categories and nested fields it inspects
4. **MITRE ATT&CK Context** - What tactics and techniques this maps to and why
5. **Query Logic Breakdown** - Step-by-step explanation of each nPL stage
6. **Potential False Positives** - Common scenarios that might trigger this detection incorrectly
7. **Tuning Opportunities** - Suggestions for reducing noise while maintaining detection coverage
8. **AI Triage Hints Analysis** - Explanation of the ignore_when and suspicious_when conditions`;
}

function newDetectionWorkflowPrompt(args: Record<string, string | undefined>): string {
  const threatDescription = args.threat_description || 'detection';
  const assignee = args.assignee;

  return `# New Detection Workflow (nano/spool + OCSF 1.10.0)

You are helping create a new nano/spool detection for: **${threatDescription}**

Follow this workflow step by step. STOP after step 6 and wait for user approval before proceeding.

---

## Phase 1: Setup (Do these steps immediately)

### Step 1: Sync Repository
Use \`sync_repo\` tool to ensure we have the latest detections from main.
This will stash any uncommitted changes and pull the latest code.

### Step 2: Create GitHub Issue
Use \`create_issue\` tool with:
- title: "New Detection: ${threatDescription}"
- body: "Create detection for: ${threatDescription}\\n\\nStatus: In Development"
- labels: ["detection", "in-progress"]
${assignee ? `- assignee: "${assignee}"` : ''}

**Save the issue number from the response.**

### Step 3: Create Feature Branch
Use \`create_branch\` tool with:
- branch_name: "detect/<slug-from-threat-description>"
  (Convert threat description to kebab-case, e.g., "powershell-encoded-commands")

---

## Phase 2: Detection Development

### Step 4: Generate Detection Content
Create a detection file targeting **nano/spool** and **OCSF 1.10.0** with:
- YAML frontmatter with all required fields
- Appropriate execution tier: \`detection_mode: real-time\` for stateless single-event Tier-0 rules (< 50 ms in-flight) or \`detection_mode: scheduled\` for stateful/aggregated Tier-1 rules
- Query using nano/spool nPL syntax with canonical OCSF 1.10.0 filters (\`class_uid=\`, \`category_uid=\`, \`activity_id=\`, \`severity_id=\`, nested fields like \`src_endpoint.ip\`, \`actor.user.name\`, \`process.cmd_line\`, \`http_request.url.hostname\`)
- AI triage hints for analyst guidance
- Appropriate MITRE ATT&CK mappings

Use \`get_schema\` tool first to inspect the live OCSF 1.10.0 field catalog and format reference.

### Step 5: Write Detection File
Use \`write_detection_file\` tool with:
- filename: "<category>/<detection_name>.yaml"
  (e.g., "malware/encoded_powershell.yaml")
- content: The complete detection file

### Step 6: Validate and Test
1. Use \`validate_detection\` tool with the detection content (runs both local OCSF 1.10.0 + Tier-0/Tier-1 checks and live nano/spool server validation)
2. Use \`test_detection\` tool to test against historical data (7 days)

---

## STOP AND REPORT

Present the results to the user:
- Detection file content
- Validation results (any errors/warnings and Tier-0 vs Tier-1 classification)
- Test results (number of matches, sample events)
- Any concerns or suggestions

Ask: "Ready to create PR? (yes/no)"

---

## Phase 3: Submit for Review (Only after user approval)

### Step 7: Commit and Push
Use \`commit_and_push\` tool with:
- message: "feat(detection): add ${threatDescription}"
- files: ["detections/<path-to-file>"]

### Step 8: Create Pull Request
Use \`create_pull_request\` tool with:
- title: "feat(detection): ${threatDescription}"
- body: Include:
  - What this detection does
  - Execution tier (Tier-0 real-time vs Tier-1 scheduled) and OCSF 1.10.0 classes covered
  - MITRE ATT&CK mapping
  - Test results summary
  - "Closes #<issue_number>" to link the issue
- issue_number: The issue number from Step 2
- labels: ["detection", "awaiting-review"]

---

## Workflow Complete!

Report to user:
- PR URL
- Issue will automatically close when PR is merged
- Detection is ready for peer review

---

Now execute Phase 1 and Phase 2, then STOP and wait for user approval.`;
}

function suggestHintsPrompt(args: Record<string, string | undefined>): string {
  return `Suggest AI triage hints for this nano/spool OCSF 1.10.0 detection:

## Detection
\`\`\`yaml
${args.detection_content || 'No detection content provided'}
\`\`\`

${args.environment_context ? `## Environment Context\n${args.environment_context}\n` : ''}

## AI Triage Hints Purpose
The ai_triage_hints help analysts quickly identify false positives (ignore_when) vs true positives (suspicious_when).

## Requirements
Generate hints in this format:
\`\`\`yaml
ai_triage_hints:
  ignore_when:
    - "Specific condition indicating benign activity"
    - "Another benign condition"
  suspicious_when:
    - "Specific condition indicating suspicious activity"
    - "Another suspicious condition"
  context: "Brief context about this detection and common false positive scenarios"
\`\`\`

## Guidelines
1. **Be Specific** - Reference canonical OCSF 1.10.0 fields (\`actor.user.name\`, \`process.parent_process.name\`, \`src_endpoint.ip\`, \`http_request.url.hostname\`) and concrete patterns
2. **ignore_when** (2-5 items):
   - Known automated processes or scheduled tasks
   - Expected behavior from specific users, hosts, or services
   - Common false positive patterns for this detection type
3. **suspicious_when** (2-5 items):
   - Unusual timing (after hours, weekends)
   - Anomalous source (unknown host, new user)
   - High volume or frequency
   - Indicators of compromise patterns
4. **context** - 1-2 sentences about common false positives and what to look for

Provide the ai_triage_hints section:`;
}
