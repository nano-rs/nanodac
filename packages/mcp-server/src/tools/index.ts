import { INGESTION_TOOLS, handleIngestionTool } from './ingestion.js';
import { MITRE_TOOLS, handleMitreTool } from './mitre.js';
import { OBSERVABILITY_TOOLS, handleObservabilityTool } from './observability.js';
/**
 * MCP Tools for nano/spool detection management (OCSF 1.10.0)
 */

import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  parseDetectionFile,
  validateDetection,
  parseLookbackToMinutes,
  NanosiemClient,
  detectionToApiPayload,
  bucketEventsByLookback,
} from '@nano-rs/dac-core';

/** API-only mode never exposes filesystem, git or repository authoring tools. */
export const WORKSPACE_TOOLS = [...INGESTION_TOOLS, ...MITRE_TOOLS, ...OBSERVABILITY_TOOLS];

/** Tool definitions */
export const TOOLS = [
  ...INGESTION_TOOLS,
  ...MITRE_TOOLS,
  ...OBSERVABILITY_TOOLS,
  {
    name: 'list_detections',
    description: 'List all detection rules from nano/spool',
    inputSchema: {
      type: 'object' as const,
      properties: {
        severity: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'low', 'informational'],
          description: 'Filter by severity',
        },
        mode: {
          type: 'string',
          enum: ['staging', 'live', 'alerting', 'paused'],
          description: 'Filter by rule mode',
        },
      },
    },
  },
  {
    name: 'get_detection',
    description: 'Get a single detection rule by ID or name',
    inputSchema: {
      type: 'object' as const,
      properties: {
        id: {
          type: 'string',
          description: 'Detection ID (API TypeID)',
        },
        name: {
          type: 'string',
          description: 'Detection name (alternative to ID)',
        },
      },
    },
  },
  {
    name: 'create_detection',
    description: 'Create a new detection rule from YAML content',
    inputSchema: {
      type: 'object' as const,
      properties: {
        content: {
          type: 'string',
          description: 'Detection file content (YAML frontmatter + query)',
        },
      },
      required: ['content'],
    },
  },
  {
    name: 'update_detection',
    description: 'Update an existing detection rule',
    inputSchema: {
      type: 'object' as const,
      properties: {
        id: {
          type: 'string',
          description: 'Detection ID to update',
        },
        content: {
          type: 'string',
          description: 'New detection file content',
        },
      },
      required: ['id', 'content'],
    },
  },
  {
    name: 'validate_detection',
    description: 'STEP 6a of new detection workflow: Validate detection syntax and schema before committing.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        content: {
          type: 'string',
          description: 'Detection file content to validate',
        },
      },
      required: ['content'],
    },
  },
  {
    name: 'test_detection',
    description: 'STEP 6b of new detection workflow: Test the detection query against historical data to verify it works. Returns grouped alert buckets when alert_mode=grouped.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        query: {
          type: 'string',
          description: 'Detection query to test',
        },
        days: {
          type: 'number',
          description: 'Days of historical data (default: 7)',
        },
        schedule_cron: { type: 'string', description: 'Cron schedule used for stepped backtesting (default: every 5 minutes)' },
        alert_mode: {
          type: 'string',
          enum: ['grouped', 'per_event'],
          description: 'Alert mode — grouped buckets events by lookback window (default: grouped)',
        },
        lookback: {
          type: 'string',
          description: 'Lookback window for grouping (e.g., "15m", "1h"). Required for grouped mode.',
        },
        dataset: {
          type: 'string',
          enum: ['logs', 'spans', 'metrics', 'risk'],
          description: 'Dataset to test against (default: logs)',
        },
      },
      required: ['query'],
    },
  },
  {
    name: 'search',
    description: 'Execute a search query against nano/spool OCSF 1.10.0 logs (or spans/metrics/risk)',
    inputSchema: {
      type: 'object' as const,
      properties: {
        query: {
          type: 'string',
          description: 'Search query (nPL piped syntax)',
        },
        start_time: {
          type: 'string',
          description: 'Start time (ISO 8601 or relative like "-24h")',
        },
        end_time: {
          type: 'string',
          description: 'End time (ISO 8601 or "now")',
        },
        offset: { type: 'integer', minimum: 0, description: 'Result offset for pagination; retain the first-page total_count' },
        limit: {
          type: 'number',
          description: 'Maximum results to return (default: 100)',
        },
        dataset: {
          type: 'string',
          enum: ['logs', 'spans', 'metrics', 'risk'],
          description: 'Dataset to query (default: logs)',
        },
      },
      required: ['query', 'start_time', 'end_time'],
    },
  },
  {
    name: 'generate_hints',
    description: 'Start AI triage hint generation from a saved detection query and metadata; returns a job ID for get_hint_job. Requires melod:detection.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        detection_id: {
          type: 'string',
          description: 'Detection ID to generate hints for',
        },
      },
      required: ['detection_id'],
    },
  },
  {
    name: 'get_hint_job',
    description: 'Read the status and result of async triage hint generation.',
    inputSchema: { type: 'object' as const, properties: { job_id: { type: 'string' } }, required: ['job_id'] },
  },
  {
    name: 'get_schema',
    description: 'STEP 4 of new detection workflow: Get the detection file schema and example format before writing a detection.',
    inputSchema: {
      type: 'object' as const,
      properties: {},
    },
  },
  {
    name: 'create_issue',
    description: 'STEP 2 of new detection workflow: Create a GitHub issue to track the new detection. Save the issue number for linking to PR later. Use only ["detection"] as the label.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        title: {
          type: 'string',
          description: 'Issue title (e.g., "New Detection: brute force SSH attacks")',
        },
        body: {
          type: 'string',
          description: 'Issue description with details',
        },
        labels: {
          type: 'array',
          items: { type: 'string' },
          description: 'Labels - use ["detection"] only',
        },
        assignee: {
          type: 'string',
          description: 'GitHub username to assign the issue to',
        },
      },
      required: ['title'],
    },
  },
  {
    name: 'list_issues',
    description: 'List GitHub issues in the current repository',
    inputSchema: {
      type: 'object' as const,
      properties: {
        state: {
          type: 'string',
          enum: ['open', 'closed', 'all'],
          description: 'Filter by issue state (default: open)',
        },
        labels: {
          type: 'string',
          description: 'Filter by labels (comma-separated)',
        },
        limit: {
          type: 'number',
          description: 'Maximum issues to return (default: 20)',
        },
      },
    },
  },
  // Git workflow tools
  {
    name: 'create_branch',
    description: 'STEP 3 of new detection workflow: Create a feature branch for the new detection (e.g., detect/powershell-encoded-commands).',
    inputSchema: {
      type: 'object' as const,
      properties: {
        branch_name: {
          type: 'string',
          description: 'Branch name (e.g., "detect/powershell-encoded-commands")',
        },
        base: {
          type: 'string',
          description: 'Base branch to create from (default: main)',
        },
      },
      required: ['branch_name'],
    },
  },
  {
    name: 'write_detection_file',
    description: 'STEP 5 of new detection workflow: Write the detection YAML file to the detections/ folder.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        filename: {
          type: 'string',
          description: 'Filename relative to detections/ (e.g., "malware/encoded_powershell.yaml")',
        },
        content: {
          type: 'string',
          description: 'Full detection file content (YAML frontmatter + query)',
        },
      },
      required: ['filename', 'content'],
    },
  },
  {
    name: 'commit_and_push',
    description: 'STEP 7 of new detection workflow (after user approval): Commit the detection file and push to remote.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        message: {
          type: 'string',
          description: 'Commit message',
        },
        files: {
          type: 'array',
          items: { type: 'string' },
          description: 'Files to commit (relative to repo root)',
        },
      },
      required: ['message', 'files'],
    },
  },
  {
    name: 'create_pull_request',
    description: 'STEP 8 of new detection workflow (final step): Create a PR linking to the issue. Issue auto-closes on merge.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        title: {
          type: 'string',
          description: 'PR title',
        },
        body: {
          type: 'string',
          description: 'PR body/description',
        },
        issue_number: {
          type: 'number',
          description: 'Issue number to link (will be closed on merge)',
        },
        labels: {
          type: 'array',
          items: { type: 'string' },
          description: 'Labels to add (e.g., ["awaiting-review", "detection"])',
        },
        draft: {
          type: 'boolean',
          description: 'Create as draft PR (default: false)',
        },
      },
      required: ['title', 'body'],
    },
  },
  {
    name: 'get_current_branch',
    description: 'Get the current git branch name',
    inputSchema: {
      type: 'object' as const,
      properties: {},
    },
  },
  {
    name: 'sync_repo',
    description: 'STEP 1 of new detection workflow: Sync the repository before starting any new detection. Stashes uncommitted changes, checks out main, pulls latest.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        base_branch: {
          type: 'string',
          description: 'Base branch to sync (default: main)',
        },
      },
    },
  },
  // Rule Repository tools
  {
    name: 'list_repositories',
    description: 'List all configured external rule repositories (e.g., SigmaHQ)',
    inputSchema: {
      type: 'object' as const,
      properties: {},
    },
  },
  {
    name: 'sync_repository',
    description: 'Sync rules from a GitHub repository. Fetches the latest rules and converts Sigma rules to nPL.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: {
          type: 'string',
          description: 'Repository name or slug (e.g., "sigma" or "sigma-hq/sigma")',
        },
      },
      required: ['name'],
    },
  },
  {
    name: 'browse_repository',
    description: 'Browse rules in an external repository. Filter by path, severity, or coverage status.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: {
          type: 'string',
          description: 'Repository name or slug',
        },
        path: {
          type: 'string',
          description: 'Folder path to browse (e.g., "windows/process_creation")',
        },
        severity: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'low', 'informational'],
          description: 'Filter by severity',
        },
        coverage: {
          type: 'string',
          enum: ['full', 'partial', 'none'],
          description: 'Filter by coverage status',
        },
        limit: {
          type: 'number',
          description: 'Maximum rules to return (default: 50)',
        },
      },
      required: ['name'],
    },
  },
  {
    name: 'import_rule',
    description: 'Import a rule from an external repository into nano/spool. Can be linked (auto-update) or forked (independent copy).',
    inputSchema: {
      type: 'object' as const,
      properties: {
        repository: {
          type: 'string',
          description: 'Repository name or slug',
        },
        path: {
          type: 'string',
          description: 'Rule file path in the repository',
        },
        linked: {
          type: 'boolean',
          description: 'If true (default), rule stays linked to upstream for updates. If false, creates a forked copy.',
        },
        folder: {
          type: 'string',
          description: 'Local folder for the detection (optional)',
        },
      },
      required: ['repository', 'path'],
    },
  },
  {
    name: 'get_coverage',
    description: 'Get detection coverage analysis. Shows which rules can run based on available log sources.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        repository: {
          type: 'string',
          description: 'Filter by repository name, slug, or ID (optional)',
        },
      },
    },
  },
  // Rule lifecycle tools
  {
    name: 'promote_detection',
    description: 'Promote a detection rule through its lifecycle (staging -> live -> alerting)',
    inputSchema: {
      type: 'object' as const,
      properties: {
        id: {
          type: 'string',
          description: 'Detection ID to promote',
        },
      },
      required: ['id'],
    },
  },
  {
    name: 'demote_detection',
    description: 'Demote a detection rule (alerting -> live)',
    inputSchema: {
      type: 'object' as const,
      properties: {
        id: {
          type: 'string',
          description: 'Detection ID to demote',
        },
      },
      required: ['id'],
    },
  },
  {
    name: 'trigger_detection',
    description: 'Manually trigger a detection rule to execute now',
    inputSchema: {
      type: 'object' as const,
      properties: {
        id: {
          type: 'string',
          description: 'Detection ID to trigger',
        },
      },
      required: ['id'],
    },
  },
  {
    name: 'validate_query',
    description: 'Validate a detection query using nano/spool server-side validation (OCSF 1.10.0 field checks, Tier-0 real-time vs Tier-1 scheduled eligibility, warnings, and field references).',
    inputSchema: {
      type: 'object' as const,
      properties: {
        query: {
          type: 'string',
          description: 'Detection query to validate',
        },
        detection_mode: {
          type: 'string',
          enum: ['real-time', 'scheduled'],
          description: 'Desired detection mode (optional)',
        },
        dataset: {
          type: 'string',
          enum: ['logs', 'spans', 'metrics', 'risk'],
          description: 'Dataset the query targets (default: logs)',
        },
      },
      required: ['query'],
    },
  },
];

/** Get NanoSIEM client from environment */
function getClient(): NanosiemClient {
  const apiUrl = process.env.NANOSIEM_API_URL;
  const searchUrl = process.env.NANOSIEM_SEARCH_URL;
  const apiKey = process.env.NANOSIEM_API_KEY;

  if (!apiUrl) {
    throw new Error('NANOSIEM_API_URL environment variable is required');
  }
  if (!apiKey) {
    throw new Error('NANOSIEM_API_KEY environment variable is required');
  }

  return new NanosiemClient({ apiUrl, searchUrl, apiKey });
}

/**
 * Check if a query might produce sparse/unhelpful alert output
 * Returns warnings if the query uses stats without meaningful context fields
 */
function checkAlertOutputQuality(query: string): string[] {
  const warnings: string[] = [];
  const lowerQuery = query.toLowerCase();

  // Check if query uses stats
  if (lowerQuery.includes('| stats ') || lowerQuery.includes('|stats ')) {
    // Look for good patterns - contextual aggregations
    const hasTimeContext = /min\s*\(\s*time\s*\)|max\s*\(\s*time\s*\)|first_seen|last_seen/i.test(query);
    const hasValuesAgg = /values\s*\(/i.test(query);
    const hasListAgg = /list\s*\(/i.test(query);

    // Check what fields are in the stats output
    const statsMatch = query.match(/\|\s*stats\s+(.+?)(?:\||$)/is);
    if (statsMatch) {
      const statsClause = statsMatch[1];

      // Count how many output fields we have (rough heuristic)
      const byMatch = statsClause.match(/\s+by\s+(.+?)$/i);
      const aggregations = statsClause.replace(/\s+by\s+.+$/i, '');

      // Simple count-only detection
      const isSimpleCount = /^\s*count\s*\(\s*\)\s*(as\s+\w+)?\s*$/i.test(aggregations.trim());

      if (isSimpleCount && !hasValuesAgg && !hasListAgg) {
        warnings.push(
          'Alert output may lack context: query uses simple count() without contextual fields. ' +
          'Consider adding: values(user.name), values(dst_endpoint.hostname), min(time), max(time) ' +
          'so analysts can investigate without running additional queries.'
        );
      } else if (!hasTimeContext && !hasValuesAgg && !hasListAgg) {
        warnings.push(
          'Consider adding time context to alerts: min(time) as first_seen, max(time) as last_seen ' +
          'helps analysts understand the attack timeline.'
        );
      }
    }
  }

  return warnings;
}

/** Parse relative time to ISO string */
function parseRelativeTime(time: string): string {
  if (time === 'now') {
    return new Date().toISOString();
  }

  // Check for relative format like "-24h", "-7d"
  const match = time.match(/^-(\d+)(h|d|m)$/);
  if (match) {
    const value = parseInt(match[1], 10);
    const unit = match[2];
    const now = new Date();

    switch (unit) {
      case 'm':
        now.setMinutes(now.getMinutes() - value);
        break;
      case 'h':
        now.setHours(now.getHours() - value);
        break;
      case 'd':
        now.setDate(now.getDate() - value);
        break;
    }

    return now.toISOString();
  }

  // Assume ISO format
  return time;
}

/** Handle tool calls */
export async function handleToolCall(
  name: string,
  args: Record<string, unknown>
): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
  if (INGESTION_TOOLS.some((tool) => tool.name === name)) return handleIngestionTool(name, args);
  if (name === 'get_mitre_coverage') return handleMitreTool(args);
  if (OBSERVABILITY_TOOLS.some((tool) => tool.name === name)) return handleObservabilityTool(name, args);
  const client = getClient();

  try {
    switch (name) {
      case 'list_detections': {
        const result = await client.listDetections();
        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }

        let detections = result.data!;

        // Apply filters
        if (args.severity) {
          detections = detections.filter((d) => d.severity === args.severity);
        }

        if (args.mode) {
          detections = detections.filter((d) => d.mode === args.mode);
        }

        // Return summary
        const summary = detections.map((d) => ({
          id: d.id,
          name: d.name,
          severity: d.severity,
          mode: d.mode,
          match_count: d.match_count,
        }));

        return {
          content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }],
        };
      }

      case 'get_detection': {
        if (args.id) {
          const result = await client.getDetection(args.id as string);
          if (!result.success) {
            return {
              content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
              isError: true,
            };
          }
          return {
            content: [{ type: 'text', text: JSON.stringify(result.data, null, 2) }],
          };
        }

        if (args.name) {
          const listResult = await client.listDetections();
          if (!listResult.success) {
            return {
              content: [{ type: 'text', text: `Error: ${listResult.error?.message}` }],
              isError: true,
            };
          }
          const detection = listResult.data!.find(
            (d) => d.name === args.name
          );
          if (!detection) {
            return {
              content: [{ type: 'text', text: `Detection not found: ${args.name}` }],
              isError: true,
            };
          }
          return {
            content: [{ type: 'text', text: JSON.stringify(detection, null, 2) }],
          };
        }

        return {
          content: [{ type: 'text', text: 'Either id or name is required' }],
          isError: true,
        };
      }

      case 'create_detection': {
        const parseResult = parseDetectionFile(args.content as string, 'input.yaml');
        if (!parseResult.success) {
          return {
            content: [
              {
                type: 'text',
                text: `Parse errors:\n${parseResult.errors.map((e) => e.message).join('\n')}`,
              },
            ],
            isError: true,
          };
        }

        const validation = validateDetection(parseResult.detection!);
        if (!validation.valid) {
          return {
            content: [
              {
                type: 'text',
                text: `Validation errors:\n${validation.errors.map((e) => `${e.field}: ${e.message}`).join('\n')}`,
              },
            ],
            isError: true,
          };
        }

        // Check alert output quality
        const outputWarnings = checkAlertOutputQuality(parseResult.detection!.query);

        const payload = detectionToApiPayload(parseResult.detection!);
        const result = await client.createDetection(payload);

        if (result.success) {
          let message = `Created detection: ${result.data!.id}\nName: ${result.data!.name}`;
          if (result.data?.warning) {
            message += `\nAPI Warning: ${result.data.warning}`;
          }
          if (outputWarnings.length > 0) {
            message += `\n\n⚠️ Alert Quality Warnings:\n${outputWarnings.map(w => `- ${w}`).join('\n')}`;
          }
          return { content: [{ type: 'text', text: message }] };
        } else {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }
      }

      case 'update_detection': {
        const parseResult = parseDetectionFile(args.content as string, 'input.yaml');
        if (!parseResult.success) {
          return {
            content: [
              {
                type: 'text',
                text: `Parse errors:\n${parseResult.errors.map((e) => e.message).join('\n')}`,
              },
            ],
            isError: true,
          };
        }

        const validation = validateDetection(parseResult.detection!);
        if (!validation.valid) {
          return {
            content: [
              {
                type: 'text',
                text: `Validation errors:\n${validation.errors.map((e) => `${e.field}: ${e.message}`).join('\n')}`,
              },
            ],
            isError: true,
          };
        }

        const payload = detectionToApiPayload(parseResult.detection!);
        const result = await client.updateDetection(args.id as string, payload);

        if (result.success) {
          let message = `Updated detection: ${result.data!.id}`;
          if (result.data?.warning) {
            message += `\nWarning: ${result.data.warning}`;
          }
          return { content: [{ type: 'text', text: message }] };
        } else {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }
      }

      case 'validate_detection': {
        const parseResult = parseDetectionFile(args.content as string, 'input.yaml');
        if (!parseResult.success) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  { valid: false, parseErrors: parseResult.errors },
                  null,
                  2
                ),
              },
            ],
          };
        }

        const detection = parseResult.detection!;
        const validation = validateDetection(detection);
        const outputWarnings = checkAlertOutputQuality(detection.query);

        const tactics = Array.isArray(detection.metadata.mitre_tactics)
          ? detection.metadata.mitre_tactics
          : detection.metadata.mitre_tactics
            ? [detection.metadata.mitre_tactics]
            : undefined;
        const techniques = Array.isArray(detection.metadata.mitre_techniques)
          ? detection.metadata.mitre_techniques
          : detection.metadata.mitre_techniques
            ? [detection.metadata.mitre_techniques]
            : undefined;

        const server = validation.valid
          ? await client.validateQuery(detection.query, detection.metadata.detection_mode, {
              dataset: detection.metadata.dataset,
              mitreTactics: tactics,
              mitreTechniques: techniques,
            })
          : undefined;
        const result = {
          ...validation,
          valid: validation.valid && server?.success === true && server.data?.valid === true,
          serverValidation: server?.success ? server.data : server?.error,
          alertOutputWarnings: outputWarnings.length > 0 ? outputWarnings : undefined,
        };

        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        };
      }

      case 'test_detection': {
        const result = await client.testQuery(
          args.query as string,
          (args.days as number) ?? 7,
          {
            lookbackMinutes: args.lookback ? parseLookbackToMinutes(args.lookback as string) : undefined,
            scheduleCron: args.schedule_cron as string | undefined,
            dataset: args.dataset as string | undefined,
          }
        );

        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }

        const testData = result.data!;
        if (testData.failed_windows) return { content: [{ type: 'text', text: JSON.stringify(testData) }], isError: true };
        const alertMode = (args.alert_mode as string) ?? 'grouped';
        const lookbackStr = args.lookback as string | undefined;

        // Group results by lookback window when alert_mode=grouped
        if (
          alertMode === 'grouped' &&
          lookbackStr &&
          testData.sample_events &&
          testData.sample_events.length > 0
        ) {
          const lookbackMinutes = parseLookbackToMinutes(lookbackStr);
          if (lookbackMinutes) {
            const buckets = bucketEventsByLookback(
              testData.sample_events as Record<string, unknown>[],
              lookbackMinutes
            );
            return {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(
                    { ...testData, grouped_buckets: buckets },
                    null,
                    2
                  ),
                },
              ],
            };
          }
        }

        return {
          content: [{ type: 'text', text: JSON.stringify(testData, null, 2) }],
        };
      }

      case 'search': {
        const startTime = parseRelativeTime(args.start_time as string);
        const endTime = parseRelativeTime(args.end_time as string);

        const result = await client.search(
          args.query as string,
          { start: startTime, end: endTime },
          {
            limit: (args.limit as number) ?? 100,
            offset: args.offset as number | undefined,
            dataset: args.dataset as string | undefined,
          }
        );

        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }

        return {
          content: [{ type: 'text', text: JSON.stringify(result.data, null, 2) }],
        };
      }

      case 'generate_hints': {
        const rule = await client.getDetection(args.detection_id as string);
        if (!rule.success) return { content: [{ type: 'text', text: `Error: ${rule.error?.message}` }], isError: true };
        const result = await client.generateHints(rule.data!);
        return { content: [{ type: 'text', text: JSON.stringify(result.success ? result.data : result.error) }], isError: !result.success };
      }

      case 'get_hint_job': {
        const result = await client.getHintJob(args.job_id as string);
        return { content: [{ type: 'text', text: JSON.stringify(result.success ? result.data : result.error) }], isError: !result.success };
      }

      case 'get_schema': {
        const catalog = await client.getSchema();
        if (!catalog.success) return { content: [{ type: 'text', text: `Error: ${catalog.error?.message}` }], isError: true };
        const schema = `# nano/spool Detection File Format (OCSF 1.10.0, v2.5.0-rc.1+)

A detection file uses YAML frontmatter followed by an nPL query over OCSF 1.10.0 events (normalized by nano/etch and stored in nano/spool).

## Required Fields
- title: Snake_case identifier (e.g., suspicious_powershell_execution)
- description: What the detection identifies
- severity: critical | high | medium | low | informational
- mode: staging | live | alerting | paused (default: staging)
- detection_mode: real-time | scheduled (default: scheduled)
- query: nano/spool nPL piped query syntax

## Optional Fields
- dataset: logs | spans | metrics | risk (default: logs; spans/metrics/risk are scheduled-only)
- source_slug: Ingestion source binding for live/alerting rules spanning multiple sources
- author: Detection author name
- schedule: Cron expression for scheduled rules (e.g., "*/5 * * * *")
- lookback: Time window (e.g., "15m", "1h", "24h")
- alert_mode: grouped | per_event (default: grouped) — per_event creates one alert per matched event
- alert_cooldown_minutes: Per-(rule, entity) alert cooldown in minutes (0-10080)
- risk_score: Base risk score (0-100)
- risk_entity_field: Canonical OCSF field for risk entity extraction (e.g., "src_endpoint.ip", "device.hostname")
- folder: Organizational folder (e.g., "identity", "endpoint", "network", "cloud", "stash")
- mitre_tactics: MITRE ATT&CK tactic ID (e.g., "TA0011")
- mitre_techniques: MITRE ATT&CK technique ID (e.g., "T1071")
- tags: Array of category tags
- reference_url: URL with more information
- ai_triage_hints: Object with ignore_when, suspicious_when, context
- case_visibility: public | group | private (default: public)
- auto_tuning: Object with enabled, min_confidence, critical
- playbook: Shorthand ("none", "adaptive", or "pb_<typeid>")

## Execution Tiers on nano/spool (Zero Materialized Views)
- **Tier-0 Real-Time (\`detection_mode: real-time\`)**: Stateless single-event filters and stateless transforms (\`| where\`, \`| eval\`, \`| risk\`, \`| rename\`, \`| table\`, \`| fields\`). Evaluated in-flight at ingest (< 50 ms), 100% immune to late-arriving logs. \`class_uid=2004\` (detection_finding) is excluded from Tier-0 to prevent feedback loops.
- **Tier-1 Scheduled (\`detection_mode: scheduled\`)**: Stateful / cross-event queries (\`| stats\`, \`| timechart\`, \`| eventstats\`, \`| prevalence\`, \`| join\`, \`| dedup\`, \`| top\`, \`| rare\`, \`| sort\`, \`| head\`) and non-logs datasets (\`dataset: risk\`, \`spans\`, \`metrics\`). Evaluated on cron schedule with 72h late-arrival back-checks.

## Query Syntax (OCSF 1.10.0)
Start queries with canonical OCSF 1.10.0 filters (\`class_uid=\`, \`category_uid=\`, \`activity_id=\`, \`severity_id=\`, \`metadata.log_source=\`, or nested OCSF paths like \`src_endpoint.ip\`, \`actor.user.name\`, \`process.cmd_line\`, \`http_request.url.hostname\`):
class_uid=3002
  | where status_id=2
  | stats count() as failed_attempts by src_endpoint.ip, user.name
  | where failed_attempts > 10

## Common OCSF 1.10.0 Classes
- 1001: file_activity | 1007: process_activity | 2004: detection_finding
- 3002: authentication | 3003: authorize_session | 4001: network_activity
- 4002: http_activity | 4003: dns_activity | 4015: dns_zone_transfer_activity (new in 1.10.0)

## Available Commands
- where: Filter events (e.g., where status_id=2)
- eval: Compute derived fields (e.g., eval suspicious=lower(process.cmd_line) CONTAINS "-enc")
- stats: Aggregate (e.g., stats count() by src_endpoint.ip)
- timechart: Time-based aggregation
- table / fields: Select specific fields
- sort: Order results
- head / tail: Limit results
- prevalence: Enrich with native Gear-1 prevalence data
- lookup: Join with lookup tables
- risk: Add risk scoring (e.g., | risk score=50 entity=src_endpoint.ip factor="description")

## Example Detection
\`\`\`yaml
---
title: high_failed_login_attempts
description: Detects brute force attacks via excessive failed logins
author: security_team
severity: high
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
alert_mode: grouped
folder: identity
mitre_tactics: TA0006
mitre_techniques: T1110
tags:
  - authentication
  - brute_force
  - ocsf
ai_triage_hints:
  ignore_when:
    - "Source IP is from known scanner (e.g., security tools)"
    - "User is a service account with expected auth patterns"
  suspicious_when:
    - "Multiple usernames targeted from same IP"
    - "Activity occurs outside business hours"
  context: "Failed logins can be normal but excessive attempts from one source often indicate brute force."
---
class_uid=3002
| where status_id=2
| stats count() as failed_attempts,
        values(user.name) as targeted_users,
        min(time) as first_seen,
        max(time) as last_seen
  by src_endpoint.ip
| where failed_attempts > 10
| risk score=50 entity=src_endpoint.ip factor="Failed login attempts"
| where failed_attempts > 50
| risk score=80 factor="High volume brute force"
| table src_endpoint.ip, targeted_users, failed_attempts, first_seen, last_seen, risk_score, risk_factors
\`\`\``;

        return {
          content: [{ type: 'text', text: schema }, { type: 'text', text: JSON.stringify(catalog.data) }],
        };
      }

      case 'create_issue': {
        // Use gh CLI to create GitHub issue
        const { execSync } = await import('child_process');

        try {
          // Check if gh is available
          execSync('gh --version', { stdio: 'ignore' });
        } catch {
          return {
            content: [
              {
                type: 'text',
                text: 'GitHub CLI (gh) is not installed or not authenticated.\nInstall from: https://cli.github.com/',
              },
            ],
            isError: true,
          };
        }

        const ghArgs = ['issue', 'create', '--title', args.title as string];

        if (args.body) {
          ghArgs.push('--body', args.body as string);
        }

        if (args.labels && Array.isArray(args.labels)) {
          for (const label of args.labels as string[]) {
            ghArgs.push('--label', label);
          }
        }

        if (args.assignee) {
          ghArgs.push('--assignee', args.assignee as string);
        }

        try {
          const result = execSync(`gh ${ghArgs.map(a => `"${a.replace(/"/g, '\\"')}"`).join(' ')}`, {
            encoding: 'utf-8',
          });

          return {
            content: [
              {
                type: 'text',
                text: `GitHub issue created successfully!\n\n${result.trim()}`,
              },
            ],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to create issue: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      case 'list_issues': {
        const { execSync } = await import('child_process');

        try {
          execSync('gh --version', { stdio: 'ignore' });
        } catch {
          return {
            content: [
              {
                type: 'text',
                text: 'GitHub CLI (gh) is not installed or not authenticated.\nInstall from: https://cli.github.com/',
              },
            ],
            isError: true,
          };
        }

        const ghArgs = ['issue', 'list', '--json', 'number,title,state,labels,url'];

        if (args.state) {
          ghArgs.push('--state', args.state as string);
        }

        if (args.labels) {
          ghArgs.push('--label', args.labels as string);
        }

        const limit = (args.limit as number) || 20;
        ghArgs.push('--limit', String(limit));

        try {
          const result = execSync(`gh ${ghArgs.join(' ')}`, { encoding: 'utf-8' });
          const issues = JSON.parse(result);

          if (issues.length === 0) {
            return {
              content: [{ type: 'text', text: 'No issues found.' }],
            };
          }

          return {
            content: [{ type: 'text', text: JSON.stringify(issues, null, 2) }],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to list issues: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      // Git workflow tools
      case 'create_branch': {
        const { execSync } = await import('child_process');

        try {
          const branchName = args.branch_name as string;
          const base = (args.base as string) || 'main';

          // Fetch latest and create branch
          execSync(`git fetch origin ${base}`, { encoding: 'utf-8', stdio: 'pipe' });
          execSync(`git checkout -b ${branchName} origin/${base}`, { encoding: 'utf-8', stdio: 'pipe' });

          return {
            content: [
              {
                type: 'text',
                text: `Created and switched to branch: ${branchName}\nBased on: origin/${base}`,
              },
            ],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to create branch: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      case 'write_detection_file': {
        const { writeFileSync, mkdirSync, existsSync } = await import('fs');
        const { dirname, join } = await import('path');

        try {
          const filename = args.filename as string;
          const content = args.content as string;

          // Determine detections directory (check for nanodac config or use default)
          const detectionsDir = process.env.NANODAC_DETECTIONS_DIR || 'detections';
          const filePath = join(detectionsDir, filename);
          const dir = dirname(filePath);

          // Create directory if needed
          if (!existsSync(dir)) {
            mkdirSync(dir, { recursive: true });
          }

          // Write the file
          writeFileSync(filePath, content, 'utf-8');

          return {
            content: [
              {
                type: 'text',
                text: `Detection file written: ${filePath}`,
              },
            ],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to write file: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      case 'commit_and_push': {
        const { execSync } = await import('child_process');

        try {
          const message = args.message as string;
          const files = args.files as string[];

          // Add files
          for (const file of files) {
            execSync(`git add "${file}"`, { encoding: 'utf-8', stdio: 'pipe' });
          }

          // Commit
          execSync(`git commit -m "${message.replace(/"/g, '\\"')}"`, {
            encoding: 'utf-8',
            stdio: 'pipe',
          });

          // Push with upstream tracking
          const branch = execSync('git rev-parse --abbrev-ref HEAD', {
            encoding: 'utf-8',
          }).trim();
          execSync(`git push -u origin ${branch}`, { encoding: 'utf-8', stdio: 'pipe' });

          return {
            content: [
              {
                type: 'text',
                text: `Committed and pushed:\n- Files: ${files.join(', ')}\n- Message: ${message}\n- Branch: ${branch}`,
              },
            ],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to commit/push: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      case 'create_pull_request': {
        const { execSync } = await import('child_process');

        try {
          const title = args.title as string;
          let body = args.body as string;
          const issueNumber = args.issue_number as number | undefined;
          const labels = args.labels as string[] | undefined;
          const draft = args.draft as boolean | undefined;

          // Add issue closing reference if provided
          if (issueNumber) {
            body = `${body}\n\nCloses #${issueNumber}`;
          }

          const ghArgs = ['pr', 'create', '--title', `"${title.replace(/"/g, '\\"')}"`, '--body', `"${body.replace(/"/g, '\\"')}"`];

          if (labels && labels.length > 0) {
            for (const label of labels) {
              ghArgs.push('--label', label);
            }
          }

          if (draft) {
            ghArgs.push('--draft');
          }

          const result = execSync(`gh ${ghArgs.join(' ')}`, { encoding: 'utf-8' });

          return {
            content: [
              {
                type: 'text',
                text: `Pull request created!\n${result.trim()}${issueNumber ? `\n\nLinked to issue #${issueNumber} (will close on merge)` : ''}`,
              },
            ],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to create PR: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      case 'get_current_branch': {
        const { execSync } = await import('child_process');

        try {
          const branch = execSync('git rev-parse --abbrev-ref HEAD', {
            encoding: 'utf-8',
          }).trim();

          return {
            content: [{ type: 'text', text: branch }],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to get branch: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      case 'sync_repo': {
        const { execSync } = await import('child_process');

        try {
          const baseBranch = (args.base_branch as string) || 'main';
          const results: string[] = [];

          // Check for uncommitted changes
          const status = execSync('git status --porcelain', { encoding: 'utf-8' }).trim();
          if (status) {
            // Stash any uncommitted changes
            execSync('git stash push -m "nanodac: auto-stash before sync"', {
              encoding: 'utf-8',
              stdio: 'pipe',
            });
            results.push('Stashed uncommitted changes');
          }

          // Get current branch
          const currentBranch = execSync('git rev-parse --abbrev-ref HEAD', {
            encoding: 'utf-8',
          }).trim();

          // Checkout base branch if not already on it
          if (currentBranch !== baseBranch) {
            execSync(`git checkout ${baseBranch}`, { encoding: 'utf-8', stdio: 'pipe' });
            results.push(`Switched to ${baseBranch}`);
          }

          // Pull latest
          execSync(`git pull origin ${baseBranch}`, { encoding: 'utf-8', stdio: 'pipe' });
          results.push(`Pulled latest from origin/${baseBranch}`);

          // Get latest commit for reference
          const latestCommit = execSync('git log -1 --oneline', { encoding: 'utf-8' }).trim();

          return {
            content: [
              {
                type: 'text',
                text: `Repository synced successfully!\n\n${results.join('\n')}\n\nLatest commit: ${latestCommit}`,
              },
            ],
          };
        } catch (error) {
          return {
            content: [
              {
                type: 'text',
                text: `Failed to sync repo: ${error instanceof Error ? error.message : String(error)}`,
              },
            ],
            isError: true,
          };
        }
      }

      // Rule Repository tools
      case 'list_repositories': {
        const apiUrl = process.env.NANOSIEM_API_URL;
        const apiKey = process.env.NANOSIEM_API_KEY;

        const response = await fetch(`${apiUrl}/api/rule-repositories`, {
          headers: {
            'X-API-Key': apiKey!,
            'Content-Type': 'application/json',
          },
        });

        if (!response.ok) {
          return {
            content: [{ type: 'text', text: `Failed to fetch repositories: ${response.statusText}` }],
            isError: true,
          };
        }

        const data = await response.json() as { repositories: unknown[] };
        return {
          content: [{ type: 'text', text: JSON.stringify(data.repositories, null, 2) }],
        };
      }

      case 'sync_repository': {
        const apiUrl = process.env.NANOSIEM_API_URL;
        const apiKey = process.env.NANOSIEM_API_KEY;
        const repoName = args.name as string;

        // First find the repository
        const listResponse = await fetch(`${apiUrl}/api/rule-repositories`, {
          headers: {
            'X-API-Key': apiKey!,
            'Content-Type': 'application/json',
          },
        });

        if (!listResponse.ok) {
          return {
            content: [{ type: 'text', text: `Failed to fetch repositories: ${listResponse.statusText}` }],
            isError: true,
          };
        }

        const data = await listResponse.json() as { repositories: Array<{ id: string; name: string; slug: string }> };
        const repo = data.repositories.find(r => r.name === repoName || r.slug === repoName);

        if (!repo) {
          return {
            content: [{ type: 'text', text: `Repository not found: ${repoName}` }],
            isError: true,
          };
        }

        // Sync the repository
        const syncResponse = await fetch(`${apiUrl}/api/rule-repositories/${repo.id}/sync`, {
          method: 'POST',
          headers: {
            'X-API-Key': apiKey!,
            'Content-Type': 'application/json',
          },
        });

        if (!syncResponse.ok) {
          const error = await syncResponse.text();
          return {
            content: [{ type: 'text', text: `Sync failed: ${error}` }],
            isError: true,
          };
        }

        const result = await syncResponse.json();
        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        };
      }

      case 'browse_repository': {
        const apiUrl = process.env.NANOSIEM_API_URL;
        const apiKey = process.env.NANOSIEM_API_KEY;
        const repoName = args.name as string;

        // Find the repository
        const listResponse = await fetch(`${apiUrl}/api/rule-repositories`, {
          headers: {
            'X-API-Key': apiKey!,
            'Content-Type': 'application/json',
          },
        });

        if (!listResponse.ok) {
          return {
            content: [{ type: 'text', text: `Failed to fetch repositories: ${listResponse.statusText}` }],
            isError: true,
          };
        }

        const data = await listResponse.json() as { repositories: Array<{ id: string; name: string; slug: string }> };
        const repo = data.repositories.find(r => r.name === repoName || r.slug === repoName);

        if (!repo) {
          return {
            content: [{ type: 'text', text: `Repository not found: ${repoName}` }],
            isError: true,
          };
        }

        // Build query params
        const params = new URLSearchParams();
        if (args.path) params.set('path_prefix', args.path as string);
        if (args.severity) params.set('severity', args.severity as string);
        if (args.coverage) params.set('coverage_status', args.coverage as string);
        params.set('limit', String((args.limit as number) || 50));

        const query = params.toString();
        const rulesResponse = await fetch(
          `${apiUrl}/api/rule-repositories/${repo.id}/rules${query ? `?${query}` : ''}`,
          {
            headers: {
              'X-API-Key': apiKey!,
              'Content-Type': 'application/json',
            },
          }
        );

        if (!rulesResponse.ok) {
          const error = await rulesResponse.text();
          return {
            content: [{ type: 'text', text: `Failed to fetch rules: ${error}` }],
            isError: true,
          };
        }

        const rules = await rulesResponse.json();
        return {
          content: [{ type: 'text', text: JSON.stringify(rules, null, 2) }],
        };
      }

      case 'import_rule': {
        const apiUrl = process.env.NANOSIEM_API_URL;
        const apiKey = process.env.NANOSIEM_API_KEY;
        const repoName = args.repository as string;
        const rulePath = args.path as string;

        // Find the repository
        const listResponse = await fetch(`${apiUrl}/api/rule-repositories`, {
          headers: {
            'X-API-Key': apiKey!,
            'Content-Type': 'application/json',
          },
        });

        if (!listResponse.ok) {
          return {
            content: [{ type: 'text', text: `Failed to fetch repositories: ${listResponse.statusText}` }],
            isError: true,
          };
        }

        const data = await listResponse.json() as { repositories: Array<{ id: string; name: string; slug: string }> };
        const repo = data.repositories.find(r => r.name === repoName || r.slug === repoName);

        if (!repo) {
          return {
            content: [{ type: 'text', text: `Repository not found: ${repoName}` }],
            isError: true,
          };
        }

        // Get preview first
        const previewResponse = await fetch(
          `${apiUrl}/api/rule-repositories/${repo.id}/rules/preview/${encodeURIComponent(rulePath)}`,
          {
            headers: {
              'X-API-Key': apiKey!,
              'Content-Type': 'application/json',
            },
          }
        );

        if (!previewResponse.ok) {
          const error = await previewResponse.text();
          return {
            content: [{ type: 'text', text: `Failed to preview rule: ${error}` }],
            isError: true,
          };
        }

        const preview = await previewResponse.json() as Record<string, unknown>;

        // Perform import
        const importType = args.linked !== false ? 'linked' : 'forked';
        const importResponse = await fetch(
          `${apiUrl}/api/rule-repositories/${repo.id}/rules/import/${encodeURIComponent(rulePath)}`,
          {
            method: 'POST',
            headers: {
              'X-API-Key': apiKey!,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              import_type: importType,
              folder: args.folder,
            }),
          }
        );

        if (!importResponse.ok) {
          const error = await importResponse.text();
          return {
            content: [{ type: 'text', text: `Import failed: ${error}` }],
            isError: true,
          };
        }

        const result = await importResponse.json() as Record<string, unknown>;
        return {
          content: [{
            type: 'text',
            text: `Rule imported successfully!\n\nDetection ID: ${result.detection_rule_id}\nImport type: ${result.import_type}\n\nPreview:\n${JSON.stringify(preview, null, 2)}`,
          }],
        };
      }

      case 'get_coverage': {
        const apiUrl = process.env.NANOSIEM_API_URL;
        const apiKey = process.env.NANOSIEM_API_KEY;

        const params = new URLSearchParams();
        if (args.repository) {
          const list = await fetch(`${apiUrl}/api/rule-repositories`, { headers: { 'X-API-Key': apiKey! } });
          if (!list.ok) throw new Error(`Repository lookup failed (HTTP ${list.status})`);
          const data = await list.json() as { repositories: Array<{ id: string; name: string; slug: string }> };
          const repo = data.repositories.find(r => [r.id, r.name, r.slug].includes(args.repository as string));
          if (!repo) throw new Error('Repository not found');
          params.set('repository_id', repo.id);
        }

        const query = params.toString();
        const response = await fetch(
          `${apiUrl}/api/rule-repositories/coverage${query ? `?${query}` : ''}`,
          {
            headers: {
              'X-API-Key': apiKey!,
              'Content-Type': 'application/json',
            },
          }
        );

        if (!response.ok) {
          const error = await response.text();
          return {
            content: [{ type: 'text', text: `Failed to get coverage: ${error}` }],
            isError: true,
          };
        }

        const result = await response.json();
        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        };
      }

      // Rule lifecycle tools
      case 'promote_detection': {
        const result = await client.promoteDetection(args.id as string);
        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }
        return {
          content: [
            {
              type: 'text',
              text: `Promoted: ${result.data!.name} -> mode: ${result.data!.mode}`,
            },
          ],
        };
      }

      case 'demote_detection': {
        const result = await client.demoteDetection(args.id as string);
        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }
        return {
          content: [
            {
              type: 'text',
              text: `Demoted: ${result.data!.name} -> mode: ${result.data!.mode}`,
            },
          ],
        };
      }

      case 'trigger_detection': {
        const result = await client.triggerDetection(args.id as string);
        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }
        const windowInfo = result.data?.window_end
          ? ` (window: ${result.data.window_start} to ${result.data.window_end})`
          : '';
        return {
          content: [
            {
              type: 'text',
              text: `Triggered rule ${args.id} on nano/spool${windowInfo}`,
            },
          ],
        };
      }

      case 'validate_query': {
        const result = await client.validateQuery(
          args.query as string,
          args.detection_mode as string | undefined,
          { dataset: args.dataset as string | undefined }
        );
        if (!result.success) {
          return {
            content: [{ type: 'text', text: `Error: ${result.error?.message}` }],
            isError: true,
          };
        }
        return {
          content: [{ type: 'text', text: JSON.stringify(result.data, null, 2) }],
        };
      }

      default:
        return {
          content: [{ type: 'text', text: `Unknown tool: ${name}` }],
          isError: true,
        };
    }
  } catch (error) {
    return {
      content: [
        {
          type: 'text',
          text: `Error: ${error instanceof Error ? error.message : String(error)}`,
        },
      ],
      isError: true,
    };
  }
}
