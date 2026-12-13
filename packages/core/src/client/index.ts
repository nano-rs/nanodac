/**
 * nano/spool API client
 *
 * Handles communication with the nano/spool detection, schema, and search APIs
 */

import type {
  AiTriageHints,
  CircuitBreakerResetResponse,
  Detection,
  DetectionApiPayload,
  DetectionDataset,
  DetectionFrontmatter,
  DetectionRule,
  DetectionResponse,
  HistoricalAnalysisResult,
  SearchResult,
  ValidateDetectionResponse,
  FormatQueryResponse,
  DetectionMatchesResponse,
  BulkUpdateRulesResponse,
  ImportRulesResponse,
  TriggerDetectionResponse,
} from '../schema/types.js';
import { parseLookbackToMinutes } from '../validator/index.js';

/** Client configuration */
export interface NanosiemClientConfig {
  /** nano/spool API base URL (e.g., "https://nano.example.com" or "http://localhost:8080") */
  apiUrl: string;
  /** Search service URL (optional; defaults to apiUrl, e.g., "https://nano.example.com:3002") */
  searchUrl?: string;
  /** API key for authentication */
  apiKey: string;
  /** Request timeout in milliseconds (default: 30000) */
  timeout?: number;
}

/** API response wrapper */
export interface ApiResponse<T> {
  /** Whether the request succeeded */
  success: boolean;
  /** Response data (if successful) */
  data?: T;
  /** Error information (if failed) */
  error?: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

/**
 * nano/spool API client
 */
export class NanosiemClient {
  private apiUrl: string;
  private searchUrl: string;
  private apiKey: string;
  private timeout: number;

  constructor(config: NanosiemClientConfig) {
    this.apiUrl = config.apiUrl.replace(/\/$/, '');
    this.searchUrl = config.searchUrl?.replace(/\/$/, '') || this.apiUrl;
    this.apiKey = config.apiKey;
    this.timeout = config.timeout ?? 30000;
  }

  /**
   * Make an API request
   */
  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    useSearchUrl = false
  ): Promise<ApiResponse<T>> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    const baseUrl = useSearchUrl ? this.searchUrl : this.apiUrl;

    try {
      const response = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': this.apiKey,
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        const errorBody = await response.json().catch(() => ({}));
        return {
          success: false,
          error: {
            code: `HTTP_${response.status}`,
            message:
              (errorBody as { error?: { message?: string } }).error?.message ||
              (errorBody as { message?: string }).message ||
              response.statusText,
            details: errorBody as Record<string, unknown>,
          },
        };
      }

      const data = (await response.json()) as T;
      return { success: true, data };
    } catch (error) {
      clearTimeout(timeoutId);

      if (error instanceof Error && error.name === 'AbortError') {
        return {
          success: false,
          error: {
            code: 'TIMEOUT',
            message: `Request timed out after ${this.timeout}ms`,
          },
        };
      }

      return {
        success: false,
        error: {
          code: 'NETWORK_ERROR',
          message: error instanceof Error ? error.message : 'Unknown error',
        },
      };
    }
  }

  // ==================== Detection Endpoints ====================

  /**
   * List all detection rules
   */
  async listDetections(): Promise<ApiResponse<DetectionRule[]>> {
    return this.request<DetectionRule[]>('GET', '/api/rules');
  }

  /**
   * Get a single detection rule by ID
   */
  async getDetection(id: string): Promise<ApiResponse<DetectionRule>> {
    return this.request<DetectionRule>('GET', `/api/rules/${id}`);
  }

  /**
   * Create a new detection rule
   */
  async createDetection(
    payload: DetectionApiPayload
  ): Promise<ApiResponse<DetectionResponse>> {
    return this.request<DetectionResponse>('POST', '/api/rules', payload);
  }

  /**
   * Update an existing detection rule
   */
  async updateDetection(
    id: string,
    payload: Partial<DetectionApiPayload>
  ): Promise<ApiResponse<DetectionResponse>> {
    return this.request<DetectionResponse>(
      'PUT',
      `/api/rules/${id}`,
      payload
    );
  }

  /**
   * Delete a detection rule
   */
  async deleteDetection(
    id: string
  ): Promise<ApiResponse<{ deleted: boolean }>> {
    return this.request<{ deleted: boolean }>(
      'DELETE',
      `/api/rules/${id}`
    );
  }

  /** Pause a detection rule from its current guarded mode. */
  async pauseDetection(id: string): Promise<ApiResponse<DetectionRule>> {
    return this.guardedLifecycleTransition(id, 'pause');
  }

  /** Resume a paused rule to its persisted pre-pause mode. */
  async resumeDetection(id: string): Promise<ApiResponse<DetectionRule>> {
    return this.guardedLifecycleTransition(id, 'resume');
  }

  /**
   * Test a detection rule against historical data
   */
  async testDetection(
    id: string,
    days?: number
  ): Promise<ApiResponse<HistoricalAnalysisResult>> {
    return this.request<HistoricalAnalysisResult>(
      'POST',
      `/api/rules/${id}/test`,
      { days: days ?? 7 }
    );
  }

  /**
   * Test a query without creating a detection
   */
  async testQuery(
    query: string,
    days?: number,
    options?: {
      timeRange?: { start: string; end: string };
      scheduleCron?: string;
      lookbackMinutes?: number;
      dataset?: DetectionDataset | string;
    }
  ): Promise<ApiResponse<HistoricalAnalysisResult>> {
    return this.request<HistoricalAnalysisResult>(
      'POST',
      '/api/rules/test',
      {
        query,
        days: days ?? 7,
        time_range: options?.timeRange,
        schedule_cron: options?.scheduleCron,
        lookback_minutes: options?.lookbackMinutes,
        dataset: options?.dataset ?? 'logs',
      }
    );
  }

  // ==================== Search Endpoints ====================

  /**
   * Execute a search query
   */
  async search(
    query: string,
    timeRange: { start: string; end: string },
    options?: {
      limit?: number;
      offset?: number;
      includeSQL?: boolean;
      dataset?: DetectionDataset | string;
    }
  ): Promise<ApiResponse<SearchResult>> {
    return this.request<SearchResult>(
      'POST',
      '/api/search',
      {
        query,
        time_range: timeRange,
        limit: options?.limit,
        offset: options?.offset,
        include_sql: options?.includeSQL,
        skip_histogram: true,
        skip_field_stats: true,
        dataset: options?.dataset ?? 'logs',
      },
      true // Use search URL
    );
  }

  /** Read the nano/spool tenant's active OCSF field catalog, bypassing intermediary caches. */
  async getSchema(): Promise<ApiResponse<import('../schema/types.js').SchemaFieldsResponse>> {
    const result = await this.request<import('../schema/types.js').SchemaFieldsResponse>(
      'GET', `/api/schema/fields?_=${Date.now()}`);
    if (result.success && result.data?.schema !== 'ocsf') {
      return { success: false, error: { code: 'UNSUPPORTED_SCHEMA', message: 'An OCSF nano/spool deployment is required' } };
    }
    return result;
  }

  async generateHints(rule: DetectionRule): Promise<ApiResponse<{ job_id: string; status: string }>> {
    return this.request('POST', '/api/melod/detection/hints', {
      query: rule.query, description: rule.description, severity: rule.severity,
      mitre_tactics: rule.mitre_tactics, mitre_techniques: rule.mitre_techniques, narrative: rule.narrative,
    });
  }

  async getHintJob(jobId: string): Promise<ApiResponse<{ job_id: string; status: string; result?: unknown; error?: string }>> {
    return this.request('GET', `/api/melod/jobs/${encodeURIComponent(jobId)}?_=${Date.now()}`);
  }

  // ==================== Health Check ====================

  /**
   * Check API health
   */
  async healthCheck(): Promise<
    ApiResponse<{ status: string; version?: string }>
  > {
    return this.request<{ status: string; version?: string }>('GET', '/health');
  }

  // ==================== Rule Lifecycle ====================

  private async guardedLifecycleTransition(
    id: string,
    action: 'pause' | 'resume' | 'promote' | 'demote'
  ): Promise<ApiResponse<DetectionRule>> {
    const current = await this.getDetection(id);
    if (!current.success) return current;
    if (!current.data) {
      return {
        success: false,
        error: {
          code: 'INVALID_RESPONSE',
          message: `nano/spool returned no rule state before ${action}`,
        },
      };
    }
    return this.request<DetectionRule>(
      'POST',
      `/api/rules/${id}/${action}`,
      { expected_mode: current.data.mode }
    );
  }

  /**
   * Promote a rule by one guarded step (staging -> live -> alerting)
   */
  async promoteDetection(id: string): Promise<ApiResponse<DetectionRule>> {
    return this.guardedLifecycleTransition(id, 'promote');
  }

  /**
   * Demote a rule by one guarded step (alerting -> live -> staging)
   */
  async demoteDetection(id: string): Promise<ApiResponse<DetectionRule>> {
    return this.guardedLifecycleTransition(id, 'demote');
  }

  /**
   * Manually trigger a rule to execute now
   */
  async triggerDetection(
    id: string
  ): Promise<ApiResponse<TriggerDetectionResponse>> {
    return this.request<TriggerDetectionResponse>(
      'POST',
      `/api/rules/${id}/trigger`
    );
  }

  /**
   * Reset a soft-paused detection rule's circuit breaker (nano/spool)
   */
  async resetCircuitBreaker(
    id: string
  ): Promise<ApiResponse<CircuitBreakerResetResponse>> {
    return this.request<CircuitBreakerResetResponse>(
      'POST',
      `/api/detections/${id}/circuit-breaker/reset`
    );
  }

  // ==================== Query Tools ====================

  /**
   * Validate a query using nano/spool server-side validation
   */
  async validateQuery(
    query: string,
    detectionMode?: string,
    options?: {
      dataset?: DetectionDataset | string;
      mitreTactics?: string[];
      mitreTechniques?: string[];
      ruleId?: string;
    }
  ): Promise<ApiResponse<ValidateDetectionResponse>> {
    return this.request<ValidateDetectionResponse>('POST', '/api/rules/validate', {
      query,
      detection_mode: detectionMode,
      ...(options?.dataset ? { dataset: options.dataset } : {}),
      ...(options?.mitreTactics ? { mitre_tactics: options.mitreTactics } : {}),
      ...(options?.mitreTechniques ? { mitre_techniques: options.mitreTechniques } : {}),
      ...(options?.ruleId ? { rule_id: options.ruleId } : {}),
    });
  }

  /**
   * Format a query with pretty-printing
   */
  async formatQuery(query: string): Promise<ApiResponse<FormatQueryResponse>> {
    return this.request<FormatQueryResponse>('POST', '/api/rules/format', {
      query,
    });
  }

  // ==================== Matches & Stats ====================

  /**
   * Get detection matches for a rule
   */
  async getMatches(
    id: string,
    params?: { limit?: number; offset?: number; start_time?: string; end_time?: string }
  ): Promise<ApiResponse<DetectionMatchesResponse>> {
    const query = new URLSearchParams();
    if (params?.limit) query.set('limit', String(params.limit));
    if (params?.offset) query.set('offset', String(params.offset));
    if (params?.start_time) query.set('start_time', params.start_time);
    if (params?.end_time) query.set('end_time', params.end_time);
    const qs = query.toString();
    return this.request<DetectionMatchesResponse>(
      'GET',
      `/api/rules/${id}/matches${qs ? `?${qs}` : ''}`
    );
  }

  /**
   * Get detection stats (match counts by day)
   */
  async getStats(
    days?: number
  ): Promise<ApiResponse<Record<string, unknown>>> {
    const qs = days ? `?days=${days}` : '';
    return this.request<Record<string, unknown>>('GET', `/api/rules/stats${qs}`);
  }

  // ==================== Bulk Operations ====================

  /**
   * Bulk update rule modes
   */
  async bulkUpdate(
    ruleIds: string[],
    mode: string
  ): Promise<ApiResponse<BulkUpdateRulesResponse>> {
    return this.request<BulkUpdateRulesResponse>('POST', '/api/rules/bulk-update', {
      rule_ids: ruleIds,
      mode,
    });
  }

  /**
   * Import rules in bulk
   */
  async importRules(
    rules: DetectionApiPayload[]
  ): Promise<ApiResponse<ImportRulesResponse>> {
    return this.request<ImportRulesResponse>('POST', '/api/rules/import', {
      rules,
    });
  }

  /**
   * Export all rules
   */
  async exportRules(): Promise<ApiResponse<DetectionRule[]>> {
    return this.request<DetectionRule[]>('GET', '/api/rules/export');
  }

}

// ==================== Conversion Utilities ====================

/**
 * Convert a parsed Detection to API payload format.
 *
 * `opts.sourcePath` / `opts.sourceRepoUrl` stamp Detection-as-Code provenance
 * (NAN-1764) so nano's tuning PRs target the real file. They're opt-in: only the
 * `sync` command (which has real repo files) passes them. MCP flows parse
 * ad-hoc content with a placeholder path, so they omit `opts` and never stamp
 * bogus provenance.
 */
export function detectionToApiPayload(
  detection: Detection,
  opts?: { sourcePath?: string; sourceRepoUrl?: string }
): DetectionApiPayload {
  const { metadata, query } = detection;

  // Parse lookback to minutes
  let lookbackMinutes: number | undefined;
  if (metadata.lookback) {
    lookbackMinutes = parseLookbackToMinutes(metadata.lookback);
  }

  // Normalize arrays
  const mitreTactics = Array.isArray(metadata.mitre_tactics)
    ? metadata.mitre_tactics
    : metadata.mitre_tactics
      ? [metadata.mitre_tactics]
      : [];

  const mitreTechniques = Array.isArray(metadata.mitre_techniques)
    ? metadata.mitre_techniques
    : metadata.mitre_techniques
      ? [metadata.mitre_techniques]
      : [];

  const riskScore =
    typeof metadata.risk_score === 'number' ? metadata.risk_score : undefined;
  const riskEntityField =
    metadata.risk_entity_field ??
    (metadata.risk_entity && metadata.risk_entity !== 'auto-detect'
      ? metadata.risk_entity
      : undefined);

  return {
    name: metadata.title,
    source_slug: metadata.source_slug,
    description: metadata.description,
    query,
    severity: metadata.severity,
    mode: metadata.mode,
    detection_mode: metadata.detection_mode,
    schedule_cron: metadata.schedule,
    lookback_minutes: lookbackMinutes,
    dataset: metadata.dataset,
    alert_cooldown_minutes: metadata.alert_cooldown_minutes,
    risk_score: riskScore,
    risk_entity_field: riskEntityField,
    mitre_tactics: mitreTactics,
    mitre_techniques: mitreTechniques,
    tags: metadata.tags ?? [],
    reference_url: metadata.reference_url,
    author: metadata.author,
    realtime_enabled: metadata.realtime_enabled,
    ai_triage_hints: metadata.ai_triage_hints,
    alert_mode: metadata.alert_mode,
    folder: metadata.folder,
    case_visibility: metadata.case_visibility,
    case_group_ids: metadata.case_groups,
    // Flatten auto_tuning for API (server expects flat fields)
    auto_tuning_enabled: metadata.auto_tuning?.enabled,
    auto_tuning_min_confidence: metadata.auto_tuning?.min_confidence,
    auto_tuning_critical: metadata.auto_tuning?.critical,
    // Playbook auto-attach at firing time. Server enforces that
    // playbook_id is set iff selector_mode is 'specific'. Accepts either
    // the two-field form (`playbook_selector_mode` + `playbook_id`) or the
    // NAN-453 shorthand (`playbook:`). Shorthand wins when both are set.
    ...decodePlaybook(metadata),
    // NAN-1764: DaC provenance, only when the caller supplies it (sync path).
    ...(opts?.sourcePath ? { source_path: opts.sourcePath } : {}),
    ...(opts?.sourceRepoUrl ? { source_repo_url: opts.sourceRepoUrl } : {}),
  };
}

function decodePlaybook(metadata: DetectionFrontmatter): {
  playbook_selector_mode: 'none' | 'specific' | 'adaptive' | undefined;
  playbook_id: string | null;
} {
  const shorthand = metadata.playbook?.trim();
  if (shorthand !== undefined) {
    if (shorthand === '' || shorthand === 'none') {
      return { playbook_selector_mode: 'none', playbook_id: null };
    }
    if (shorthand === 'adaptive') {
      return { playbook_selector_mode: 'adaptive', playbook_id: null };
    }
    if (/^pb_[0-9a-z]+$/i.test(shorthand)) {
      return { playbook_selector_mode: 'specific', playbook_id: shorthand };
    }
    // Unrecognised — fall through to two-field form below. Don't throw;
    // sync-time errors are opaque. The server will reject if it's garbage.
  }
  return {
    playbook_selector_mode: metadata.playbook_selector_mode,
    playbook_id:
      metadata.playbook_selector_mode === 'specific'
        ? (metadata.playbook_id ?? null)
        : null,
  };
}

/**
 * Convert an API DetectionRule back to Detection format (for diffing/validation)
 */
export function detectionRuleToDetection(
  rule: DetectionRule,
  filePath: string
): Detection {
  // Convert lookback_minutes back to string format
  let lookback: string | undefined;
  if (rule.lookback_minutes) {
    if (rule.lookback_minutes >= 1440 && rule.lookback_minutes % 1440 === 0) {
      lookback = `${rule.lookback_minutes / 1440}d`;
    } else if (rule.lookback_minutes >= 60 && rule.lookback_minutes % 60 === 0) {
      lookback = `${rule.lookback_minutes / 60}h`;
    } else {
      lookback = `${rule.lookback_minutes}m`;
    }
  }

  const hints = normalizeTriageHints(rule.ai_triage_hints);
  const hasHints =
    hints.ignore_when.length > 0 ||
    hints.suspicious_when.length > 0 ||
    Boolean(hints.context);

  const metadata: DetectionFrontmatter = {
    title: rule.name,
    source_slug: rule.source_slug ?? undefined,
    description: rule.description ?? undefined,
    author: rule.author ?? undefined,
    severity: rule.severity,
    mode: rule.mode,
    detection_mode: rule.detection_mode,
    schedule: rule.schedule_cron ?? undefined,
    lookback,
    dataset: (rule.dataset ?? undefined) as DetectionDataset | undefined,
    alert_cooldown_minutes: rule.alert_cooldown_minutes ?? undefined,
    risk_score: rule.risk_score ?? undefined,
    risk_entity_field: rule.risk_entity_field ?? undefined,
    mitre_tactics: rule.mitre_tactics,
    mitre_techniques: rule.mitre_techniques,
    tags: rule.tags,
    reference_url: rule.reference_url ?? undefined,
    realtime_enabled: rule.realtime_enabled,
    ai_triage_hints: hasHints
      ? {
          ignore_when: hints.ignore_when,
          suspicious_when: hints.suspicious_when,
          ...(hints.context ? { context: hints.context } : {}),
        }
      : undefined,
    alert_mode: rule.alert_mode,
    folder: rule.folder ?? undefined,
    case_visibility: rule.case_visibility,
    case_groups: rule.case_group_ids as string[] | undefined,
    playbook_selector_mode: rule.playbook_selector_mode,
    playbook_id: rule.playbook_id ?? undefined,
    // Reconstruct nested auto_tuning from flat API fields
    auto_tuning:
      rule.auto_tuning_enabled !== undefined ||
      rule.auto_tuning_min_confidence !== undefined ||
      rule.auto_tuning_critical !== undefined
        ? {
            enabled: rule.auto_tuning_enabled,
            min_confidence: rule.auto_tuning_min_confidence,
            critical: rule.auto_tuning_critical,
          }
        : undefined,
  };

  return {
    filePath,
    metadata,
    query: rule.query,
    raw: '', // Not available from API
  };
}

function normalizeTriageHints(hints?: AiTriageHints | null): {
  ignore_when: string[];
  suspicious_when: string[];
  context: string | null;
} {
  return {
    ignore_when: hints?.ignore_when ?? [],
    suspicious_when: hints?.suspicious_when ?? [],
    context: hints?.context ?? null,
  };
}

const DEFAULT_LOOKBACK_MINUTES = 15;
const DEFAULT_AUTO_TUNING_ENABLED = true;
const DEFAULT_AUTO_TUNING_MIN_CONFIDENCE = 0.8;
const DEFAULT_AUTO_TUNING_CRITICAL = false;

/**
 * Compare a local DetectionApiPayload against a remote nano/spool DetectionRule,
 * normalizing null vs undefined and server-applied defaults so unmodified rules
 * never churn on diff or sync while still detecting when an optional field with
 * a non-default remote value is removed locally.
 */
export function diffDetectionRule(
  localPayload: DetectionApiPayload,
  remote: DetectionRule
): string[] {
  const changes: string[] = [];

  // NAN-1764: backfill/refresh DaC provenance when both sides support it.
  if (
    remote.source_path !== undefined &&
    localPayload.source_path !== undefined &&
    (remote.source_path ?? '') !== localPayload.source_path
  ) {
    changes.push(
      `source_path: ${remote.source_path || 'none'} -> ${localPayload.source_path}`
    );
  }

  if (localPayload.query !== remote.query) {
    changes.push('query changed');
  }
  if (localPayload.severity !== remote.severity) {
    changes.push(`severity: ${remote.severity} -> ${localPayload.severity}`);
  }
  if (localPayload.mode !== remote.mode) {
    changes.push(`mode: ${remote.mode} -> ${localPayload.mode}`);
  }
  if (localPayload.detection_mode !== remote.detection_mode) {
    changes.push(
      `detection_mode: ${remote.detection_mode} -> ${localPayload.detection_mode}`
    );
  }
  if ((localPayload.description ?? '') !== (remote.description ?? '')) {
    changes.push('description changed');
  }
  if ((localPayload.schedule_cron ?? '') !== (remote.schedule_cron ?? '')) {
    changes.push(
      `schedule: ${remote.schedule_cron || 'none'} -> ${localPayload.schedule_cron || 'none'}`
    );
  }
  const localLookback = localPayload.lookback_minutes ?? DEFAULT_LOOKBACK_MINUTES;
  const remoteLookback = remote.lookback_minutes ?? DEFAULT_LOOKBACK_MINUTES;
  if (localLookback !== remoteLookback) {
    changes.push(
      `lookback_minutes: ${remote.lookback_minutes ?? 'default'} -> ${localPayload.lookback_minutes ?? 'default'}`
    );
  }
  if ((localPayload.dataset ?? 'logs') !== (remote.dataset ?? 'logs')) {
    changes.push(
      `dataset: ${remote.dataset ?? 'logs'} -> ${localPayload.dataset ?? 'logs'}`
    );
  }
  if (
    (localPayload.alert_cooldown_minutes ?? 0) !==
    (remote.alert_cooldown_minutes ?? 0)
  ) {
    changes.push(
      `alert_cooldown_minutes: ${remote.alert_cooldown_minutes ?? 0} -> ${localPayload.alert_cooldown_minutes ?? 0}`
    );
  }
  const localRiskScore = localPayload.risk_score ?? null;
  const remoteRiskScore = remote.risk_score ?? null;
  if (localRiskScore !== remoteRiskScore) {
    changes.push(
      `risk_score: ${remoteRiskScore ?? 'auto'} -> ${localRiskScore ?? 'auto'}`
    );
  }
  const localRiskEntity = localPayload.risk_entity_field || null;
  const remoteRiskEntity = remote.risk_entity_field || null;
  if (localRiskEntity !== remoteRiskEntity) {
    changes.push(
      `risk_entity_field: ${remoteRiskEntity ?? 'auto'} -> ${localRiskEntity ?? 'auto'}`
    );
  }

  // Compare arrays (normalize null/undefined to [])
  if (
    JSON.stringify(localPayload.mitre_tactics ?? []) !==
    JSON.stringify(remote.mitre_tactics ?? [])
  ) {
    changes.push('mitre_tactics changed');
  }
  if (
    JSON.stringify(localPayload.mitre_techniques ?? []) !==
    JSON.stringify(remote.mitre_techniques ?? [])
  ) {
    changes.push('mitre_techniques changed');
  }
  if (
    JSON.stringify(localPayload.tags ?? []) !== JSON.stringify(remote.tags ?? [])
  ) {
    changes.push('tags changed');
  }

  // Compare AI triage hints (normalize empty/null server structure)
  if (
    JSON.stringify(normalizeTriageHints(localPayload.ai_triage_hints)) !==
    JSON.stringify(normalizeTriageHints(remote.ai_triage_hints))
  ) {
    changes.push('ai_triage_hints changed');
  }

  // Compare additional fields (normalizing defaults)
  if ((localPayload.alert_mode ?? 'grouped') !== (remote.alert_mode ?? 'grouped')) {
    changes.push(
      `alert_mode: ${remote.alert_mode ?? 'grouped'} -> ${localPayload.alert_mode ?? 'grouped'}`
    );
  }
  if ((localPayload.reference_url ?? '') !== (remote.reference_url ?? '')) {
    changes.push('reference_url changed');
  }
  if ((localPayload.author ?? '') !== (remote.author ?? '')) {
    changes.push(
      `author: ${remote.author || 'none'} -> ${localPayload.author || 'none'}`
    );
  }
  if (
    localPayload.realtime_enabled !== undefined &&
    localPayload.realtime_enabled !== Boolean(remote.realtime_enabled)
  ) {
    changes.push(
      `realtime_enabled: ${Boolean(remote.realtime_enabled)} -> ${localPayload.realtime_enabled}`
    );
  }
  if (
    (localPayload.case_visibility ?? 'public') !==
    (remote.case_visibility ?? 'public')
  ) {
    changes.push(
      `case_visibility: ${remote.case_visibility ?? 'public'} -> ${localPayload.case_visibility ?? 'public'}`
    );
  }
  if ((localPayload.folder ?? '') !== (remote.folder ?? '')) {
    changes.push(
      `folder: ${remote.folder || 'none'} -> ${localPayload.folder || 'none'}`
    );
  }
  if (
    JSON.stringify(localPayload.case_group_ids ?? []) !==
    JSON.stringify(remote.case_group_ids ?? [])
  ) {
    changes.push('case_group_ids changed');
  }
  const localAutoTuningEnabled =
    localPayload.auto_tuning_enabled ?? DEFAULT_AUTO_TUNING_ENABLED;
  const remoteAutoTuningEnabled =
    remote.auto_tuning_enabled ?? DEFAULT_AUTO_TUNING_ENABLED;
  if (localAutoTuningEnabled !== remoteAutoTuningEnabled) {
    changes.push(
      `auto_tuning_enabled: ${remoteAutoTuningEnabled} -> ${localAutoTuningEnabled}`
    );
  }
  const localAutoTuningMinConfidence =
    localPayload.auto_tuning_min_confidence ?? DEFAULT_AUTO_TUNING_MIN_CONFIDENCE;
  const remoteAutoTuningMinConfidence =
    remote.auto_tuning_min_confidence ?? DEFAULT_AUTO_TUNING_MIN_CONFIDENCE;
  if (localAutoTuningMinConfidence !== remoteAutoTuningMinConfidence) {
    changes.push(
      `auto_tuning_min_confidence: ${remoteAutoTuningMinConfidence} -> ${localAutoTuningMinConfidence}`
    );
  }
  const localAutoTuningCritical =
    localPayload.auto_tuning_critical ?? DEFAULT_AUTO_TUNING_CRITICAL;
  const remoteAutoTuningCritical =
    remote.auto_tuning_critical ?? DEFAULT_AUTO_TUNING_CRITICAL;
  if (localAutoTuningCritical !== remoteAutoTuningCritical) {
    changes.push(
      `auto_tuning_critical: ${remoteAutoTuningCritical} -> ${localAutoTuningCritical}`
    );
  }

  // Playbook auto-attach fields
  if (
    (localPayload.playbook_selector_mode ?? 'none') !==
    (remote.playbook_selector_mode ?? 'none')
  ) {
    changes.push(
      `playbook_selector_mode: ${remote.playbook_selector_mode ?? 'none'} -> ${localPayload.playbook_selector_mode ?? 'none'}`
    );
  }
  if ((localPayload.playbook_id ?? null) !== (remote.playbook_id ?? null)) {
    changes.push('playbook_id changed');
  }

  return changes;
}
