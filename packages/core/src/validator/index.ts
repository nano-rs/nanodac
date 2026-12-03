/**
 * Detection validation logic for nano/spool (OCSF 1.10.0)
 *
 * Validates detection metadata, nPL query syntax, canonical OCSF 1.10.0 fields,
 * and nano/spool Tier-0 real-time vs Tier-1 scheduled execution eligibility.
 */

import type { Detection, DetectionFrontmatter } from '../schema/types.js';
import {
  classifyDetectionTier,
  extractInlineDataset,
  extractOcsfNumericFilters,
  extractQueryFields,
  isKnownOcsfCategoryUid,
  isKnownOcsfClassUid,
  lookupOcsfField,
  OCSF_SCHEMA_VERSION,
  scanRegexLiteralEnd,
  stripQueryComments,
  type TierClassification,
} from '../schema/ocsf.js';

/** Validation error */
export interface ValidationError {
  /** Field that failed validation */
  field: string;
  /** Error message */
  message: string;
  /** Error code for programmatic handling */
  code: string;
}

/** Validation warning (non-fatal issue) */
export interface ValidationWarning {
  /** Field with warning */
  field: string;
  /** Warning message */
  message: string;
  /** Warning code */
  code: string;
}

/** Result of validating a detection */
export interface ValidationResult {
  /** Whether the detection is valid (no errors) */
  valid: boolean;
  /** Validation errors (fatal issues) */
  errors: ValidationError[];
  /** Validation warnings (non-fatal issues) */
  warnings: ValidationWarning[];
  /** nano/spool execution tier inferred from the query */
  tier?: TierClassification;
}

// Valid values for enums
const VALID_SEVERITIES = [
  'critical',
  'high',
  'medium',
  'low',
  'informational',
] as const;
const VALID_MODES = ['staging', 'live', 'alerting', 'paused'] as const;
const VALID_DETECTION_MODES = ['real-time', 'scheduled'] as const;
const VALID_CASE_VISIBILITIES = ['public', 'group', 'private'] as const;
const VALID_ALERT_MODES = ['grouped', 'per_event'] as const;
const VALID_AUTO_TUNING_MODES = ['off', 'proposals', 'auto_approve'] as const;
const VALID_DATASETS = ['logs', 'spans', 'metrics', 'risk'] as const;
const VALID_PLAYBOOK_MODES = ['none', 'specific', 'adaptive'] as const;

// Regex patterns for validation
// Cron field pattern: *, number, */n, range (n-m), list (n,m), or combinations
const CRON_FIELD = '(\\*|\\*\\/\\d+|\\d+|\\d+-\\d+|[\\d,\\-\\/\\*]+)';
const CRON_5_FIELD = new RegExp(
  `^${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}$`
);
const CRON_6_FIELD = new RegExp(
  `^${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}\\s+${CRON_FIELD}$`
);
const LOOKBACK_REGEX = /^(\d+)(s|m|h|d)$/;
const MITRE_TACTIC_REGEX = /^TA\d{4}$/;
const MITRE_TECHNIQUE_REGEX = /^T\d{4}(\.\d{3})?$/;
const OCSF_DETECTION_FINDING_CLASS_UID = 2004;

/**
 * Validate a parsed detection against nano/spool + OCSF 1.10.0 rules.
 *
 * @param detection - Parsed detection to validate
 * @returns Validation result with errors, warnings, and inferred execution tier
 */
export function validateDetection(detection: Detection): ValidationResult {
  const errors: ValidationError[] = [];
  const warnings: ValidationWarning[] = [];
  const { metadata, query } = detection;

  // Required fields
  validateRequired(metadata, errors);

  // Enum values
  validateEnums(metadata, errors, warnings);

  // Dataset validation (frontmatter + inline query selector)
  const effectiveDataset = validateDataset(metadata, query, errors);

  // Schedule validation
  validateSchedule(metadata, errors, warnings);

  // Lookback validation
  validateLookback(metadata, errors);

  // Cooldown & risk fields validation
  validateCooldownAndRisk(metadata, effectiveDataset, errors, warnings);

  // MITRE ATT&CK validation
  validateMitre(metadata, warnings);

  // AI triage hints validation
  validateAiTriageHints(metadata, warnings);

  // Folder validation
  validateFolder(metadata, errors);

  // Case visibility validation
  validateCaseVisibility(metadata, errors);

  // Auto-tuning validation
  validateAutoTuning(metadata, errors);

  // Requires validation (OCSF 1.10.0 field check)
  validateRequires(metadata, effectiveDataset, warnings);

  // Query validation (syntax, OCSF 1.10.0 fields, Tier-0/Tier-1 eligibility)
  const tier = validateQuery(query, metadata, effectiveDataset, errors, warnings);

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    tier,
  };
}

function validateRequired(
  metadata: DetectionFrontmatter,
  errors: ValidationError[]
): void {
  if (!metadata.title || metadata.title.trim() === '') {
    errors.push({
      field: 'title',
      message: 'Title is required',
      code: 'REQUIRED_FIELD',
    });
  }

  if (!metadata.severity) {
    errors.push({
      field: 'severity',
      message: 'Severity is required',
      code: 'REQUIRED_FIELD',
    });
  }

  if (!metadata.mode) {
    errors.push({
      field: 'mode',
      message: 'Mode is required',
      code: 'REQUIRED_FIELD',
    });
  }

  if (!metadata.detection_mode) {
    errors.push({
      field: 'detection_mode',
      message: 'Detection mode is required',
      code: 'REQUIRED_FIELD',
    });
  }
}

function validateEnums(
  metadata: DetectionFrontmatter,
  errors: ValidationError[],
  warnings: ValidationWarning[]
): void {
  if (
    metadata.severity &&
    !VALID_SEVERITIES.includes(metadata.severity as (typeof VALID_SEVERITIES)[number])
  ) {
    errors.push({
      field: 'severity',
      message: `Invalid severity: "${metadata.severity}". Must be one of: ${VALID_SEVERITIES.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  if (
    metadata.mode &&
    !VALID_MODES.includes(metadata.mode as (typeof VALID_MODES)[number])
  ) {
    errors.push({
      field: 'mode',
      message: `Invalid mode: "${metadata.mode}". Must be one of: ${VALID_MODES.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  if (
    metadata.detection_mode &&
    !VALID_DETECTION_MODES.includes(
      metadata.detection_mode as (typeof VALID_DETECTION_MODES)[number]
    )
  ) {
    errors.push({
      field: 'detection_mode',
      message: `Invalid detection_mode: "${metadata.detection_mode}". Must be one of: ${VALID_DETECTION_MODES.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  if (
    metadata.alert_mode &&
    !VALID_ALERT_MODES.includes(
      metadata.alert_mode as (typeof VALID_ALERT_MODES)[number]
    )
  ) {
    errors.push({
      field: 'alert_mode',
      message: `Invalid alert_mode: "${metadata.alert_mode}". Must be one of: ${VALID_ALERT_MODES.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  if (
    metadata.alert_mode === 'per_event' &&
    metadata.detection_mode === 'real-time'
  ) {
    warnings.push({
      field: 'alert_mode',
      message:
        'per_event alert_mode with real-time detection_mode is redundant — Tier-0 real-time rules already evaluate events individually in-flight',
      code: 'REDUNDANT_CONFIG',
    });
  }

  if (
    metadata.playbook_selector_mode &&
    !VALID_PLAYBOOK_MODES.includes(
      metadata.playbook_selector_mode as (typeof VALID_PLAYBOOK_MODES)[number]
    )
  ) {
    errors.push({
      field: 'playbook_selector_mode',
      message: `Invalid playbook_selector_mode: "${metadata.playbook_selector_mode}". Must be one of: ${VALID_PLAYBOOK_MODES.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  if (
    metadata.playbook_selector_mode === 'specific' &&
    !metadata.playbook &&
    (!metadata.playbook_id || metadata.playbook_id.trim() === '')
  ) {
    errors.push({
      field: 'playbook_id',
      message: 'playbook_id is required when playbook_selector_mode is "specific"',
      code: 'REQUIRED_FIELD',
    });
  }
}

function validateDataset(
  metadata: DetectionFrontmatter,
  query: string,
  errors: ValidationError[]
): string {
  const inlineDataset = extractInlineDataset(query);
  const rawDataset = (metadata.dataset ?? inlineDataset ?? 'logs').toLowerCase();

  if (rawDataset === 'signals') {
    errors.push({
      field: metadata.dataset ? 'dataset' : 'query',
      message:
        'Detection rules cannot read dataset=signals (signal-on-signal loop). Use dataset=risk to alert across multiple detections.',
      code: 'INVALID_DATASET',
    });
    return rawDataset;
  }

  if (!VALID_DATASETS.includes(rawDataset as (typeof VALID_DATASETS)[number])) {
    errors.push({
      field: metadata.dataset ? 'dataset' : 'query',
      message: `Invalid dataset: "${rawDataset}". Must be one of: ${VALID_DATASETS.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  if (metadata.detection_mode === 'real-time' && rawDataset !== 'logs') {
    errors.push({
      field: 'detection_mode',
      message: `dataset "${rawDataset}" is scheduled-only — only dataset=logs rules can run in nano/spool Tier-0 real-time mode`,
      code: 'REALTIME_UNSUPPORTED_DATASET',
    });
  }

  return rawDataset;
}

function validateSchedule(
  metadata: DetectionFrontmatter,
  errors: ValidationError[],
  warnings: ValidationWarning[]
): void {
  if (metadata.detection_mode === 'scheduled') {
    if (!metadata.schedule) {
      warnings.push({
        field: 'schedule',
        message:
          'No schedule specified for scheduled detection. Will use default (*/5 * * * *)',
        code: 'MISSING_OPTIONAL',
      });
    } else {
      // Validate cron expression (5 or 6 field)
      const isCron5 = CRON_5_FIELD.test(metadata.schedule);
      const isCron6 = CRON_6_FIELD.test(metadata.schedule);

      if (!isCron5 && !isCron6) {
        errors.push({
          field: 'schedule',
          message: `Invalid cron expression: "${metadata.schedule}". Expected 5 or 6 field cron format`,
          code: 'INVALID_CRON',
        });
      }
    }
  }
}

function validateLookback(
  metadata: DetectionFrontmatter,
  errors: ValidationError[]
): void {
  if (metadata.lookback && !LOOKBACK_REGEX.test(metadata.lookback)) {
    errors.push({
      field: 'lookback',
      message: `Invalid lookback format: "${metadata.lookback}". Expected format like "15m", "1h", "24h", "7d"`,
      code: 'INVALID_FORMAT',
    });
  }
}

function validateCooldownAndRisk(
  metadata: DetectionFrontmatter,
  effectiveDataset: string,
  errors: ValidationError[],
  warnings: ValidationWarning[]
): void {
  if (metadata.alert_cooldown_minutes !== undefined) {
    if (
      typeof metadata.alert_cooldown_minutes !== 'number' ||
      !Number.isInteger(metadata.alert_cooldown_minutes) ||
      metadata.alert_cooldown_minutes < 0 ||
      metadata.alert_cooldown_minutes > 10080
    ) {
      errors.push({
        field: 'alert_cooldown_minutes',
        message: `alert_cooldown_minutes must be an integer between 0 and 10080 (7 days). Got: ${metadata.alert_cooldown_minutes}`,
        code: 'OUT_OF_RANGE',
      });
    }
  }

  if (metadata.risk_score !== undefined && metadata.risk_score !== 'auto') {
    if (
      typeof metadata.risk_score !== 'number' ||
      metadata.risk_score < 0 ||
      metadata.risk_score > 100
    ) {
      errors.push({
        field: 'risk_score',
        message: `risk_score must be a number between 0 and 100 (or "auto"). Got: ${metadata.risk_score}`,
        code: 'OUT_OF_RANGE',
      });
    }
  }

  const riskField = metadata.risk_entity_field ?? metadata.risk_entity;
  if (
    riskField &&
    riskField !== 'auto-detect' &&
    effectiveDataset === 'logs'
  ) {
    checkOcsfFieldWarning('risk_entity_field', riskField, warnings);
  }
}

function validateMitre(
  metadata: DetectionFrontmatter,
  warnings: ValidationWarning[]
): void {
  const tactics = Array.isArray(metadata.mitre_tactics)
    ? metadata.mitre_tactics
    : metadata.mitre_tactics
      ? [metadata.mitre_tactics]
      : [];

  const techniques = Array.isArray(metadata.mitre_techniques)
    ? metadata.mitre_techniques
    : metadata.mitre_techniques
      ? [metadata.mitre_techniques]
      : [];

  // Check for missing MITRE mappings
  if (tactics.length === 0 && techniques.length === 0) {
    warnings.push({
      field: 'mitre',
      message: 'No MITRE ATT&CK mappings specified',
      code: 'MISSING_MITRE',
    });
  }

  // Validate tactic format
  for (const tactic of tactics) {
    if (!MITRE_TACTIC_REGEX.test(tactic)) {
      warnings.push({
        field: 'mitre_tactics',
        message: `Non-standard tactic format: "${tactic}" (expected TAxxxx)`,
        code: 'INVALID_MITRE_FORMAT',
      });
    }
  }

  // Validate technique format
  for (const technique of techniques) {
    if (!MITRE_TECHNIQUE_REGEX.test(technique)) {
      warnings.push({
        field: 'mitre_techniques',
        message: `Non-standard technique format: "${technique}" (expected Txxxx or Txxxx.xxx)`,
        code: 'INVALID_MITRE_FORMAT',
      });
    }
  }
}

function validateAiTriageHints(
  metadata: DetectionFrontmatter,
  warnings: ValidationWarning[]
): void {
  const hints = metadata.ai_triage_hints;
  if (!hints) return;

  // Check for empty arrays
  if (hints.ignore_when && hints.ignore_when.length === 0) {
    warnings.push({
      field: 'ai_triage_hints.ignore_when',
      message:
        'ignore_when array is empty. Consider adding benign conditions or removing the field',
      code: 'EMPTY_ARRAY',
    });
  }

  if (hints.suspicious_when && hints.suspicious_when.length === 0) {
    warnings.push({
      field: 'ai_triage_hints.suspicious_when',
      message:
        'suspicious_when array is empty. Consider adding suspicious conditions or removing the field',
      code: 'EMPTY_ARRAY',
    });
  }

  // Check for very long hints (may be too verbose)
  const allHints = [...(hints.ignore_when || []), ...(hints.suspicious_when || [])];
  for (const hint of allHints) {
    if (hint.length > 200) {
      warnings.push({
        field: 'ai_triage_hints',
        message: `Hint is very long (${hint.length} chars). Consider being more concise`,
        code: 'HINT_TOO_LONG',
      });
      break; // Only warn once
    }
  }
}

const FOLDER_REGEX = /^[A-Za-z0-9][A-Za-z0-9_-]{0,49}$/;

function validateFolder(
  metadata: DetectionFrontmatter,
  errors: ValidationError[]
): void {
  if (metadata.folder === undefined) return;
  if (!FOLDER_REGEX.test(metadata.folder)) {
    errors.push({
      field: 'folder',
      message: `Invalid folder: "${metadata.folder}". Must be alphanumeric with hyphens/underscores, max 50 chars`,
      code: 'INVALID_FORMAT',
    });
  }
}

function validateCaseVisibility(
  metadata: DetectionFrontmatter,
  errors: ValidationError[]
): void {
  if (metadata.case_visibility) {
    if (
      !VALID_CASE_VISIBILITIES.includes(
        metadata.case_visibility as (typeof VALID_CASE_VISIBILITIES)[number]
      )
    ) {
      errors.push({
        field: 'case_visibility',
        message: `Invalid case_visibility: "${metadata.case_visibility}". Must be one of: ${VALID_CASE_VISIBILITIES.join(', ')}`,
        code: 'INVALID_ENUM',
      });
    }

    // case_groups is required when visibility is 'group'
    if (metadata.case_visibility === 'group') {
      if (!metadata.case_groups || metadata.case_groups.length === 0) {
        errors.push({
          field: 'case_groups',
          message: 'case_groups is required when case_visibility is "group"',
          code: 'REQUIRED_FIELD',
        });
      }
    }
  }

  // Validate case_groups format (slugs or UUIDs)
  if (metadata.case_groups) {
    const SLUG_REGEX = /^[a-z0-9-]+$/;
    const UUID_REGEX =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    for (const group of metadata.case_groups) {
      if (!SLUG_REGEX.test(group) && !UUID_REGEX.test(group)) {
        errors.push({
          field: 'case_groups',
          message: `Invalid group identifier: "${group}". Must be lowercase slug or UUID`,
          code: 'INVALID_FORMAT',
        });
      }
    }
  }
}

function validateAutoTuning(
  metadata: DetectionFrontmatter,
  errors: ValidationError[]
): void {
  const autoTuning = metadata.auto_tuning;
  if (!autoTuning) return;

  // Validate mode enum
  if (
    autoTuning.mode &&
    !VALID_AUTO_TUNING_MODES.includes(
      autoTuning.mode as (typeof VALID_AUTO_TUNING_MODES)[number]
    )
  ) {
    errors.push({
      field: 'auto_tuning.mode',
      message: `Invalid auto_tuning mode: "${autoTuning.mode}". Must be one of: ${VALID_AUTO_TUNING_MODES.join(', ')}`,
      code: 'INVALID_ENUM',
    });
  }

  // Validate min_confidence range
  if (autoTuning.min_confidence !== undefined) {
    if (
      typeof autoTuning.min_confidence !== 'number' ||
      autoTuning.min_confidence < 0 ||
      autoTuning.min_confidence > 1
    ) {
      errors.push({
        field: 'auto_tuning.min_confidence',
        message: `min_confidence must be a number between 0.0 and 1.0. Got: ${autoTuning.min_confidence}`,
        code: 'OUT_OF_RANGE',
      });
    }
  }

  // Validate boolean fields
  if (autoTuning.enabled !== undefined && typeof autoTuning.enabled !== 'boolean') {
    errors.push({
      field: 'auto_tuning.enabled',
      message: 'auto_tuning.enabled must be a boolean',
      code: 'INVALID_TYPE',
    });
  }

  if (autoTuning.critical !== undefined && typeof autoTuning.critical !== 'boolean') {
    errors.push({
      field: 'auto_tuning.critical',
      message: 'auto_tuning.critical must be a boolean',
      code: 'INVALID_TYPE',
    });
  }
}

const FIELD_REGEX = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$/;

function checkOcsfFieldWarning(
  targetField: string,
  fieldPath: string,
  warnings: ValidationWarning[]
): void {
  const lookup = lookupOcsfField(fieldPath);
  if (lookup.known) return;

  if (lookup.retiredReplacements && lookup.retiredReplacements.length > 0) {
    warnings.push({
      field: targetField,
      message: `Retired bare field "${fieldPath}" is not queryable in OCSF ${OCSF_SCHEMA_VERSION}. Use canonical OCSF path: ${lookup.retiredReplacements.join(', ')}`,
      code: 'RETIRED_OCSF_FIELD',
    });
    return;
  }

  if (lookup.legacyReplacements && lookup.legacyReplacements.length > 0) {
    warnings.push({
      field: targetField,
      message: `Legacy flat field "${fieldPath}" is deprecated on nano/spool (OCSF ${OCSF_SCHEMA_VERSION}). Prefer canonical OCSF path: ${lookup.legacyReplacements.join(', ')}`,
      code: 'LEGACY_FIELD',
    });
    return;
  }

  const hint = lookup.suggestions?.length
    ? ` Did you mean: ${lookup.suggestions.join(', ')}?`
    : '';
  warnings.push({
    field: targetField,
    message: `Unknown OCSF ${OCSF_SCHEMA_VERSION} field "${fieldPath}".${hint}`,
    code: 'INVALID_OCSF_FIELD',
  });
}

function validateRequires(
  metadata: DetectionFrontmatter,
  effectiveDataset: string,
  warnings: ValidationWarning[]
): void {
  const requires = metadata.requires;
  if (!requires) return;

  // Check that fields array exists and is not empty
  if (!requires.fields || requires.fields.length === 0) {
    warnings.push({
      field: 'requires.fields',
      message: 'requires.fields is empty. Consider specifying required OCSF fields',
      code: 'EMPTY_ARRAY',
    });
  }

  // Validate field names are valid canonical OCSF 1.10.0 paths
  if (requires.fields) {
    for (const field of requires.fields) {
      if (!FIELD_REGEX.test(field)) {
        warnings.push({
          field: 'requires.fields',
          message: `Potentially invalid OCSF field name: "${field}". Expected canonical dotted OCSF ${OCSF_SCHEMA_VERSION} paths`,
          code: 'INVALID_FORMAT',
        });
      } else if (effectiveDataset === 'logs') {
        checkOcsfFieldWarning('requires.fields', field, warnings);
      }
    }
  }

  // Validate source_types if provided
  if (requires.source_types) {
    for (const sourceType of requires.source_types) {
      if (!FIELD_REGEX.test(sourceType.toLowerCase())) {
        warnings.push({
          field: 'requires.source_types',
          message: `Potentially invalid source_type: "${sourceType}"`,
          code: 'INVALID_FORMAT',
        });
      }
    }
  }
}

/**
 * Check quote balance while honoring backslash escapes inside quoted literals
 * and skipping `/.../` regex literals in lockstep with the query lexer helpers.
 */
function findUnclosedQuote(query: string): "'" | '"' | null {
  let activeQuote: "'" | '"' | null = null;
  let escaped = false;

  for (let i = 0; i < query.length; i++) {
    const ch = query[i];
    if (activeQuote) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === activeQuote) {
        activeQuote = null;
      }
    } else if (ch === '"' || ch === "'") {
      activeQuote = ch;
    } else if (ch === '/') {
      const regexEnd = scanRegexLiteralEnd(query, i);
      if (regexEnd !== -1) {
        i = regexEnd;
      }
    }
  }

  return activeQuote;
}

/**
 * Check whether the query starts with a recognized OCSF 1.10.0 filter,
 * dataset selector, nested OCSF field predicate, or wildcard `*`.
 */
function hasRecognizedQueryStart(trimmedCleanQuery: string): boolean {
  if (trimmedCleanQuery.startsWith('*')) return true;

  // Explicit dataset selector (`dataset=logs`, `dataset=risk`, ...)
  if (/^dataset\s*=/i.test(trimmedCleanQuery)) return true;

  // Canonical OCSF 1.10.0 top-level / envelope discriminators with any comparison or IN
  if (
    /^(?:metadata\.[a-z][a-z0-9_.]*|class_uid|category_uid|activity_id|severity_id|type_uid|status_id|disposition_id|action_id|source_type)\s*(?:=|!=|<=|>=|<|>|~|!~|\s+(?:IN|CONTAINS|STARTSWITH|ENDSWITH|MATCHES|LIKE)\b)/i.test(
      trimmedCleanQuery
    )
  ) {
    return true;
  }

  // Parenthesized leading boolean expression (e.g. `(class_uid=1007 OR class_uid=4001)`)
  if (trimmedCleanQuery.startsWith('(')) {
    const inner = trimmedCleanQuery.slice(1).trim();
    if (hasRecognizedQueryStart(inner)) return true;
  }

  // Leading canonical nested OCSF 1.10.0 field predicate (e.g. `src_endpoint.ip=...`, `process.cmd_line CONTAINS ...`)
  const leadingField = trimmedCleanQuery.match(
    /^([a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z0-9_.]+)\s*(?:=|!=|<=|>=|<|>|~|!~|\s+(?:IN|CONTAINS|STARTSWITH|ENDSWITH|MATCHES|LIKE)\b)/i
  );
  if (leadingField && lookupOcsfField(leadingField[1]).known) {
    return true;
  }

  return false;
}

function validateQuery(
  query: string,
  metadata: DetectionFrontmatter,
  effectiveDataset: string,
  errors: ValidationError[],
  warnings: ValidationWarning[]
): TierClassification | undefined {
  if (!query || query.trim() === '') {
    errors.push({
      field: 'query',
      message: 'Query body is required',
      code: 'REQUIRED_FIELD',
    });
    return undefined;
  }

  const clean = stripQueryComments(query).trim();
  if (!clean) {
    errors.push({
      field: 'query',
      message: 'Query body contains only comments',
      code: 'REQUIRED_FIELD',
    });
    return undefined;
  }

  // Check for unclosed quotes (honoring escaped quotes)
  const unclosed = findUnclosedQuote(clean);
  if (unclosed === "'") {
    errors.push({
      field: 'query',
      message: 'Unclosed single quote in query',
      code: 'UNCLOSED_QUOTE',
    });
  } else if (unclosed === '"') {
    errors.push({
      field: 'query',
      message: 'Unclosed double quote in query',
      code: 'UNCLOSED_QUOTE',
    });
  }

  // Warn if query doesn't start with an OCSF 1.10.0 class/category/source/field filter or *
  if (!hasRecognizedQueryStart(clean)) {
    warnings.push({
      field: 'query',
      message: `Query should typically start with a canonical OCSF ${OCSF_SCHEMA_VERSION} filter (e.g. class_uid=, category_uid=, activity_id=, severity_id=, metadata.log_source=, or nested OCSF path) or *`,
      code: 'QUERY_NO_SOURCE',
    });
  }

  // OCSF 1.10.0 schema validation for logs dataset
  if (effectiveDataset === 'logs') {
    const { classUids, categoryUids } = extractOcsfNumericFilters(clean);
    for (const uid of classUids) {
      if (!isKnownOcsfClassUid(uid)) {
        warnings.push({
          field: 'query',
          message: `Unknown OCSF ${OCSF_SCHEMA_VERSION} class_uid=${uid}. Verify against the OCSF ${OCSF_SCHEMA_VERSION} class catalog.`,
          code: 'UNKNOWN_OCSF_CLASS',
        });
      }
    }
    for (const uid of categoryUids) {
      if (!isKnownOcsfCategoryUid(uid)) {
        warnings.push({
          field: 'query',
          message: `Unknown OCSF ${OCSF_SCHEMA_VERSION} category_uid=${uid}. Expected 0-8.`,
          code: 'UNKNOWN_OCSF_CATEGORY',
        });
      }
    }

    // Warn on Tier-0 real-time rule filtering on class_uid=2004 (Detection Finding)
    if (
      metadata.detection_mode === 'real-time' &&
      classUids.length > 0 &&
      classUids.every((uid) => uid === OCSF_DETECTION_FINDING_CLASS_UID)
    ) {
      warnings.push({
        field: 'detection_mode',
        message:
          'OCSF class_uid=2004 (detection_finding) is never re-evaluated by nano/spool Tier-0 real-time rules to prevent feedback loops. Use detection_mode: scheduled or dataset: risk.',
        code: 'TIER0_FINDING_LOOP_GUARD',
      });
    }

    // Validate referenced fields against OCSF 1.10.0
    const referencedFields = extractQueryFields(clean);
    for (const field of referencedFields) {
      checkOcsfFieldWarning('query', field, warnings);
    }
  }

  // Classify nano/spool Tier-0 real-time vs Tier-1 scheduled execution
  const tier = classifyDetectionTier(clean);
  if (
    metadata.detection_mode === 'real-time' &&
    effectiveDataset === 'logs' &&
    tier.tier === 'tier1_scheduled'
  ) {
    warnings.push({
      field: 'detection_mode',
      message: `${tier.reason}. nano/spool will auto-convert this rule from real-time to scheduled mode.`,
      code: 'TIER0_INELIGIBLE',
    });
  }

  return tier;
}

/**
 * Parse and convert lookback string to minutes
 *
 * @param lookback - Lookback string (e.g., "15m", "1h", "7d")
 * @returns Number of minutes, or undefined if invalid
 */
export function parseLookbackToMinutes(lookback: string): number | undefined {
  const match = lookback.match(LOOKBACK_REGEX);
  if (!match) return undefined;

  const value = parseInt(match[1], 10);
  const unit = match[2];

  switch (unit) {
    case 's':
      return Math.ceil(value / 60);
    case 'm':
      return value;
    case 'h':
      return value * 60;
    case 'd':
      return value * 60 * 24;
    default:
      return undefined;
  }
}
