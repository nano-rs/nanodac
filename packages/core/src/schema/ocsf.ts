/**
 * OCSF 1.10.0 schema registry, nano/spool Tier-0/Tier-1 classifier,
 * query field extraction, and semver prerelease (-rc.N) compatibility helpers.
 */

import {
  OCSF_1_10_CLASSES,
  OCSF_1_10_OBJECTS,
  OCSF_1_10_TOP,
  OCSF_1_10_VERSION,
  type OcsfAttrSpec,
} from './ocsf-1.10.0-data.js';
import type { DetectionDataset, DetectionTier } from './types.js';

/** Canonical OCSF schema version targeted by nano/spool. */
export const OCSF_SCHEMA_VERSION = OCSF_1_10_VERSION;

/** Minimum nano/spool release targeted by this nanodac contract. */
export const NANO_SPOOL_MIN_VERSION = '2.5.0-rc.1' as const;

/** OCSF 1.10.0 top-level categories (category_uid -> category_name). */
export const OCSF_CATEGORIES: Readonly<Record<number, string>> = {
  0: 'uncategorized',
  1: 'system',
  2: 'findings',
  3: 'iam',
  4: 'network',
  5: 'discovery',
  6: 'application',
  7: 'remediation',
  8: 'unmanned_systems',
};

/** Re-export canonical OCSF 1.10.0 class map (class_uid -> class_name). */
export const OCSF_CLASSES = OCSF_1_10_CLASSES;

/** Native nano/spool envelope and bookkeeping fields queryable on dataset=logs. */
export const NANO_SPOOL_ENVELOPE_FIELDS: ReadonlySet<string> = new Set([
  'event_time_ms',
  'ingest_time_ms',
  'ocsf_version',
  'source_type_id',
  'tenant_id',
  'source_type',
  'timestamp',
  '_inserted_at',
  'id',
  'time',
  'time_dt',
  'raw_event_json',
]);

/**
 * nano/spool derived & alias columns promoted alongside OCSF 1.10.0 attributes
 * (mirrors `OCSF_DERIVED_COLUMNS` in `nanosiem-core/src/schema/ocsf.rs` and
 * nano/spool hash/enrichment shorthands).
 */
export const NANO_SPOOL_DERIVED_FIELDS: ReadonlySet<string> = new Set([
  'activity',
  'trace_id',
  'span_id',
  'file.hashes.sha256',
  'file.hashes.sha1',
  'file.hashes.md5',
  'file.hashes.sha512',
  'process.file.hashes.sha256',
  'process.file.hashes.sha1',
  'process.file.hashes.md5',
  'process.file.hashes.sha512',
  'actor.process.file.hashes.sha256',
  'actor.process.file.hashes.sha1',
  'actor.process.file.hashes.md5',
  'actor.process.file.hashes.sha512',
  'enrichments.ioc_src_ip_threat_type',
  'enrichments.ioc_src_ip_malware',
  'enrichments.ioc_src_ip_confidence',
  'enrichments.ioc_dest_ip_threat_type',
  'enrichments.ioc_dest_ip_malware',
  'enrichments.ioc_dest_ip_confidence',
  'enrichments.ioc_domain_threat_type',
  'enrichments.ioc_domain_malware',
  'enrichments.ioc_domain_confidence',
  'enrichments.ioc_hash_threat_type',
  'enrichments.ioc_hash_malware',
  'enrichments.ioc_hash_confidence',
  'enrichments.ioc_url_threat_type',
  'enrichments.ioc_url_malware',
  'enrichments.ioc_url_confidence',
  'enrichments.ioc_confidence',
  'enrichments.ioc_tags',
  'enrichments.ioc_source',
  'enrichments.ioc_matched',
  'enrichments.ioc_type',
  'enrichments.ioc_value',
  'enrichments.ioc_feed',
  'enrichments.ioc_threat_type',
  'enrichments.custom_ioc_src_ip_threat_type',
  'enrichments.custom_ioc_src_ip_malware',
  'enrichments.custom_ioc_src_ip_confidence',
  'enrichments.custom_ioc_dest_ip_threat_type',
  'enrichments.custom_ioc_dest_ip_malware',
  'enrichments.custom_ioc_dest_ip_confidence',
  'enrichments.custom_ioc_domain_threat_type',
  'enrichments.custom_ioc_domain_malware',
  'enrichments.custom_ioc_domain_confidence',
  'enrichments.custom_ioc_hash_threat_type',
  'enrichments.custom_ioc_hash_malware',
  'enrichments.custom_ioc_hash_confidence',
  'enrichments.custom_ioc_url_threat_type',
  'enrichments.custom_ioc_url_malware',
  'enrichments.custom_ioc_url_confidence',
  'enrichments.custom_src_ip_tags',
  'enrichments.custom_dest_ip_tags',
  'enrichments.custom_matched',
  'enrichments.custom_list',
]);

/** Risk-Based Alerting (RBA) outputs stored in nano/spool spill. */
export const RBA_SPILL_FIELDS: ReadonlySet<string> = new Set([
  'risk_score',
  'raw_risk_score',
  'risk_entity',
  'risk_level',
  'risk_factors',
]);

/** Detection finding envelope fields queryable on finding/signal rows. */
export const FINDING_SPILL_FIELDS: ReadonlySet<string> = new Set([
  'signal_type',
  'rule_id',
  'rule_name',
  'rule_mode',
  'risk_entity_field',
  'risk_entity_type',
  'mitre_tactics',
  'mitre_techniques',
]);

/** Explicit nPL aliases for vendor-reported OCSF risk attributes. */
export const VENDOR_RISK_ALIASES: ReadonlySet<string> = new Set([
  'vendor_risk_score',
  'vendor_risk_level',
]);

/** Fields added dynamically by `| prevalence enrich=true`. */
export const PREVALENCE_FIELDS: ReadonlySet<string> = new Set([
  'hash_prevalence',
  'domain_prevalence',
  'hash_first_seen',
  'domain_first_seen',
  'host_count',
  'is_rare',
  'total_occurrences',
  'first_seen',
  'last_seen',
  'prevalence_file_hash',
  'prevalence_process_hash',
  'prevalence_dest_domain',
  'prevalence_dest_ip',
  'prevalence_domain',
  'prevalence_dst_ip',
  'prevalence_min',
]);

/**
 * Retired bare field names rejected by nano/spool's OCSF profile
 * (mirrors OCSF_RETIRED_FIELDS in nanosiem-core/src/schema/ocsf.rs).
 */
export const RETIRED_OCSF_FIELDS: Readonly<Record<string, readonly string[]>> = {
  host: ['device.hostname', 'src_endpoint.hostname', 'dst_endpoint.hostname'],
  hostname: ['device.hostname', 'src_endpoint.hostname', 'dst_endpoint.hostname'],
  src: ['src_endpoint.ip', 'src_endpoint.hostname'],
  dest: ['dst_endpoint.ip', 'dst_endpoint.hostname'],
  dest_domain: ['query.hostname', 'http_request.url.hostname', 'dst_endpoint.hostname'],
  app: ['app_name', 'metadata.product.name', 'api.service.name'],
  signature: ['finding_info.title', 'finding_info.uid', 'metadata.event_code'],
};

/**
 * Legacy flat UDM / ClickHouse column names mapped to canonical OCSF 1.10.0 paths
 * (mirrors LEGACY_ALIAS_KEYS / legacy_alias_to_ocsf / legacy_alias_candidates in
 * nano-ocsf-poc/src/detection.rs).
 */
export const LEGACY_UDM_TO_OCSF: Readonly<Record<string, readonly string[]>> = {
  src_ip: ['src_endpoint.ip'],
  dest_ip: ['dst_endpoint.ip'],
  dst_ip: ['dst_endpoint.ip'],
  src_port: ['src_endpoint.port'],
  dest_port: ['dst_endpoint.port'],
  dst_port: ['dst_endpoint.port'],
  src_host: ['device.hostname', 'src_endpoint.hostname'],
  dvc: ['device.hostname'],
  dest_host: ['dst_endpoint.hostname'],
  dst_host: ['dst_endpoint.hostname'],
  user: ['actor.user.name', 'user.name'],
  src_user: ['actor.user.name', 'user.name'],
  username: ['actor.user.name', 'user.name'],
  dest_user: ['user.name'],
  target_user: ['user.name'],
  command_line: ['process.cmd_line'],
  cmd_line: ['process.cmd_line'],
  cmdline: ['process.cmd_line'],
  process_name: ['process.name'],
  process_id: ['process.pid'],
  pid: ['process.pid'],
  process_path: ['process.file.path'],
  process_guid: ['process.uid'],
  parent_process_name: ['process.parent_process.name'],
  parent_process_id: ['process.parent_process.pid'],
  ppid: ['process.parent_process.pid'],
  parent_command_line: ['process.parent_process.cmd_line'],
  file_path: ['file.path'],
  file_name: ['file.name'],
  url: ['http_request.url.url_string'],
  uri_path: ['http_request.url.path'],
  url_path: ['http_request.url.path'],
  url_domain: ['http_request.url.hostname'],
  http_host: ['http_request.url.hostname'],
  http_method: ['http_request.http_method'],
  http_user_agent: ['http_request.user_agent'],
  user_agent: ['http_request.user_agent'],
  http_status: ['http_response.code'],
  dns_query: ['query.hostname'],
  domain: ['query.hostname', 'http_request.url.hostname'],
  protocol: ['connection_info.protocol_name'],
  bytes_in: ['traffic.bytes_in'],
  bytes_out: ['traffic.bytes_out'],
  packets_in: ['traffic.packets_in'],
  packets_out: ['traffic.packets_out'],
  sourcetype: ['metadata.log_source', 'source_type'],
  _raw: ['raw_data'],
  event_id: ['metadata.event_code', 'class_uid'],
  auth_result: ['status_id', 'status'],
};

/** Operators and keywords ignored when extracting nPL field references. */
const NPL_KEYWORDS: ReadonlySet<string> = new Set([
  'and',
  'or',
  'not',
  'in',
  'like',
  'contains',
  'startswith',
  'endswith',
  'matches',
  'true',
  'false',
  'null',
  'dataset',
]);

/** nPL pipe command parameters (not schema fields). */
const NPL_COMMAND_PARAMS: ReadonlySet<string> = new Set([
  'enrich',
  'window',
  'current',
  'span',
  'limit',
  'as',
  'field',
  'mode',
  'score',
  'entity',
  'factor',
  'weight',
  'maxspan',
  'maxevents',
  'keeplast',
  'case_insensitive',
  'threshold',
  'method',
  'hop',
  'parent',
  'child',
  'label',
  'detail',
  'prevalence',
  'process',
  'web',
  'root',
  'max_age',
  'by',
  'value',
  'count',
  'output',
  'dataset',
  'type',
  'on',
  'left',
  'right',
]);

/** Max nesting depth for recursive OCSF object traversal (e.g. process.parent_process.*). */
const MAX_OCSF_PATH_DEPTH = 16;

export interface OcsfFieldLookupResult {
  /** Whether the field is valid in OCSF 1.10.0 / nano/spool logs. */
  known: boolean;
  /** OCSF schema version checked. */
  version: typeof OCSF_SCHEMA_VERSION;
  /** Canonical replacements when the field is a retired bare name (e.g. host, src). */
  retiredReplacements?: readonly string[];
  /** Canonical replacements when the field is a legacy UDM/ClickHouse column (e.g. src_ip). */
  legacyReplacements?: readonly string[];
  /** Near-miss OCSF 1.10.0 field suggestions when unknown. */
  suggestions?: string[];
}

function isEnrichmentField(lower: string): boolean {
  return (
    lower.startsWith('enriched_') ||
    lower.startsWith('ioc_') ||
    lower.startsWith('custom_') ||
    lower.startsWith('prevalence_') ||
    PREVALENCE_FIELDS.has(lower)
  );
}

/**
 * Walk a dotted path through the OCSF 1.10.0 schema graph.
 * Returns null if valid, or the failing segment index (0-based) if invalid.
 */
function walkOcsf110(segments: string[]): number | null {
  if (segments.length === 0 || segments.length > MAX_OCSF_PATH_DEPTH) {
    return 0;
  }

  let level: Readonly<Record<string, OcsfAttrSpec>> = OCSF_1_10_TOP;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (!Object.hasOwn(level, seg)) {
      return i;
    }
    const spec = level[seg];
    const isLast = i + 1 === segments.length;
    if (spec === 1) {
      // Open JSON / free-form object (e.g. unmapped.*, access_result.*)
      return null;
    }
    if (typeof spec === 'string') {
      if (isLast) {
        return null;
      }
      const next = OCSF_1_10_OBJECTS[spec];
      if (!next) {
        return i;
      }
      level = next;
      continue;
    }
    // Scalar leaf (0)
    return isLast ? null : i + 1;
  }

  return segments.length;
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;

  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(
        prev[j] + 1,
        curr[j - 1] + 1,
        prev[j - 1] + cost
      );
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

function suggestAtSegment(segments: string[], failAt: number): string[] {
  let level: Readonly<Record<string, OcsfAttrSpec>> = OCSF_1_10_TOP;
  for (let i = 0; i < failAt && i < segments.length; i++) {
    const spec = level[segments[i]];
    if (typeof spec !== 'string') return [];
    const next = OCSF_1_10_OBJECTS[spec];
    if (!next) return [];
    level = next;
  }

  const badSeg = segments[failAt];
  if (!badSeg || badSeg.length > 64) return [];

  const prefix = segments.slice(0, failAt).join('.');
  const maxDist = badSeg.length <= 4 ? 1 : badSeg.length <= 8 ? 2 : 3;

  const scored: Array<{ name: string; dist: number }> = [];
  for (const key of Object.keys(level)) {
    const dist = levenshtein(badSeg.toLowerCase(), key.toLowerCase());
    if (dist <= maxDist || key.includes(badSeg) || badSeg.includes(key)) {
      scored.push({ name: prefix ? `${prefix}.${key}` : key, dist });
    }
  }

  scored.sort((a, b) => a.dist - b.dist || a.name.localeCompare(b.name));
  return scored.slice(0, 4).map((s) => s.name);
}

/**
 * Look up a field path against OCSF 1.10.0 and nano/spool envelope/spill rules.
 */
export function lookupOcsfField(fieldPath: string): OcsfFieldLookupResult {
  const trimmed = fieldPath.trim();
  if (!trimmed) {
    return { known: false, version: OCSF_SCHEMA_VERSION };
  }

  const lower = trimmed.toLowerCase();

  // Retired bare names are refused even when they collide with an OCSF object name.
  if (Object.hasOwn(RETIRED_OCSF_FIELDS, lower)) {
    return {
      known: false,
      version: OCSF_SCHEMA_VERSION,
      retiredReplacements: RETIRED_OCSF_FIELDS[lower],
    };
  }

  // Legacy UDM / ClickHouse flat aliases (warn and suggest canonical OCSF 1.10.0 paths).
  if (Object.hasOwn(LEGACY_UDM_TO_OCSF, lower)) {
    return {
      known: false,
      version: OCSF_SCHEMA_VERSION,
      legacyReplacements: LEGACY_UDM_TO_OCSF[lower],
    };
  }

  // Legacy ext.* spill prefix -> unmapped.*
  if (lower.startsWith('ext.') && lower.length > 4) {
    return {
      known: false,
      version: OCSF_SCHEMA_VERSION,
      legacyReplacements: [`unmapped.${trimmed.slice(4)}`],
    };
  }

  // Envelope, derived/alias, RBA, finding spill, vendor risk aliases, and enrichment/prevalence fields.
  if (
    NANO_SPOOL_ENVELOPE_FIELDS.has(lower) ||
    NANO_SPOOL_DERIVED_FIELDS.has(lower) ||
    RBA_SPILL_FIELDS.has(lower) ||
    FINDING_SPILL_FIELDS.has(lower) ||
    VENDOR_RISK_ALIASES.has(lower) ||
    isEnrichmentField(lower)
  ) {
    return { known: true, version: OCSF_SCHEMA_VERSION };
  }

  // Explicit unmapped.* namespace is always valid in OCSF 1.10.0.
  if (lower.startsWith('unmapped.') && lower.length > 'unmapped.'.length) {
    return { known: true, version: OCSF_SCHEMA_VERSION };
  }

  // Explicit event.* prefix (strip leading event. iteratively, matching ocsf.rs).
  if (lower.startsWith('event.')) {
    let rest = trimmed;
    while (rest.toLowerCase().startsWith('event.')) {
      rest = rest.slice('event.'.length);
    }
    if (rest.length === 0) {
      return { known: false, version: OCSF_SCHEMA_VERSION };
    }
    return lookupOcsfField(rest);
  }

  const segments = trimmed.split('.');
  if (segments.some((s) => s.length === 0)) {
    return { known: false, version: OCSF_SCHEMA_VERSION };
  }

  const failAt = walkOcsf110(segments);
  if (failAt === null) {
    return { known: true, version: OCSF_SCHEMA_VERSION };
  }

  const suggestions = suggestAtSegment(segments, failAt);
  return {
    known: false,
    version: OCSF_SCHEMA_VERSION,
    suggestions: suggestions.length > 0 ? suggestions : undefined,
  };
}

/** Convenience boolean check for canonical OCSF 1.10.0 / nano/spool field paths. */
export function isKnownOcsfField(fieldPath: string): boolean {
  return lookupOcsfField(fieldPath).known;
}

/** Check whether a numeric class_uid is defined in OCSF 1.10.0. */
export function isKnownOcsfClassUid(classUid: number): boolean {
  return Object.hasOwn(OCSF_1_10_CLASSES, classUid);
}

/** Look up the OCSF 1.10.0 class name for a class_uid. */
export function getOcsfClassName(classUid: number): string | undefined {
  return OCSF_1_10_CLASSES[classUid];
}

/** Check whether a numeric category_uid is defined in OCSF 1.10.0. */
export function isKnownOcsfCategoryUid(categoryUid: number): boolean {
  return Object.hasOwn(OCSF_CATEGORIES, categoryUid);
}

/** Look up the OCSF 1.10.0 category name for a category_uid. */
export function getOcsfCategoryName(categoryUid: number): string | undefined {
  return OCSF_CATEGORIES[categoryUid];
}

// ==================== Query Parsing & Tier Classification ====================

const REGEX_PRECEDING_KEYWORDS: ReadonlySet<string> = new Set([
  'MATCHES',
  'LIKE',
  'NOT',
  'AND',
  'OR',
  'WHERE',
  'SEARCH',
]);

/**
 * Check whether `query[slashIndex]` (`'/'`) sits in a regex-taking position
 * (following `=`, `=~`, `!=`, `!~`, `~`, `(`, `,`, `!`, start of input, or
 * keyword operators such as `MATCHES`).
 */
function isRegexStartPosition(query: string, slashIndex: number): boolean {
  let j = slashIndex - 1;
  while (j >= 0 && /\s/.test(query[j])) {
    j--;
  }
  if (j < 0) return true;

  const prev = query[j];
  if (prev === '=' || prev === '~' || prev === '(' || prev === ',' || prev === '!') {
    return true;
  }

  if (/[A-Za-z0-9_]/.test(prev)) {
    let wStart = j;
    while (wStart > 0 && /[A-Za-z0-9_]/.test(query[wStart - 1])) {
      wStart--;
    }
    if (wStart > 0 && query[wStart - 1] === '.') {
      return false;
    }
    const word = query.slice(wStart, j + 1).toUpperCase();
    return REGEX_PRECEDING_KEYWORDS.has(word);
  }

  return false;
}

/**
 * If `query[start]` starts a closed `/.../` regex literal in a regex-taking
 * position, return the index of its closing `/`; otherwise return `-1`.
 *
 * Honors `\` escapes (including `\/`, `\\`, `\]`) and `[...]` character classes
 * (where `/` does not terminate the literal). Rejects `//` and `/*` comment
 * openers as well as unclosed literals reaching a newline or EOF.
 */
export function scanRegexLiteralEnd(query: string, start: number): number {
  if (query[start] !== '/') return -1;
  if (start + 1 >= query.length) return -1;
  const next = query[start + 1];
  if (next === '/' || next === '*' || next === '\n' || next === '\r') {
    return -1;
  }
  if (!isRegexStartPosition(query, start)) {
    return -1;
  }

  let inCharClass = false;
  for (let i = start + 1; i < query.length; i++) {
    const ch = query[i];
    if (ch === '\n' || ch === '\r') {
      return -1;
    }
    if (ch === '\\') {
      if (i + 1 >= query.length || query[i + 1] === '\n' || query[i + 1] === '\r') {
        return -1;
      }
      i++;
      continue;
    }
    if (inCharClass) {
      if (ch === ']') {
        inCharClass = false;
      }
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      continue;
    }
    if (ch === '/') {
      return i;
    }
  }

  return -1;
}

/**
 * Strip `//` line comments and `/* ... *\/` block comments outside quoted strings
 * and `/.../` regex literals, matching nano/spool's `strip_comments`.
 */
export function stripQueryComments(query: string): string {
  let out = '';
  let i = 0;
  let quote: '"' | "'" | null = null;

  while (i < query.length) {
    const ch = query[i];
    const next = query[i + 1];

    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < query.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }

    if (ch === '/') {
      const atBoundary = i === 0 || /\s/.test(query[i - 1]);
      if (atBoundary && next === '/') {
        i += 2;
        while (i < query.length && query[i] !== '\n') i++;
        continue;
      }

      if (atBoundary && next === '*') {
        i += 2;
        while (i < query.length && !(query[i] === '*' && query[i + 1] === '/')) {
          if (query[i] === '\n') out += '\n';
          i++;
        }
        if (i < query.length) i += 2;
        continue;
      }

      const regexEnd = scanRegexLiteralEnd(query, i);
      if (regexEnd !== -1) {
        out += query.slice(i, regexEnd + 1);
        i = regexEnd + 1;
        continue;
      }
    }

    out += ch;
    i++;
  }

  return out;
}

/**
 * Replace quoted string literal and `/.../` regex literal contents with spaces
 * so downstream extraction never misinterprets text inside literals as field
 * comparisons, quotes, or pipe stages.
 */
export function maskStringLiterals(query: string): string {
  let out = '';
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let i = 0;

  while (i < query.length) {
    const ch = query[i];
    if (quote) {
      if (escaped) {
        escaped = false;
        out += ' ';
      } else if (ch === '\\') {
        escaped = true;
        out += ' ';
      } else if (ch === quote) {
        quote = null;
        out += ch;
      } else {
        out += ' ';
      }
      i++;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }

    if (ch === '/') {
      const regexEnd = scanRegexLiteralEnd(query, i);
      if (regexEnd !== -1) {
        out += '/' + ' '.repeat(regexEnd - i - 1) + '/';
        i = regexEnd + 1;
        continue;
      }
    }

    out += ch;
    i++;
  }

  return out;
}

/**
 * Split a query into top-level pipe stages (ignoring `||`, pipes inside quotes,
 * and pipes inside `/.../` regex literals).
 */
function splitPipeStages(maskedQuery: string): string[] {
  const stages: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let i = 0;

  while (i < maskedQuery.length) {
    const ch = maskedQuery[i];
    if (quote) {
      current += ch;
      if (ch === '\\' && i + 1 < maskedQuery.length) {
        current += maskedQuery[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      i++;
      continue;
    }

    if (ch === '/') {
      const regexEnd = scanRegexLiteralEnd(maskedQuery, i);
      if (regexEnd !== -1) {
        current += maskedQuery.slice(i, regexEnd + 1);
        i = regexEnd + 1;
        continue;
      }
    }

    if (ch === '|') {
      if (maskedQuery[i + 1] === '|') {
        current += '||';
        i += 2;
        continue;
      }
      stages.push(current.trim());
      current = '';
      i++;
      continue;
    }

    current += ch;
    i++;
  }
  if (current.trim().length > 0 || stages.length === 0) {
    stages.push(current.trim());
  }
  return stages;
}

/** Stateful pipe commands that require Tier-1 scheduled execution in nano/spool. */
const TIER1_STATEFUL_COMMANDS: ReadonlySet<string> = new Set([
  'stats',
  'timechart',
  'eventstats',
  'streamstats',
  'chart',
  'join',
  'asofjoin',
  'top',
  'rare',
  'prevalence',
  'dedup',
  'sort',
  'head',
  'tail',
  'transaction',
  'sequence',
  'lookup',
]);

export interface TierClassification {
  /** Execution tier assigned by nano/spool's 2-tier detection engine. */
  tier: DetectionTier;
  /** Human-readable explanation of why the query belongs to this tier. */
  reason: string;
  /** First stateful command found, when classified as tier1_scheduled. */
  statefulCommand?: string;
}

/**
 * Classify an nPL query into nano/spool Tier-0 real-time in-flight vs Tier-1 scheduled
 * (mirrors `classify_plan_tier` in `nano-ocsf-poc/src/detection.rs`).
 *
 * - Tier-0 (`tier0_realtime`): stateless single-event filters and stateless piped
 *   transforms (`| where`, `| eval`, `| risk`, `| rename`, `| table`, `| fields`).
 *   Evaluated in-flight on arrival (< 50 ms, zero materialized views, immune to late logs).
 * - Tier-1 (`tier1_scheduled`): stateful, aggregation, windowing, prevalence, join,
 *   dedup, sort, or head/tail queries evaluated on schedule with 72h late-arrival back-checks.
 */
export function classifyDetectionTier(query: string): TierClassification {
  const clean = stripQueryComments(query);
  const masked = maskStringLiterals(clean);
  const stages = splitPipeStages(masked);

  for (let i = 1; i < stages.length; i++) {
    const stage = stages[i];
    if (!stage) continue;
    const cmdMatch = stage.match(/^([a-zA-Z_][a-zA-Z0-9_]*)/);
    if (!cmdMatch) continue;
    const cmd = cmdMatch[1].toLowerCase();
    if (TIER1_STATEFUL_COMMANDS.has(cmd)) {
      return {
        tier: 'tier1_scheduled',
        statefulCommand: cmd,
        reason: `Query uses stateful stage '| ${cmd}', which runs on nano/spool's Tier-1 scheduled engine`,
      };
    }
  }

  return {
    tier: 'tier0_realtime',
    reason:
      'Stateless single-event filter query — eligible for nano/spool Tier-0 in-flight real-time evaluation (< 50 ms, zero materialized views)',
  };
}

/** Extract an inline `dataset=<name>` prefix if present at the start of a query. */
export function extractInlineDataset(query: string): DetectionDataset | string | undefined {
  const clean = stripQueryComments(query).trim();
  const match = clean.match(/^dataset\s*=\s*["']?([a-zA-Z0-9_-]+)["']?(?:\s|\||$)/i);
  return match ? match[1].toLowerCase() : undefined;
}

/**
 * Collect derived/aliased field names introduced by a single pipe stage
 * (`eval`, `stats ... as`, `rename ... as`, `timechart ... as`, `eventstats ... as`,
 * `risk`, `prevalence`).
 */
function collectStageDerivedFields(stage: string, target: Set<string>): void {
  if (!stage) return;

  // | eval foo = ... , bar = ...
  if (/^eval\b/i.test(stage)) {
    const assignRe = /(?:^eval\s+|,\s*)([a-zA-Z_][a-zA-Z0-9_]*)\s*=(?!=)/gi;
    let m: RegExpExecArray | null;
    while ((m = assignRe.exec(stage)) !== null) {
      target.add(m[1].toLowerCase());
    }
  }

  // | stats / eventstats / streamstats / timechart / chart / top / rare
  if (/^(?:stats|eventstats|streamstats|timechart|chart|top|rare)\b/i.test(stage)) {
    const asRe = /\bas\s+([a-zA-Z_][a-zA-Z0-9_]*)/gi;
    let m: RegExpExecArray | null;
    while ((m = asRe.exec(stage)) !== null) {
      target.add(m[1].toLowerCase());
    }
    // Bare `count` or `count()` without alias produces `count`
    if (/\bcount(?:\s*\(\s*\))?(?:\s*,|\s+by\b|\s*$)/i.test(stage)) {
      target.add('count');
    }
    if (/^(?:top|rare)\b/i.test(stage)) {
      target.add('count');
      target.add('percent');
    }
  }

  // | rename old AS new
  if (/^rename\b/i.test(stage)) {
    const renameRe = /\bas\s+([a-zA-Z_][a-zA-Z0-9_.]*)/gi;
    let m: RegExpExecArray | null;
    while ((m = renameRe.exec(stage)) !== null) {
      target.add(m[1].toLowerCase());
    }
  }

  // | risk introduces risk_score, risk_factors, risk_entity, risk_level
  if (/^risk\b/i.test(stage)) {
    for (const f of RBA_SPILL_FIELDS) target.add(f);
  }

  // | prevalence introduces prevalence enrichment fields
  if (/^prevalence\b/i.test(stage)) {
    for (const f of PREVALENCE_FIELDS) target.add(f);
  }
}

/**
 * Collect derived/aliased field names introduced by pipe stages (`eval`, `stats ... as`,
 * `rename ... as`, `timechart ... as`, `eventstats ... as`, `risk`, `prevalence`).
 */
export function extractDerivedFields(query: string): Set<string> {
  const clean = stripQueryComments(query);
  const masked = maskStringLiterals(clean);
  const stages = splitPipeStages(masked);
  const derived = new Set<string>();

  for (let i = 1; i < stages.length; i++) {
    collectStageDerivedFields(stages[i], derived);
  }

  return derived;
}

/**
 * Extract field names referenced in comparisons, keyword predicates, and `by` clauses.
 * Mirrors `referenced_fields` + `group_by_fields` in `nanosiem-api/src/handlers/detections/field_check.rs`.
 */
export function extractQueryFields(query: string): string[] {
  const clean = stripQueryComments(query);
  const masked = maskStringLiterals(clean);
  const stages = splitPipeStages(masked);
  const priorDerived = new Set<string>();
  const fields: string[] = [];

  const addField = (raw: string) => {
    const lower = raw.toLowerCase();
    if (
      NPL_KEYWORDS.has(lower) ||
      NPL_COMMAND_PARAMS.has(lower) ||
      priorDerived.has(lower)
    ) {
      return;
    }
    if (!fields.includes(raw)) {
      fields.push(raw);
    }
  };

  // Comparison predicates (`field =`, `field !=`, `field >=`, `field ~`, `field !~`)
  const cmpRe =
    /(?<![.\w])([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)\s*(?:!=|!~|<=|>=|[=<>~])/g;
  // Keyword predicates (`field CONTAINS`, `field IN`, `field STARTSWITH`, ...)
  const kwOpRe =
    /(?<![.\w(])([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)\s+(?:CONTAINS|STARTSWITH|ENDSWITH|MATCHES|LIKE|IN)\b/gi;

  for (let i = 0; i < stages.length; i++) {
    const stage = stages[i];
    if (!stage) continue;

    const cmdMatch = i > 0 ? stage.match(/^([a-zA-Z_][a-zA-Z0-9_]*)\b/) : null;
    const cmd = cmdMatch ? cmdMatch[1].toLowerCase() : null;

    // Skip LHS of `| eval` assignments (those are newly derived variables) and
    // command parameter bags like `| risk`, `| prevalence`, `| head`, `| tail`, `| sort`.
    const checkPredicates = i === 0 || cmd === 'where' || cmd === 'search';
    if (checkPredicates) {
      let m: RegExpExecArray | null;
      cmpRe.lastIndex = 0;
      while ((m = cmpRe.exec(stage)) !== null) {
        addField(m[1]);
      }
      kwOpRe.lastIndex = 0;
      while ((m = kwOpRe.exec(stage)) !== null) {
        addField(m[1]);
      }
    }

    // Group-by fields on aggregation stages (`| stats ... by a, b`):
    // filter against `priorDerived` (fields produced by earlier stages), while
    // still checking fields introduced only by THIS stage's own alias (`as x by x`).
    if (
      cmd &&
      ['stats', 'timechart', 'eventstats', 'streamstats', 'chart', 'top', 'rare'].includes(cmd)
    ) {
      const byMatch = stage.match(/\bby\s+(.+)$/i);
      if (byMatch) {
        const tokens = byMatch[1].split(/[,\s]+/);
        for (const tok of tokens) {
          if (!tok || tok.includes('=')) continue;
          if (/^[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*$/.test(tok)) {
            addField(tok);
          }
        }
      }
    }

    // Record fields derived by this stage AFTER checking its input predicates & `by` clause.
    if (i > 0) {
      collectStageDerivedFields(stage, priorDerived);
    }
  }

  return fields;
}

/**
 * Extract numeric equality filters for `class_uid` and `category_uid` from an nPL query.
 */
export function extractOcsfNumericFilters(query: string): {
  classUids: number[];
  categoryUids: number[];
} {
  const masked = maskStringLiterals(stripQueryComments(query));
  const classUids: number[] = [];
  const categoryUids: number[] = [];

  const collect = (field: 'class_uid' | 'category_uid', target: number[]) => {
    const eqRe = new RegExp(`(?<![.\\w])${field}\\s*=\\s*(\\d+)\\b`, 'gi');
    let m: RegExpExecArray | null;
    while ((m = eqRe.exec(masked)) !== null) {
      const n = Number.parseInt(m[1], 10);
      if (!target.includes(n)) target.push(n);
    }

    const inRe = new RegExp(`(?<![.\\w])${field}\\s+IN\\s*\\(([^)]+)\\)`, 'gi');
    while ((m = inRe.exec(masked)) !== null) {
      for (const part of m[1].split(',')) {
        const n = Number.parseInt(part.trim(), 10);
        if (Number.isFinite(n) && !target.includes(n)) target.push(n);
      }
    }
  };

  collect('class_uid', classUids);
  collect('category_uid', categoryUids);

  return { classUids, categoryUids };
}

// ==================== Semver & Prerelease (-rc.N) Compatibility ====================

export interface ParsedNanoVersion {
  raw: string;
  major: number;
  minor: number;
  patch: number;
  prerelease: Array<string | number>;
  build?: string;
}

const SEMVER_REGEX =
  /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

/**
 * Parse a nano/spool version string, including prereleases like `2.5.0-rc.1` or `v2.5.0-rc.1`.
 */
export function parseNanoVersion(version: string): ParsedNanoVersion | null {
  const trimmed = version.trim();
  const match = trimmed.match(SEMVER_REGEX);
  if (!match) return null;

  const prerelease = match[4]
    ? match[4].split('.').map((part) => (/^\d+$/.test(part) ? Number.parseInt(part, 10) : part))
    : [];

  return {
    raw: trimmed,
    major: Number.parseInt(match[1], 10),
    minor: Number.parseInt(match[2], 10),
    patch: Number.parseInt(match[3], 10),
    prerelease,
    build: match[5],
  };
}

/**
 * Compare two SemVer 2.0.0 version strings (handles `-rc.N` prereleases per SemVer spec:
 * `2.5.0-rc.1` < `2.5.0-rc.2` < `2.5.0-rc.10` < `2.5.0`).
 * Returns -1 if a < b, 0 if equal, 1 if a > b, or null if either string is invalid.
 */
export function compareNanoVersions(a: string, b: string): -1 | 0 | 1 | null {
  const pa = parseNanoVersion(a);
  const pb = parseNanoVersion(b);
  if (!pa || !pb) return null;

  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;

  const aHasPre = pa.prerelease.length > 0;
  const bHasPre = pb.prerelease.length > 0;
  if (!aHasPre && !bHasPre) return 0;
  if (!aHasPre && bHasPre) return 1;
  if (aHasPre && !bHasPre) return -1;

  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i++) {
    if (i >= pa.prerelease.length) return -1;
    if (i >= pb.prerelease.length) return 1;
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === ib) continue;
    if (typeof ia === 'number' && typeof ib === 'number') {
      return ia < ib ? -1 : 1;
    }
    if (typeof ia === 'number') return -1;
    if (typeof ib === 'number') return 1;
    return ia < ib ? -1 : 1;
  }

  return 0;
}

/**
 * Check whether a nano/spool server version meets the minimum supported version
 * (defaults to `2.5.0-rc.1`). Supports `-rc.N` prereleases cleanly.
 */
export function isCompatibleNanoVersion(
  version: string,
  minVersion: string = NANO_SPOOL_MIN_VERSION
): boolean {
  const cmp = compareNanoVersions(version, minVersion);
  return cmp !== null && cmp >= 0;
}
