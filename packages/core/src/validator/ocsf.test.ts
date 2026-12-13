import { describe, expect, it } from 'vitest';
import { parseDetectionFile } from '../parser/index.js';
import {
  classifyDetectionTier,
  compareNanoVersions,
  extractQueryFields,
  getOcsfClassName,
  isCompatibleNanoVersion,
  isKnownOcsfClassUid,
  isKnownOcsfField,
  lookupOcsfField,
  maskStringLiterals,
  NANO_SPOOL_MIN_VERSION,
  OCSF_SCHEMA_VERSION,
  parseNanoVersion,
  stripQueryComments,
} from '../schema/ocsf.js';
import { validateDetection } from './index.js';

function makeRule(frontmatter: string, query: string) {
  const raw = `---\n${frontmatter.trim()}\n---\n${query.trim()}\n`;
  const parsed = parseDetectionFile(raw, 'test_rule.yaml');
  if (!parsed.success || !parsed.detection) {
    throw new Error(`Failed to parse fixture: ${JSON.stringify(parsed.errors)}`);
  }
  return parsed.detection;
}

const BASE_SCHEDULED = `
title: ocsf_scheduled_rule
severity: high
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
mitre_tactics: TA0006
mitre_techniques: T1110
`;

const BASE_REALTIME = `
title: ocsf_realtime_rule
severity: high
mode: staging
detection_mode: real-time
mitre_tactics: TA0002
mitre_techniques: T1059.001
`;

describe('OCSF 1.10.0 schema registry', () => {
  it('exposes OCSF 1.10.0 version and classes including 1.10.0 additions', () => {
    expect(OCSF_SCHEMA_VERSION).toBe('1.10.0');
    expect(NANO_SPOOL_MIN_VERSION).toBe('2.5.0-rc.1');
    expect(isKnownOcsfClassUid(1007)).toBe(true);
    expect(getOcsfClassName(1007)).toBe('process_activity');
    expect(isKnownOcsfClassUid(3002)).toBe(true);
    expect(getOcsfClassName(3002)).toBe('authentication');
    expect(isKnownOcsfClassUid(4015)).toBe(true);
    expect(getOcsfClassName(4015)).toBe('dns_zone_transfer_activity');
    expect(isKnownOcsfClassUid(9999)).toBe(false);
  });

  it('validates canonical OCSF 1.10.0 nested paths and nano/spool envelope fields', () => {
    const validPaths = [
      'class_uid',
      'category_uid',
      'activity_id',
      'severity_id',
      'status_id',
      'type_uid',
      'time',
      'metadata.log_source',
      'metadata.product.name',
      'src_endpoint.ip',
      'dst_endpoint.ip',
      'actor.user.name',
      'user.name',
      'device.hostname',
      'process.name',
      'process.cmd_line',
      'process.parent_process.name',
      'process.parent_process.cmd_line',
      'http_request.url.hostname',
      'http_request.url.url_string',
      'query.hostname',
      'answers.rdata',
      'file.hashes.value',
      'traffic.bytes_out',
      'unmapped.vendor_custom_flag',
      'event.process.cmd_line',
      'event_time_ms',
      'ingest_time_ms',
      'ocsf_version',
      'source_type_id',
      'tenant_id',
      'source_type',
      'ai_capability.name',
      'src_endpoint.wifi.ssid',
    ];
    for (const path of validPaths) {
      expect(isKnownOcsfField(path), `expected ${path} to be valid OCSF 1.10.0`).toBe(true);
    }
  });

  it('flags legacy flat UDM fields, retired bare fields, and typos with helpful suggestions', () => {
    const legacy = lookupOcsfField('src_ip');
    expect(legacy.known).toBe(false);
    expect(legacy.legacyReplacements).toEqual(['src_endpoint.ip']);

    const retired = lookupOcsfField('host');
    expect(retired.known).toBe(false);
    expect(retired.retiredReplacements).toContain('device.hostname');

    const typo = lookupOcsfField('process.cmdline');
    expect(typo.known).toBe(false);
    expect(typo.suggestions).toContain('process.cmd_line');

    const hashTypo = lookupOcsfField('file.hashes.sha25');
    expect(hashTypo.known).toBe(false);
    expect(hashTypo.suggestions).toContain('file.hashes.sha256');

    const enrichBogus = lookupOcsfField('enrichments.totally_bogus_field');
    expect(enrichBogus.known).toBe(false);
  });

  it('resolves 100% of canonical/promoted nano/spool OCSF 1.10.0 columns (ocsf.rs + promoted.json + agentlane.rs)', () => {
    const canonicalPromotedColumns = [
      'action_id', 'activity', 'activity_id', 'activity_name',
      'actor.process.cmd_line', 'actor.process.file.hashes.sha256', 'actor.process.file.hashes.value',
      'actor.process.file.path', 'actor.process.name', 'actor.process.pid', 'actor.process.uid',
      'actor.user.domain', 'actor.user.email_addr', 'actor.user.name', 'actor.user.type', 'actor.user.uid',
      'answers.rdata', 'api.operation', 'api.service.name', 'auth_protocol', 'auth_protocol_id',
      'category_name', 'category_uid', 'class_name', 'class_uid',
      'cloud.account.name', 'cloud.account.uid', 'cloud.provider', 'cloud.region',
      'connection_info.direction_id', 'connection_info.protocol_name', 'connection_info.protocol_num',
      'device.hostname', 'device.ip', 'device.os.name', 'device.uid', 'disposition_id',
      'dst_endpoint.autonomous_system.name', 'dst_endpoint.autonomous_system.number',
      'dst_endpoint.hostname', 'dst_endpoint.ip', 'dst_endpoint.location.continent',
      'dst_endpoint.location.country', 'dst_endpoint.mac', 'dst_endpoint.port',
      'duration', 'email.from', 'email.message_uid', 'email.subject', 'email.to',
      'enrichments.custom_dest_ip_tags',
      'enrichments.custom_ioc_dest_ip_confidence', 'enrichments.custom_ioc_dest_ip_malware', 'enrichments.custom_ioc_dest_ip_threat_type',
      'enrichments.custom_ioc_domain_confidence', 'enrichments.custom_ioc_domain_malware', 'enrichments.custom_ioc_domain_threat_type',
      'enrichments.custom_ioc_hash_confidence', 'enrichments.custom_ioc_hash_malware', 'enrichments.custom_ioc_hash_threat_type',
      'enrichments.custom_ioc_src_ip_confidence', 'enrichments.custom_ioc_src_ip_malware', 'enrichments.custom_ioc_src_ip_threat_type',
      'enrichments.custom_ioc_url_confidence', 'enrichments.custom_ioc_url_malware', 'enrichments.custom_ioc_url_threat_type',
      'enrichments.custom_src_ip_tags',
      'enrichments.ioc_confidence',
      'enrichments.ioc_dest_ip_confidence', 'enrichments.ioc_dest_ip_malware', 'enrichments.ioc_dest_ip_threat_type',
      'enrichments.ioc_domain_confidence', 'enrichments.ioc_domain_malware', 'enrichments.ioc_domain_threat_type',
      'enrichments.ioc_hash_confidence', 'enrichments.ioc_hash_malware', 'enrichments.ioc_hash_threat_type',
      'enrichments.ioc_source',
      'enrichments.ioc_src_ip_confidence', 'enrichments.ioc_src_ip_malware', 'enrichments.ioc_src_ip_threat_type',
      'enrichments.ioc_tags',
      'enrichments.ioc_url_confidence', 'enrichments.ioc_url_malware', 'enrichments.ioc_url_threat_type',
      'enrichments.name', 'enrichments.value',
      'event_time_ms',
      'file.hashes.sha256', 'file.hashes.value', 'file.name', 'file.path',
      'finding_info.title', 'finding_info.uid',
      'http_request.http_method', 'http_request.referrer', 'http_request.url.categories',
      'http_request.url.hostname', 'http_request.url.path', 'http_request.url.url_string',
      'http_request.user_agent', 'http_response.code',
      'id', 'ingest_time_ms', 'is_mfa', 'logon_type_id', 'message',
      'metadata.correlation_uid', 'metadata.event_code', 'metadata.log_name', 'metadata.log_provider',
      'metadata.log_source', 'metadata.product.feature.name', 'metadata.product.name',
      'metadata.product.vendor_name', 'metadata.uid', 'metadata.version',
      'module.file.name', 'module.file.path',
      'observables.type_id', 'observables.value', 'ocsf_version',
      'prevalence_dest_domain', 'prevalence_dest_ip', 'prevalence_file_hash',
      'prevalence_min', 'prevalence_process_hash',
      'process.cmd_line', 'process.file.hashes.sha256', 'process.file.hashes.value',
      'process.file.path', 'process.name', 'process.parent_process.cmd_line',
      'process.parent_process.name', 'process.pid', 'process.uid',
      'query.hostname', 'query.type', 'raw_data', 'raw_event_json', 'rcode_id',
      'reg_key.path', 'reg_value.data', 'reg_value.name', 'reg_value.path',
      'resources.name', 'resources.type', 'resources.uid',
      'risk_score', 'session.uid', 'severity', 'severity_id', 'source_type', 'span_id',
      'src_endpoint.autonomous_system.name', 'src_endpoint.autonomous_system.number',
      'src_endpoint.hostname', 'src_endpoint.ip', 'src_endpoint.location.continent',
      'src_endpoint.location.country', 'src_endpoint.mac', 'src_endpoint.port',
      'status', 'status_id', 'timestamp', 'trace.span.uid', 'trace.uid', 'trace_id',
      'traffic.bytes_in', 'traffic.bytes_out', 'traffic.packets_in', 'traffic.packets_out',
      'type_uid', 'url.hostname', 'url.url_string',
      'user.domain', 'user.email_addr', 'user.name', 'user.uid',
      'vulnerabilities.cve.uid',
    ];

    const extraShorthands = [
      'file.hashes.sha1',
      'file.hashes.md5',
      'file.hashes.sha512',
      'process.file.hashes.sha1',
      'process.file.hashes.md5',
      'process.file.hashes.sha512',
      'actor.process.file.hashes.sha1',
      'actor.process.file.hashes.md5',
      'actor.process.file.hashes.sha512',
      'module.file.hashes.sha256',
      'script.hashes.sha256',
      'enrichments.ioc_matched',
      'enrichments.ioc_type',
      'enrichments.ioc_value',
      'enrichments.ioc_feed',
      'enrichments.ioc_confidence',
      'enrichments.ioc_threat_type',
      'enrichments.custom_matched',
      'enrichments.custom_list',
      'src_endpoint.location.country_name',
      'src_endpoint.location.continent_code',
      'dst_endpoint.location.country_name',
      'dst_endpoint.location.continent_code',
      'src_endpoint.autonomous_system.domain',
      'dst_endpoint.autonomous_system.domain',
    ];

    expect(canonicalPromotedColumns).toHaveLength(180);
    for (const col of [...canonicalPromotedColumns, ...extraShorthands]) {
      expect(lookupOcsfField(col).known, `expected promoted column "${col}" to resolve cleanly`).toBe(true);
    }

    // End-to-end validation using promoted hash + enrichment columns produces 0 warnings
    const promotedQuery = validateDetection(
      makeRule(
        BASE_REALTIME,
        'class_uid=1007 process.file.hashes.sha256="deadbeef" AND enrichments.ioc_matched="true" AND enrichments.ioc_confidence>=80'
      )
    );
    expect(promotedQuery.valid).toBe(true);
    expect(promotedQuery.errors).toEqual([]);
    expect(promotedQuery.warnings).toEqual([]);
  });
});

describe('OCSF 1.10.0 rule validation', () => {
  it('accepts class_uid=, category_uid=, activity_id=, severity_id= queries with zero warnings', () => {
    const queries = [
      'class_uid=1007 | where activity_id=1 AND process.cmd_line CONTAINS "-enc" | table time, device.hostname, actor.user.name, process.cmd_line',
      'category_uid=3 | where status_id=2 | stats count() as attempts by src_endpoint.ip, user.name | where attempts > 5',
      'activity_id=1 | where process.name="powershell.exe" AND process.parent_process.name="WINWORD.EXE"',
      'severity_id>=4 | where http_request.url.hostname CONTAINS ".top" | stats count() by src_endpoint.ip',
      'class_uid=4015 | where query.hostname ENDSWITH ".corp.local"',
      '// Leading comment before OCSF query\nclass_uid=3002 status_id=2 | stats count, dc(user.name) as users by src_endpoint.ip | where count > 10',
    ];

    for (const q of queries) {
      const res = validateDetection(makeRule(BASE_SCHEDULED, q));
      expect(res.valid, `query should be valid: ${q}`).toBe(true);
      expect(res.errors).toEqual([]);
      expect(res.warnings, `query should have zero warnings: ${q}`).toEqual([]);
    }
  });

  it('accepts queries starting with canonical nested OCSF fields without requiring legacy columns', () => {
    const queries = [
      'src_endpoint.ip="10.0.0.5" AND http_request.url.hostname CONTAINS "evil.example"',
      'actor.user.name="admin" | where process.cmd_line CONTAINS "whoami"',
      'process.cmd_line CONTAINS "MiniDump" | risk score=90 entity=device.hostname factor="LSASS access"',
    ];

    for (const q of queries) {
      const res = validateDetection(makeRule(BASE_REALTIME, q));
      expect(res.valid).toBe(true);
      expect(res.warnings).toEqual([]);
    }
  });

  it('warns on invalid OCSF fields, legacy flat fields, and retired bare names', () => {
    const invalidRes = validateDetection(
      makeRule(BASE_SCHEDULED, 'class_uid=1007 | where process.cmdline CONTAINS "evil" AND bogus_nonexistent=1')
    );
    expect(invalidRes.valid).toBe(true); // non-fatal warnings so custom fields never hard-block offline
    const invalidCodes = invalidRes.warnings.map((w) => w.code);
    expect(invalidCodes).toContain('INVALID_OCSF_FIELD');
    expect(
      invalidRes.warnings.some((w) => w.message.includes('process.cmd_line'))
    ).toBe(true);

    const legacyRes = validateDetection(
      makeRule(BASE_SCHEDULED, 'class_uid=4001 | where src_ip="10.0.0.1" AND bytes_out > 1000')
    );
    expect(legacyRes.warnings.filter((w) => w.code === 'LEGACY_FIELD')).toHaveLength(2);
    expect(legacyRes.warnings[0].message).toContain('src_endpoint.ip');

    const retiredRes = validateDetection(
      makeRule(BASE_SCHEDULED, 'class_uid=1007 | where host="wkstn-01"')
    );
    expect(retiredRes.warnings.some((w) => w.code === 'RETIRED_OCSF_FIELD')).toBe(true);
    expect(retiredRes.warnings[0].message).toContain('device.hostname');
  });

  it('warns on unknown class_uid and category_uid values', () => {
    const res = validateDetection(
      makeRule(BASE_SCHEDULED, 'class_uid=9999 | where category_uid=99')
    );
    expect(res.valid).toBe(true);
    expect(res.warnings.map((w) => w.code)).toEqual(
      expect.arrayContaining(['UNKNOWN_OCSF_CLASS', 'UNKNOWN_OCSF_CATEGORY'])
    );
  });

  it('validates requires.fields against OCSF 1.10.0 and warns on legacy or unknown entries', () => {
    const res = validateDetection(
      makeRule(
        `${BASE_SCHEDULED}
requires:
  fields:
    - src_endpoint.ip
    - actor.user.name
    - command_line
    - process.not_real_attr`,
        'class_uid=1007 | where process.name="cmd.exe"'
      )
    );
    expect(res.valid).toBe(true);
    const reqWarnings = res.warnings.filter((w) => w.field === 'requires.fields');
    expect(reqWarnings.map((w) => w.code)).toEqual(['LEGACY_FIELD', 'INVALID_OCSF_FIELD']);
  });

  it('classifies nano/spool Tier-0 real-time vs Tier-1 scheduled rules accurately', () => {
    const tier0Query = `class_uid=1007
| where process.name="powershell.exe" AND process.cmd_line CONTAINS "Compress-Archive"
| eval esc_lsass=(lower(process.cmd_line) CONTAINS "lsass")
| risk score=90 entity=device.hostname factor="Archive exfil"
| table time, device.hostname, actor.user.name, process.cmd_line, risk_score, risk_factors`;

    expect(classifyDetectionTier(tier0Query).tier).toBe('tier0_realtime');
    const rtOk = validateDetection(makeRule(BASE_REALTIME, tier0Query));
    expect(rtOk.valid).toBe(true);
    expect(rtOk.warnings).toEqual([]);
    expect(rtOk.tier?.tier).toBe('tier0_realtime');

    const tier1Query = 'class_uid=3002 | where status_id=2 | stats count() as failed by src_endpoint.ip | where failed > 5';
    expect(classifyDetectionTier(tier1Query).tier).toBe('tier1_scheduled');
    const rtIneligible = validateDetection(makeRule(BASE_REALTIME, tier1Query));
    expect(rtIneligible.valid).toBe(true);
    expect(rtIneligible.warnings.some((w) => w.code === 'TIER0_INELIGIBLE')).toBe(true);

    const findingLoop = validateDetection(
      makeRule(BASE_REALTIME, 'class_uid=2004 | where severity_id >= 4')
    );
    expect(findingLoop.warnings.some((w) => w.code === 'TIER0_FINDING_LOOP_GUARD')).toBe(true);
  });

  it('validates dataset, alert_cooldown_minutes, risk_score, folder casing, and escaped quotes', () => {
    const riskRule = validateDetection(
      makeRule(
        `${BASE_SCHEDULED}
dataset: risk
alert_cooldown_minutes: 60
risk_score: 80
folder: Automated`,
        '* | where score_24h > 500 | table entity, score_24h'
      )
    );
    expect(riskRule.valid).toBe(true);
    expect(riskRule.warnings).toEqual([]);

    const badRealtimeDataset = validateDetection(
      makeRule(`${BASE_REALTIME}\ndataset: risk`, '* | where score_24h > 500')
    );
    expect(badRealtimeDataset.valid).toBe(false);
    expect(badRealtimeDataset.errors.some((e) => e.code === 'REALTIME_UNSUPPORTED_DATASET')).toBe(true);

    const signalsDataset = validateDetection(
      makeRule(BASE_SCHEDULED, 'dataset=signals | where severity="high"')
    );
    expect(signalsDataset.valid).toBe(false);
    expect(signalsDataset.errors.some((e) => e.code === 'INVALID_DATASET')).toBe(true);

    const badCooldown = validateDetection(
      makeRule(`${BASE_SCHEDULED}\nalert_cooldown_minutes: 20000`, 'class_uid=1007')
    );
    expect(badCooldown.valid).toBe(false);
    expect(badCooldown.errors.some((e) => e.field === 'alert_cooldown_minutes')).toBe(true);

    const escapedQuotes = validateDetection(
      makeRule(BASE_REALTIME, 'class_uid=1007 | where process.cmd_line CONTAINS "\\"encoded\\""')
    );
    expect(escapedQuotes.valid).toBe(true);
  });

  it('masks /.../ regex literals in lockstep across comment stripping, pipe splitting, field extraction, and quote checks', () => {
    // Case 1: alternation pipes inside regex literal must not trigger Tier-1 stateful commands
    const altQuery = 'class_uid=1007 process.cmd_line=/(powershell|head|top|sort)/i';
    expect(classifyDetectionTier(altQuery).tier).toBe('tier0_realtime');
    const altRes = validateDetection(makeRule(BASE_REALTIME, altQuery));
    expect(altRes.valid).toBe(true);
    expect(altRes.errors).toEqual([]);
    expect(altRes.warnings).toEqual([]);
    expect(altRes.tier?.tier).toBe('tier0_realtime');

    // Case 2: single/double quotes inside regex literal must not trigger UNCLOSED_QUOTE
    const quoteRegexQuery = "class_uid=1007 process.cmd_line=/foo'bar/";
    const quoteRes = validateDetection(makeRule(BASE_REALTIME, quoteRegexQuery));
    expect(quoteRes.valid).toBe(true);
    expect(quoteRes.errors).toEqual([]);
    expect(quoteRes.warnings).toEqual([]);

    // Case 3: escaped slashes / URL patterns inside regex literal must NOT be truncated by // comment stripping
    const urlRegexQuery = 'class_uid=4002 http_request.url.url_string=/https?:\\/\\/evil\\.com/';
    expect(stripQueryComments(urlRegexQuery)).toBe(urlRegexQuery);
    const urlRes = validateDetection(makeRule(BASE_REALTIME, urlRegexQuery));
    expect(urlRes.valid).toBe(true);
    expect(urlRes.errors).toEqual([]);
    expect(urlRes.warnings).toEqual([]);

    // Escaped slash immediately before closing slash (/https?:\/\//) and /* inside regex
    const trailingSlashRegex = 'class_uid=4002 http_request.url.url_string=/https?:\\/\\//';
    expect(stripQueryComments(trailingSlashRegex)).toBe(trailingSlashRegex);
    const slashStarRegex = 'class_uid=1007 process.cmd_line=/foo\\/*bar/ // trailing comment';
    expect(stripQueryComments(slashStarRegex).trim()).toBe('class_uid=1007 process.cmd_line=/foo\\/*bar/');

    // Operators (=~, !=, !~, ~, MATCHES), character classes containing `/` and `'`, and `=` inside regex
    const operatorVariants = [
      'class_uid=1007 process.cmd_line=~/powershell|head|top/i',
      'class_uid=1007 process.cmd_line!=/(sort|rare|dedup)/i',
      'class_uid=1007 process.cmd_line!~/(stats|join)/i',
      'class_uid=1007 process.cmd_line~/(head|tail)/i',
      'class_uid=1007 process.cmd_line MATCHES /(powershell|head|sort)/i',
      "class_uid=4002 http_request.url.url_string=/[a-z'/|]+token=[a-f0-9]+/i",
    ];
    for (const q of operatorVariants) {
      const res = validateDetection(makeRule(BASE_REALTIME, q));
      expect(res.valid, `expected valid: ${q}`).toBe(true);
      expect(res.errors, `expected 0 errors: ${q}`).toEqual([]);
      expect(res.warnings, `expected 0 warnings: ${q}`).toEqual([]);
      expect(res.tier?.tier, `expected tier0_realtime: ${q}`).toBe('tier0_realtime');
    }

    // Division expressions are NOT mistaken for regex literals
    const divQuery = 'class_uid=4001 | eval mb = traffic.bytes_out / 1024 / 1024 | where mb > 50';
    expect(maskStringLiterals(divQuery)).toBe(divQuery);
    const divRes = validateDetection(makeRule(BASE_REALTIME, divQuery));
    expect(divRes.valid).toBe(true);
    expect(divRes.warnings).toEqual([]);

    // Real unclosed quote AFTER a valid regex literal is still caught
    const realUnclosed = 'class_uid=1007 process.cmd_line=/foo"bar/ AND process.name="unclosed';
    const realUnclosedRes = validateDetection(makeRule(BASE_REALTIME, realUnclosed));
    expect(realUnclosedRes.valid).toBe(false);
    expect(realUnclosedRes.errors.some((e) => e.code === 'UNCLOSED_QUOTE')).toBe(true);
  });

  it('tracks priorDerived incrementally across pipe stages including aggregation by clauses', () => {
    // Derived field from | eval used in later | stats ... by must produce 0 INVALID_OCSF_FIELD warnings
    const evalThenStats =
      'class_uid=1007 | eval norm_cmd = lower(process.cmd_line) | stats count by norm_cmd, device.hostname';
    expect(extractQueryFields(evalThenStats)).toEqual(['class_uid', 'device.hostname']);
    const evalStatsRes = validateDetection(makeRule(BASE_SCHEDULED, evalThenStats));
    expect(evalStatsRes.valid).toBe(true);
    expect(evalStatsRes.errors).toEqual([]);
    expect(evalStatsRes.warnings).toEqual([]);

    // Derived field from | rename used in later | stats ... by produces 0 warnings
    const renameThenStats =
      'class_uid=1007 | rename process.name as proc_alias | stats count() as hits by proc_alias, device.hostname | where hits > 3';
    const renameRes = validateDetection(makeRule(BASE_SCHEDULED, renameThenStats));
    expect(renameRes.valid).toBe(true);
    expect(renameRes.warnings).toEqual([]);

    // Forward reference: unknown field used BEFORE | eval defines it must still be flagged
    const forwardRef = 'class_uid=1007 bogus_pre=1 | eval bogus_pre = 2';
    const forwardRes = validateDetection(makeRule(BASE_SCHEDULED, forwardRef));
    expect(forwardRes.warnings.some((w) => w.code === 'INVALID_OCSF_FIELD' && w.message.includes('bogus_pre'))).toBe(
      true
    );

    // Same-stage alias shadowing: `| stats count() as bogus_col by bogus_col` still validates input `bogus_col`
    const sameStageShadow = 'class_uid=1007 | stats count() as bogus_col by bogus_col';
    const shadowRes = validateDetection(makeRule(BASE_SCHEDULED, sameStageShadow));
    expect(shadowRes.warnings.some((w) => w.code === 'INVALID_OCSF_FIELD' && w.message.includes('bogus_col'))).toBe(
      true
    );
  });
});

describe('nano/spool semver prerelease (-rc.N / 2.5.0-rc.1) compatibility', () => {
  it('parses and orders -rc.N prereleases per SemVer 2.0.0', () => {
    expect(parseNanoVersion('v2.5.0-rc.1')).toEqual({
      raw: 'v2.5.0-rc.1',
      major: 2,
      minor: 5,
      patch: 0,
      prerelease: ['rc', 1],
      build: undefined,
    });
    expect(parseNanoVersion('not-a-version')).toBeNull();

    expect(compareNanoVersions('2.4.9', '2.5.0-rc.1')).toBe(-1);
    expect(compareNanoVersions('2.5.0-rc.1', '2.5.0-rc.1')).toBe(0);
    expect(compareNanoVersions('2.5.0-rc.1', '2.5.0-rc.2')).toBe(-1);
    expect(compareNanoVersions('2.5.0-rc.2', '2.5.0-rc.10')).toBe(-1);
    expect(compareNanoVersions('2.5.0-rc.10', '2.5.0')).toBe(-1);
    expect(compareNanoVersions('2.5.0', '2.5.0-rc.1')).toBe(1);
  });

  it('checks compatibility against default 2.5.0-rc.1 minimum cleanly', () => {
    expect(isCompatibleNanoVersion('2.5.0-rc.1')).toBe(true);
    expect(isCompatibleNanoVersion('v2.5.0-rc.2')).toBe(true);
    expect(isCompatibleNanoVersion('2.5.0')).toBe(true);
    expect(isCompatibleNanoVersion('2.6.0-rc.1')).toBe(true);
    expect(isCompatibleNanoVersion('2.4.9')).toBe(false);
    expect(isCompatibleNanoVersion('2.5.0-alpha.1')).toBe(false);
    expect(isCompatibleNanoVersion('invalid')).toBe(false);
  });
});
