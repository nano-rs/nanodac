import { describe, expect, it } from 'vitest';
import { parseDetectionFile } from '../parser/index.js';
import {
  classifyDetectionTier,
  compareNanoVersions,
  getOcsfClassName,
  isCompatibleNanoVersion,
  isKnownOcsfClassUid,
  isKnownOcsfField,
  lookupOcsfField,
  NANO_SPOOL_MIN_VERSION,
  OCSF_SCHEMA_VERSION,
  parseNanoVersion,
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
