import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseDetectionFile } from '../parser/index.js';
import { validateDetection } from '../validator/index.js';
import {
  NanosiemClient,
  detectionRuleToDetection,
  detectionToApiPayload,
  diffDetectionRule,
} from './index.js';
import fixture from '../fixtures/v2.json';
import { bucketEventsByLookback, getDominantEntity, getFieldValue } from '../grouping/index.js';
import type { DetectionRule } from '../schema/types.js';

const client = () => new NanosiemClient({ apiUrl: 'https://api.invalid/', searchUrl: 'https://search.invalid/', apiKey: 'fixture-key' });
afterEach(() => vi.unstubAllGlobals());
describe('nano v2 OCSF contract', () => {
  it('accepts canonical dotted required fields without format warnings', () => {
    const parsed = parseDetectionFile(`---
title: auth_test
severity: high
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
requires:
  fields: [src_endpoint.ip, user.name, process.cmd_line]
---
class_uid=3002 | stats count() by src_endpoint.ip`, 'test.yaml');
    const validation = validateDetection(parsed.detection!);
    expect(validation.valid).toBe(true);
    expect(validation.warnings.filter(w => w.field === 'requires.fields')).toEqual([]);
  });
  it('uses the v2 search service and preserves its result contract', async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify(fixture.search)));
    vi.stubGlobal('fetch', fetcher);
    const result = await client().search('class_uid=3002 | table time, src_endpoint.ip', { start: '2026-10-17T00:00:00Z', end: '2026-10-17T01:00:00Z' }, { limit: 1 });
    expect(result.data).toEqual(fixture.search);
    const [url, init] = fetcher.mock.calls[0];
    expect(url).toBe('https://search.invalid/api/search');
    expect(init.headers['X-API-Key']).toBe('fixture-key');
    expect(JSON.parse(init.body)).toMatchObject({ dataset: 'logs', skip_histogram: true, skip_field_stats: true, limit: 1 });
  });
  it('rejects a non-OCSF deployment without inventing a schema version field', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ ...fixture.schema, schema: 'udm' }))));
    expect((await client().getSchema()).error?.code).toBe('UNSUPPORTED_SCHEMA');
  });
  it('sends an exact backtest range and the authored schedule/lookback', async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response('{}'));
    vi.stubGlobal('fetch', fetcher);
    const timeRange = { start: '2026-10-17T00:00:00Z', end: '2026-10-17T01:00:00Z' };
    await client().testQuery('class_uid=3002', 7, { timeRange, scheduleCron: '*/10 * * * *', lookbackMinutes: 30 });
    expect(JSON.parse(fetcher.mock.calls[0][1].body)).toEqual({ query: 'class_uid=3002', days: 7, time_range: timeRange, schedule_cron: '*/10 * * * *', lookback_minutes: 30, dataset: 'logs' });
  });
  it('groups nested OCSF rows by millisecond time and canonical entity paths', () => {
    const rows = fixture.search.results;
    const buckets = bucketEventsByLookback(rows, 15);
    expect(buckets).toHaveLength(1);
    expect(buckets[0].window_start).toBe(new Date(Math.floor(rows[0].time / 900000) * 900000).toISOString());
    expect(getDominantEntity(rows)).toEqual({ field: 'src_endpoint.ip', value: '192.0.2.1', others_count: 0 });
    expect(getFieldValue({ file: { hashes: [{ value: 'abc' }, { value: 'def' }] } }, 'file.hashes.value')).toEqual(['abc', 'def']);
    expect(getDominantEntity([{ 'src_endpoint.ip': '192.0.2.2' }])?.value).toBe('192.0.2.2');
    expect(getDominantEntity([{ file: { hashes: [{ value: 'abc' }, { value: 'def' }] } }])).toEqual({ field: 'file.hashes.value', value: 'abc', others_count: 1 });
    expect(bucketEventsByLookback([{ event_time_ms: 1792231200000, src_endpoint: { ip: '198.51.100.1' } }], 15)).toHaveLength(1);
  });

  it('forwards dataset and MITRE options to nano/spool /api/rules/validate and resets circuit breakers', async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            valid: true,
            effective_mode: 'real-time',
            creates_materialized_view: false,
            mode_reason: 'Tier-0 real-time',
            realtime_eligible: true,
            prevalence_pushdown_safe: true,
            referenced_fields: ['class_uid', 'process.name'],
          })
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            rule_id: 'rule_123',
            cleared_in_process: true,
            previous_state: 'soft_paused',
            postgres_reset: true,
          })
        )
      );
    vi.stubGlobal('fetch', fetcher);

    const val = await client().validateQuery('class_uid=1007 | where process.name="cmd.exe"', 'real-time', {
      dataset: 'logs',
      mitreTactics: ['TA0002'],
      mitreTechniques: ['T1059'],
    });
    expect(val.success).toBe(true);
    expect(val.data?.realtime_eligible).toBe(true);
    expect(JSON.parse(fetcher.mock.calls[0][1].body)).toEqual({
      query: 'class_uid=1007 | where process.name="cmd.exe"',
      detection_mode: 'real-time',
      dataset: 'logs',
      mitre_tactics: ['TA0002'],
      mitre_techniques: ['T1059'],
    });

    const reset = await client().resetCircuitBreaker('rule_123');
    expect(reset.success).toBe(true);
    expect(fetcher.mock.calls[1][0]).toBe('https://api.invalid/api/detections/rule_123/circuit-breaker/reset');
    expect(reset.data?.previous_state).toBe('soft_paused');
  });

  it('normalizes nano/spool null defaults when diffing local vs remote rules', () => {
    const remote: DetectionRule = {
      id: 'rule_abc',
      name: 'ocsf_powershell',
      description: 'Detects encoded PowerShell',
      query: 'class_uid=1007 | where process.cmd_line CONTAINS "-enc"',
      severity: 'high',
      mode: 'staging',
      detection_mode: 'real-time',
      schedule_cron: null as unknown as string,
      lookback_minutes: 15,
      dataset: null,
      alert_cooldown_minutes: null,
      risk_score: null,
      risk_entity_field: null,
      mitre_tactics: ['TA0002'],
      mitre_techniques: ['T1059.001'],
      tags: ['endpoint'],
      reference_url: null as unknown as string,
      author: null as unknown as string,
      realtime_enabled: false,
      ai_triage_hints: { ignore_when: [], suspicious_when: [], context: null as unknown as string },
      alert_mode: 'grouped',
      folder: null as unknown as string,
      case_visibility: 'public',
      case_group_ids: [],
      auto_tuning_enabled: true,
      auto_tuning_min_confidence: 0.8,
      auto_tuning_critical: false,
      playbook_selector_mode: 'none',
      playbook_id: null,
      source_path: null as unknown as string,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
      match_count: 0,
    };

    const parsed = parseDetectionFile(`---
title: ocsf_powershell
description: Detects encoded PowerShell
severity: high
mode: staging
detection_mode: real-time
mitre_tactics: TA0002
mitre_techniques: T1059.001
tags:
  - endpoint
---
class_uid=1007 | where process.cmd_line CONTAINS "-enc"`, 'detections/ocsf_powershell.yaml');

    expect(diffDetectionRule(detectionToApiPayload(parsed.detection!), remote)).toEqual([]);

    // Round-trip conversion also produces zero diffs
    const roundTripped = detectionRuleToDetection(remote, 'detections/ocsf_powershell.yaml');
    expect(diffDetectionRule(detectionToApiPayload(roundTripped), remote)).toEqual([]);

    // Real changes are reported cleanly
    const modifiedPayload = { ...detectionToApiPayload(parsed.detection!), dataset: 'risk' as const, alert_cooldown_minutes: 30 };
    expect(diffDetectionRule(modifiedPayload, remote)).toEqual([
      'dataset: logs -> risk',
      'alert_cooldown_minutes: 0 -> 30',
    ]);
  });

  it('detects when optional fields with non-default remote values are removed locally', () => {
    const remoteWithOptionalFields: DetectionRule = {
      id: 'rule_opt',
      name: 'ocsf_optional_removal',
      description: 'Test removal of optional fields',
      query: 'class_uid=1007 | where process.name="cmd.exe"',
      severity: 'high',
      mode: 'staging',
      detection_mode: 'scheduled',
      schedule_cron: '*/5 * * * *',
      lookback_minutes: 60,
      dataset: 'logs',
      alert_cooldown_minutes: 0,
      risk_score: 85,
      risk_entity_field: 'device.hostname',
      mitre_tactics: ['TA0002'],
      mitre_techniques: ['T1059'],
      tags: [],
      reference_url: null as unknown as string,
      author: 'alice@example.com',
      realtime_enabled: false,
      ai_triage_hints: { ignore_when: [], suspicious_when: [], context: null as unknown as string },
      alert_mode: 'grouped',
      folder: null as unknown as string,
      case_visibility: 'public',
      case_group_ids: ['soc-tier2'],
      auto_tuning_enabled: false,
      auto_tuning_min_confidence: 0.95,
      auto_tuning_critical: true,
      playbook_selector_mode: 'none',
      playbook_id: null,
      source_path: null as unknown as string,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
      match_count: 0,
    };

    const strippedLocal = parseDetectionFile(`---
title: ocsf_optional_removal
description: Test removal of optional fields
severity: high
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
mitre_tactics: TA0002
mitre_techniques: T1059
---
class_uid=1007 | where process.name="cmd.exe"`, 'detections/ocsf_optional_removal.yaml');

    const changes = diffDetectionRule(
      detectionToApiPayload(strippedLocal.detection!),
      remoteWithOptionalFields
    );

    expect(changes).toEqual([
      'lookback_minutes: 60 -> default',
      'risk_score: 85 -> auto',
      'risk_entity_field: device.hostname -> auto',
      'author: alice@example.com -> none',
      'case_group_ids changed',
      'auto_tuning_enabled: false -> true',
      'auto_tuning_min_confidence: 0.95 -> 0.8',
      'auto_tuning_critical: true -> false',
    ]);
  });
});
