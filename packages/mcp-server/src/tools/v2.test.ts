import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { handleToolCall, TOOLS } from './index.js';
const catalog = { schema: 'ocsf', fields: [{ name: 'src_endpoint.ip', type: 'ip_address' }] };
beforeEach(() => {
  vi.stubEnv('NANOSIEM_API_URL', 'https://api.invalid');
  vi.stubEnv('NANOSIEM_API_KEY', 'fixture-key');
});
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });
it('get_schema publishes the tenant catalog with canonical nano/spool OCSF 1.10.0 examples', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify(catalog)));
  vi.stubGlobal('fetch', fetcher);
  const result = await handleToolCall('get_schema', {});
  expect(result.isError).toBeUndefined();
  expect(result.content[0].text).toContain('nano/spool');
  expect(result.content[0].text).toContain('nano/etch');
  expect(result.content[0].text).toContain('OCSF 1.10.0');
  expect(result.content[0].text).toContain('Tier-0 Real-Time');
  expect(result.content[0].text).toContain('Tier-1 Scheduled');
  expect(result.content[0].text).toContain('src_endpoint.ip');
  expect(JSON.parse(result.content[1].text)).toEqual(catalog);
  expect(fetcher.mock.calls[0][0]).toMatch(/schema\/fields\?_=/);
});
it('starts a real hint job from saved query metadata and supports polling', async () => {
  const fetcher = vi.fn()
    .mockResolvedValueOnce(new Response(JSON.stringify({ query: 'class_uid=3002', severity: 'high', mitre_tactics: [], mitre_techniques: [] })))
    .mockResolvedValueOnce(new Response(JSON.stringify({ job_id: 'job-fixture', status: 'running' })))
    .mockResolvedValueOnce(new Response(JSON.stringify({ job_id: 'job-fixture', status: 'completed', result: { ignore_when: ['known scanner'] } })));
  vi.stubGlobal('fetch', fetcher);
  const result = await handleToolCall('generate_hints', { detection_id: 'rule-fixture' });
  expect(JSON.parse(result.content[0].text).job_id).toBe('job-fixture');
  expect(fetcher.mock.calls[1][0]).toBe('https://api.invalid/api/melod/detection/hints');
  expect(JSON.parse(fetcher.mock.calls[1][1].body).query).toBe('class_uid=3002');
  expect((await handleToolCall('get_hint_job', { job_id: 'job-fixture' })).isError).toBe(false);
});
it('resolves coverage names to repository IDs', async () => {
  const fetcher = vi.fn()
    .mockResolvedValueOnce(new Response(JSON.stringify({ repositories: [{ id: 'rr_fixture', name: 'OCSF', slug: 'nano-rs/rules' }] })))
    .mockResolvedValueOnce(new Response(JSON.stringify({ coverage_status: 'unknown' })));
  vi.stubGlobal('fetch', fetcher);
  const result = await handleToolCall('get_coverage', { repository: 'OCSF' });
  expect(result.isError).toBeUndefined();
  expect(fetcher.mock.calls[1][0]).toContain('repository_id=rr_fixture');
});
it('does not advertise the unavailable standalone Sigma endpoint', () => {
  expect(TOOLS.some(t => t.name === 'convert_sigma')).toBe(false);
});
it('surfaces partial backtests as errors instead of successful zero matches', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ total_matches: 0, sample_events: [], failed_windows: 3 }))));
  expect((await handleToolCall('test_detection', { query: 'class_uid=3002' })).isError).toBe(true);
});

it('includes server OCSF validation errors in validate_detection', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ valid: false, errors: ['Unknown field'], referenced_fields: [] }))));
  const result = await handleToolCall('validate_detection', { content: `---
title: auth_test
severity: high
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
---
class_uid=3002 | where unknown_field=1` });
  const validation = JSON.parse(result.content[0].text);
  expect(validation.valid).toBe(false);
  expect(validation.serverValidation.errors).toEqual(['Unknown field']);
});

it('validate_detection passes dataset and MITRE metadata and reports Tier-0 classification', async () => {
  const fetcher = vi.fn().mockResolvedValue(
    new Response(
      JSON.stringify({
        valid: true,
        effective_mode: 'real-time',
        creates_materialized_view: false,
        mode_reason: 'Tier-0 real-time',
        realtime_eligible: true,
        referenced_fields: ['class_uid', 'process.cmd_line'],
      })
    )
  );
  vi.stubGlobal('fetch', fetcher);
  const result = await handleToolCall('validate_detection', {
    content: `---
title: ps_tier0
severity: high
mode: staging
detection_mode: real-time
dataset: logs
mitre_tactics: TA0002
mitre_techniques: T1059.001
---
class_uid=1007 | where process.cmd_line CONTAINS "-enc"`,
  });
  const parsed = JSON.parse(result.content[0].text);
  expect(parsed.valid).toBe(true);
  expect(parsed.tier.tier).toBe('tier0_realtime');
  expect(JSON.parse(fetcher.mock.calls[0][1].body)).toMatchObject({
    detection_mode: 'real-time',
    dataset: 'logs',
    mitre_tactics: ['TA0002'],
    mitre_techniques: ['T1059.001'],
  });
});

it('trigger_detection formats nano/spool window_start and window_end cleanly', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          triggered: true,
          rule_id: 'rule_123',
          window_start: '2026-12-03T00:00:00Z',
          window_end: '2026-12-03T00:15:00Z',
        })
      )
    )
  );
  const result = await handleToolCall('trigger_detection', { id: 'rule_123' });
  expect(result.isError).toBeUndefined();
  expect(result.content[0].text).toContain('nano/spool');
  expect(result.content[0].text).toContain('2026-12-03T00:15:00Z');
});
