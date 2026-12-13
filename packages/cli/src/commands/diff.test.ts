import { describe, expect, it } from 'vitest';
import { parseDetectionFile, type DetectionRule } from '@nano-rs/dac-core';
import { getChanges } from './diff.js';
import type { NanodacConfig } from '../config.js';

describe('nanodac diff — sourceProvenance consistency with sync', () => {
  const config: NanodacConfig = {
    apiUrl: 'https://api.invalid',
    detectionsDir: '/repo/detections',
    baseDir: '/repo',
    repoUrl: 'https://github.com/acme/detections',
  };

  const parsed = parseDetectionFile(
    `---
title: ocsf_diff_provenance
description: Test source_path diffing
severity: high
mode: staging
detection_mode: real-time
mitre_tactics: TA0002
mitre_techniques: T1059
---
class_uid=1007 | where process.name="powershell.exe"`,
    '/repo/detections/endpoint/ocsf_diff_provenance.yaml'
  );

  if (!parsed.success || !parsed.detection) {
    throw new Error('Failed to parse fixture');
  }
  const local = parsed.detection;

  const baseRemote: DetectionRule = {
    id: 'rule_diff_1',
    name: 'ocsf_diff_provenance',
    description: 'Test source_path diffing',
    query: 'class_uid=1007 | where process.name="powershell.exe"',
    severity: 'high',
    mode: 'staging',
    detection_mode: 'real-time',
    schedule_cron: null as unknown as string,
    lookback_minutes: 15,
    dataset: 'logs',
    alert_cooldown_minutes: 0,
    risk_score: null,
    risk_entity_field: null,
    mitre_tactics: ['TA0002'],
    mitre_techniques: ['T1059'],
    tags: [],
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
    source_path: 'detections/endpoint/ocsf_diff_provenance.yaml',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    match_count: 0,
  };

  it('reports zero changes when remote source_path matches repo-relative path', () => {
    expect(getChanges(local, baseRemote, config)).toEqual([]);
  });

  it('detects missing or stale source_path consistently with nanodac sync', () => {
    const missingProvenance = { ...baseRemote, source_path: null as unknown as string };
    expect(getChanges(local, missingProvenance, config)).toEqual([
      'source_path: none -> detections/endpoint/ocsf_diff_provenance.yaml',
    ]);

    const staleProvenance = { ...baseRemote, source_path: 'detections/old/rule.yaml' };
    expect(getChanges(local, staleProvenance, config)).toEqual([
      'source_path: detections/old/rule.yaml -> detections/endpoint/ocsf_diff_provenance.yaml',
    ]);
  });
});
