// Read-only live smoke against nano/spool (OCSF 1.10.0, v2.5.0-rc.1+).
// Never logs keys, event rows, server error bodies or URLs.
// Build @nano-rs/dac-core first.
import { readFile } from 'node:fs/promises';
import { NanosiemClient, detectionRuleToDetection, validateDetection } from '../packages/core/dist/index.js';

let apiKey = process.env.NANOSIEM_API_KEY || process.env.NANO_API_KEY;
if (!apiKey && process.env.NANODAC_SMOKE_KEY_FILE) {
  const raw = await readFile(process.env.NANODAC_SMOKE_KEY_FILE, 'utf8');
  try {
    apiKey = JSON.parse(raw).secret;
  } catch {
    apiKey = raw.trim();
  }
}
if (!apiKey) throw new Error('Set NANOSIEM_API_KEY or NANODAC_SMOKE_KEY_FILE');

const client = new NanosiemClient({
  apiUrl: process.env.NANOSIEM_API_URL || 'http://127.0.0.1:3000',
  searchUrl: process.env.NANOSIEM_SEARCH_URL || 'http://127.0.0.1:3002',
  apiKey,
  timeout: 45000,
});

let failed = false;

const health = await client.healthCheck();
console.log(`health: ${health.success ? 'PASS' : health.error?.code || 'FAIL'}`);
if (!health.success) failed = true;

const schema = await client.getSchema();
console.log(`schema: ${schema.success ? `PASS (${schema.data.fields.length} OCSF fields)` : schema.error?.code || 'FAIL'}`);
if (schema.success) {
  const names = new Set(schema.data.fields.map(f => f.name));
  for (const name of [
    'time',
    'class_uid',
    'category_uid',
    'activity_id',
    'severity_id',
    'metadata.log_source',
    'src_endpoint.ip',
    'actor.user.name',
    'user.name',
    'process.cmd_line',
    'http_request.url.hostname',
  ]) {
    if (!names.has(name)) {
      console.log(`missing canonical OCSF 1.10.0 field: ${name}`);
      failed = true;
    }
  }
} else {
  failed = true;
}

const rules = await client.listDetections();
console.log(`rules: ${rules.success ? `PASS (${rules.data.length} rules)` : rules.error?.code || 'FAIL'}`);
if (rules.success) {
  let ruleValidationErrors = 0;
  for (const rule of rules.data) {
    const det = detectionRuleToDetection(rule, `${rule.name}.yaml`);
    const v = validateDetection(det);
    if (!v.valid) {
      ruleValidationErrors++;
      console.log(`local validation failed for live rule ${rule.name}: ${v.errors.map(e => e.code).join(', ')}`);
    }
  }
  console.log(`live-rules-local-validate: ${ruleValidationErrors === 0 ? 'PASS' : `FAIL (${ruleValidationErrors})`}`);
  if (ruleValidationErrors > 0) failed = true;
} else {
  failed = true;
}

const valTier0 = await client.validateQuery('class_uid=1007 | where process.name="powershell.exe"', 'real-time');
const tier0Ok = valTier0.success && valTier0.data?.valid === true && valTier0.data?.effective_mode === 'real-time' && valTier0.data?.creates_materialized_view === false;
console.log(`validate-tier0: ${tier0Ok ? 'PASS' : valTier0.error?.code || 'UNEXPECTED_SHAPE'}`);
if (!tier0Ok) failed = true;

const valTier1 = await client.validateQuery('class_uid=3002 | where status_id=2 | stats count() by actor.user.name, src_endpoint.ip | where count > 5', 'scheduled');
const tier1Ok = valTier1.success && valTier1.data?.valid === true && valTier1.data?.effective_mode === 'scheduled';
console.log(`validate-tier1: ${tier1Ok ? 'PASS' : valTier1.error?.code || 'UNEXPECTED_SHAPE'}`);
if (!tier1Ok) failed = true;

const end = new Date();
const search = await client.search(
  '* | head 1',
  { start: new Date(end.getTime() - 300000).toISOString(), end: end.toISOString() },
  { limit: 1 }
);
const searchOk =
  search.success &&
  Array.isArray(search.data.results) &&
  typeof search.data.total_count === 'number' &&
  typeof search.data.execution_time_ms === 'number' &&
  Array.isArray(search.data.fields);
console.log(`search: ${searchOk ? 'PASS' : search.error?.code || 'INVALID_SHAPE'}`);
if (!searchOk) failed = true;

process.exitCode = failed ? 1 : 0;
