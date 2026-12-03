/**
 * nanodac diff command
 *
 * Shows differences between local and remote detections
 */

import { readFile } from 'fs/promises';
import fg from 'fast-glob';
import chalk from 'chalk';
import {
  parseDetectionFile,
  validateDetection,
  NanosiemClient,
  detectionToApiPayload,
  diffDetectionRule,
  type Detection,
  type DetectionRule,
} from '@nano-rs/dac-core';
import {
  requireConfig,
  getApiKey,
  sourceProvenance,
  type NanodacConfig,
} from '../config.js';

interface DiffOptions {
  verbose?: boolean;
}

export async function diffCommand(options: DiffOptions): Promise<void> {
  const config = await requireConfig();
  const apiKey = getApiKey();

  const client = new NanosiemClient({
    apiUrl: config.apiUrl,
    searchUrl: config.searchUrl,
    apiKey,
  });

  console.log(chalk.bold('\nComparing local and remote detections...\n'));

  // Load local detections
  const detectionsDir = config.detectionsDir;
  const patterns = [`${detectionsDir}/**/*.yaml`, `${detectionsDir}/**/*.yml`];
  const filePaths = await fg.glob(patterns);

  const localDetections = new Map<string, Detection>();
  for (const filePath of filePaths) {
    const content = await readFile(filePath, 'utf-8');
    const parseResult = parseDetectionFile(content, filePath);
    if (parseResult.success) {
      const validation = validateDetection(parseResult.detection!);
      if (validation.valid) {
        const detection = parseResult.detection!;
        localDetections.set(detection.metadata.title, detection);
      }
    }
  }

  // Fetch remote detections
  const remoteResult = await client.listDetections();
  if (!remoteResult.success) {
    console.error(
      chalk.red(`Failed to fetch remote detections: ${remoteResult.error?.message}`)
    );
    process.exit(1);
  }

  const remoteDetections = new Map<string, DetectionRule>();
  for (const rule of remoteResult.data!) {
    remoteDetections.set(rule.name, rule);
  }

  console.log(`Local: ${localDetections.size} detection(s)`);
  console.log(`Remote: ${remoteDetections.size} detection(s)\n`);

  let hasChanges = false;

  // Only in local (will be created)
  const localOnly: string[] = [];
  for (const name of localDetections.keys()) {
    if (!remoteDetections.has(name)) {
      localOnly.push(name);
    }
  }

  if (localOnly.length > 0) {
    hasChanges = true;
    console.log(chalk.green(`New (local only): ${localOnly.length}`));
    for (const name of localOnly) {
      console.log(chalk.green(`  + ${name}`));
    }
    console.log('');
  }

  // Only in remote (will be deleted if orphan deletion enabled)
  const remoteOnly: string[] = [];
  for (const name of remoteDetections.keys()) {
    if (!localDetections.has(name)) {
      remoteOnly.push(name);
    }
  }

  if (remoteOnly.length > 0) {
    hasChanges = true;
    console.log(chalk.red(`Remote only (orphaned): ${remoteOnly.length}`));
    for (const name of remoteOnly) {
      console.log(chalk.red(`  - ${name}`));
    }
    console.log('');
  }

  // Modified
  const modified: Array<{ name: string; changes: string[] }> = [];
  for (const [name, local] of localDetections) {
    const remote = remoteDetections.get(name);
    if (remote) {
      const changes = getChanges(local, remote, config);
      if (changes.length > 0) {
        modified.push({ name, changes });
      }
    }
  }

  if (modified.length > 0) {
    hasChanges = true;
    console.log(chalk.yellow(`Modified: ${modified.length}`));
    for (const item of modified) {
      console.log(chalk.yellow(`  ~ ${item.name}`));
      if (options.verbose) {
        for (const change of item.changes) {
          console.log(chalk.gray(`      ${change}`));
        }
      }
    }
    console.log('');
  }

  // Summary
  const unchanged =
    localDetections.size - localOnly.length - modified.length;
  if (unchanged > 0) {
    console.log(chalk.gray(`Unchanged: ${unchanged}`));
    console.log('');
  }

  if (!hasChanges) {
    console.log(chalk.green('No differences found\n'));
  }
}

export function getChanges(
  local: Detection,
  remote: DetectionRule,
  config: NanodacConfig
): string[] {
  return diffDetectionRule(
    detectionToApiPayload(local, sourceProvenance(config, local)),
    remote
  );
}
