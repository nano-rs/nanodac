/**
 * nanodac init command
 *
 * Initializes a new nanodac project with config file and detections directory
 */

import { writeFile, mkdir } from 'fs/promises';
import { existsSync } from 'fs';
import { join } from 'path';
import chalk from 'chalk';
import { DEFAULT_CONFIG } from '../config.js';

interface InitOptions {
  directory?: string;
}

const EXAMPLE_DETECTION = `---
title: example_detection
description: Example OCSF 1.10.0 detection rule for nano/spool - customize or delete this file
author: your-name
severity: medium
mode: staging
detection_mode: scheduled
schedule: "*/5 * * * *"
lookback: 15m
alert_mode: grouped
mitre_tactics: TA0006
mitre_techniques: T1110
tags:
  - example
  - ocsf
ai_triage_hints:
  ignore_when:
    - "User is a known service account"
  suspicious_when:
    - "Login failures come from an unusual external IP"
  context: "This is an example OCSF 1.10.0 detection. Customize the query and hints for your environment."
---
class_uid=3002
  | where status_id=2
  | stats count() as attempts,
          values(user.name) as targeted_users,
          min(time) as first_seen,
          max(time) as last_seen
    by src_endpoint.ip
  | where attempts > 10
`;

export async function initCommand(options: InitOptions): Promise<void> {
  const targetDir = options.directory || '.';
  const configPath = join(targetDir, 'nanodac.config.yaml');
  const detectionsDir = join(targetDir, 'detections');
  const examplePath = join(detectionsDir, 'example_detection.yaml');

  console.log(chalk.bold('\nInitializing nanodac project...\n'));

  // Check if config already exists
  if (existsSync(configPath)) {
    console.log(
      chalk.yellow(`  Config file already exists: ${configPath}`)
    );
  } else {
    await writeFile(configPath, DEFAULT_CONFIG, 'utf-8');
    console.log(chalk.green(`  Created config file: ${configPath}`));
  }

  // Create detections directory
  if (existsSync(detectionsDir)) {
    console.log(
      chalk.yellow(`  Detections directory already exists: ${detectionsDir}`)
    );
  } else {
    await mkdir(detectionsDir, { recursive: true });
    console.log(chalk.green(`  Created detections directory: ${detectionsDir}`));

    // Create example detection
    await writeFile(examplePath, EXAMPLE_DETECTION, 'utf-8');
    console.log(chalk.green(`  Created example detection: ${examplePath}`));
  }

  console.log(chalk.bold('\nNext steps:\n'));
  console.log('  1. Edit nanodac.config.yaml with your nano/spool API URL');
  console.log('  2. Set your API key: export NANOSIEM_API_KEY=your-key');
  console.log('  3. Create detection files in the detections/ directory');
  console.log('  4. Run: nanodac validate');
  console.log('  5. Run: nanodac sync --dry-run');
  console.log('');
}
