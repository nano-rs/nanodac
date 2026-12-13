/**
 * nanodac validate command
 *
 * Validates detection files against OCSF 1.10.0 and nano/spool schema rules
 */

import { readFile } from 'fs/promises';
import fg from 'fast-glob';
import chalk from 'chalk';
import {
  parseDetectionFile,
  validateDetection,
  NanosiemClient,
} from '@nano-rs/dac-core';
import { loadConfig, getApiKey } from '../config.js';

interface ValidateOptions {
  strict?: boolean;
  online?: boolean;
}

export async function validateCommand(
  files: string[],
  options: ValidateOptions
): Promise<void> {
  // Load config to get detections directory
  const config = await loadConfig();
  const detectionsDir = config?.detectionsDir || './detections';

  // Optional online server-side validation client
  let client: NanosiemClient | undefined;
  if (options.online) {
    const apiUrl = process.env.NANOSIEM_API_URL || config?.apiUrl;
    if (!apiUrl) {
      console.error(
        chalk.red(
          '--online requires nanodac.config.yaml apiUrl or NANOSIEM_API_URL'
        )
      );
      process.exit(1);
    }
    const apiKey = getApiKey();
    client = new NanosiemClient({
      apiUrl,
      searchUrl: process.env.NANOSIEM_SEARCH_URL || config?.searchUrl,
      apiKey,
    });
  }

  // Determine files to validate
  let filePaths: string[];
  if (files.length > 0) {
    filePaths = files;
  } else {
    // Find all detection files
    const patterns = [`${detectionsDir}/**/*.yaml`, `${detectionsDir}/**/*.yml`];
    filePaths = await fg.glob(patterns);
  }

  if (filePaths.length === 0) {
    console.log(chalk.yellow('No detection files found'));
    return;
  }

  console.log(
    chalk.bold(
      `\nValidating ${filePaths.length} detection file(s)${options.online ? ' (local + nano/spool server)' : ''}...\n`
    )
  );

  let totalErrors = 0;
  let totalWarnings = 0;
  let validCount = 0;

  for (const filePath of filePaths) {
    const content = await readFile(filePath, 'utf-8');
    const parseResult = parseDetectionFile(content, filePath);

    if (!parseResult.success) {
      totalErrors += parseResult.errors.length;
      console.log(chalk.red(`${filePath}:`));
      for (const error of parseResult.errors) {
        const location = error.line ? `:${error.line}` : '';
        console.log(chalk.red(`  ERROR: ${error.message}${location}`));
      }
      console.log('');
      continue;
    }

    const detection = parseResult.detection!;
    const validation = validateDetection(detection);
    const fileErrors = [...validation.errors];
    const fileWarnings = [...validation.warnings];

    if (client && validation.valid) {
      const tactics = Array.isArray(detection.metadata.mitre_tactics)
        ? detection.metadata.mitre_tactics
        : detection.metadata.mitre_tactics
          ? [detection.metadata.mitre_tactics]
          : undefined;
      const techniques = Array.isArray(detection.metadata.mitre_techniques)
        ? detection.metadata.mitre_techniques
        : detection.metadata.mitre_techniques
          ? [detection.metadata.mitre_techniques]
          : undefined;

      const server = await client.validateQuery(
        detection.query,
        detection.metadata.detection_mode,
        {
          dataset: detection.metadata.dataset,
          mitreTactics: tactics,
          mitreTechniques: techniques,
        }
      );

      if (!server.success) {
        fileErrors.push({
          field: 'server',
          message: server.error?.message || 'Server validation request failed',
          code: server.error?.code || 'SERVER_ERROR',
        });
      } else if (server.data) {
        for (const err of server.data.errors ?? []) {
          fileErrors.push({
            field: 'query',
            message: err,
            code: 'SERVER_VALIDATION',
          });
        }
        if (server.data.warning) {
          fileWarnings.push({
            field: 'query',
            message: server.data.warning,
            code: 'SERVER_WARNING',
          });
        }
      }
    }

    if (fileErrors.length > 0 || fileWarnings.length > 0) {
      console.log(chalk.white(`${filePath}:`));

      for (const error of fileErrors) {
        totalErrors++;
        console.log(
          chalk.red(`  ERROR [${error.code}] ${error.field}: ${error.message}`)
        );
      }

      for (const warning of fileWarnings) {
        totalWarnings++;
        console.log(
          chalk.yellow(`  WARN [${warning.code}] ${warning.field}: ${warning.message}`)
        );
      }

      console.log('');
    }

    if (fileErrors.length === 0) {
      validCount++;
    }
  }

  // Summary
  console.log(chalk.bold('Summary:'));
  console.log(`  Total files: ${filePaths.length}`);
  console.log(chalk.green(`  Valid: ${validCount}`));

  if (totalErrors > 0) {
    console.log(chalk.red(`  Errors: ${totalErrors}`));
  }

  if (totalWarnings > 0) {
    console.log(chalk.yellow(`  Warnings: ${totalWarnings}`));
  }

  console.log('');

  // Exit code
  if (totalErrors > 0) {
    console.log(chalk.red('Validation failed'));
    process.exit(1);
  } else if (totalWarnings > 0 && options.strict) {
    console.log(
      chalk.yellow('Validation passed with warnings (--strict mode: treating as failure)')
    );
    process.exit(1);
  } else if (totalWarnings > 0) {
    console.log(chalk.yellow('Validation passed with warnings'));
  } else {
    console.log(chalk.green('All detections valid'));
  }
}
