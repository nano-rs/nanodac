/**
 * @nano-rs/dac-core - Core library for nano/spool detection-as-code (OCSF 1.10.0)
 *
 * This package provides:
 * - Type definitions and OCSF 1.10.0 schema graph for detection files and API payloads
 * - YAML frontmatter parser for detection files
 * - Validation logic for detection schemas, OCSF 1.10.0 fields, and Tier-0/Tier-1 eligibility
 * - API client for nano/spool
 */

// Schema types
export * from './schema/index.js';

// Parser
export * from './parser/index.js';

// Validator
export * from './validator/index.js';

// API client
export * from './client/index.js';

// Grouping logic (alert_mode=grouped bucketing)
export * from './grouping/index.js';
