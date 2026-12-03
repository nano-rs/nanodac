import { describe, expect, it } from 'vitest';
import { PROMPTS, handlePrompt } from './index.js';

describe('MCP prompts for nano/spool + OCSF 1.10.0', () => {
  it('documents nano/spool, OCSF 1.10.0, and Tier-0 vs Tier-1 guidance in generate_detection', () => {
    const prompt = handlePrompt('generate_detection', {
      threat_description: 'Suspicious PowerShell download cradle',
      severity: 'high',
    });
    const text = prompt.messages[0].content.text;

    expect(text).toContain('nano/spool');
    expect(text).toContain('nano/etch');
    expect(text).toContain('OCSF 1.10.0');
    expect(text).toContain('v2.5.0-rc.1');
    expect(text).toContain('Tier-0 Real-Time');
    expect(text).toContain('Tier-1 Scheduled');
    expect(text).toContain('class_uid=1007');
    expect(text).toContain('process.cmd_line');
    expect(text).toContain('actor.user.name');
    expect(text).toContain('http_request.url.hostname');
    expect(text).not.toContain('NanoSIEM');
  });

  it('uses nano/spool + OCSF 1.10.0 copy across all prompt handlers', () => {
    for (const def of PROMPTS) {
      const result = handlePrompt(def.name, {
        threat_description: 'SSH brute force',
        detection_content: '---\ntitle: test\n---\nclass_uid=3002',
      });
      const text = result.messages[0].content.text;
      expect(text, `prompt ${def.name} should reference nano/spool`).toContain('nano/spool');
      expect(text, `prompt ${def.name} should reference OCSF 1.10.0`).toContain('OCSF 1.10.0');
      expect(text, `prompt ${def.name} should not use legacy NanoSIEM copy`).not.toContain('NanoSIEM');
    }
  });

  it('throws for unknown prompt names', () => {
    expect(() => handlePrompt('nonexistent_prompt', {})).toThrow(/Unknown prompt/);
  });
});
