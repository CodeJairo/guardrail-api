import { describe, it, expect } from 'vitest';
import { fingerprintFinding } from '../../src/engine/fingerprint.js';
import type { Finding } from '../../src/rules/types.js';

const base: Finding = {
  ruleId: 'DY-001',
  title: 'Authentication Bypass / Unprotected Secured Endpoint',
  severity: 'CRITICAL',
  category: 'dynamic',
  path: '/pets',
  method: 'GET',
  message: 'returned HTTP 200',
  remediation: 'fix it',
};

describe('fingerprintFinding', () => {
  it('ignores volatile fields such as message and status codes', () => {
    const other = { ...base, message: 'returned HTTP 201', details: { statusCode: 201 } };
    expect(fingerprintFinding(other)).toBe(fingerprintFinding(base));
  });

  it('distinguishes path, method and parameter', () => {
    expect(fingerprintFinding({ ...base, path: '/users' })).not.toBe(fingerprintFinding(base));
    expect(fingerprintFinding({ ...base, method: 'post' })).not.toBe(fingerprintFinding(base));
    expect(fingerprintFinding({ ...base, details: { parameter: 'id' } })).not.toBe(
      fingerprintFinding(base)
    );
  });

  it('is case-insensitive on method', () => {
    expect(fingerprintFinding({ ...base, method: 'get' })).toBe(fingerprintFinding(base));
  });
});
