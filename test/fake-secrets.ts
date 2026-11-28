import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Secret-shaped test values for ST-007 (Secrets in Spec Examples).
 *
 * They are fake, but they must look exactly like real credentials for the rule to detect
 * them, so secret scanners (GitHub push protection, and those of anyone who forks the repo
 * or installs dependencies) would flag them as leaked keys. To avoid committing any
 * credential-looking literal, each value is assembled at runtime from harmless parts.
 */
const join = (...parts: string[]): string => parts.join('');

export const FAKE_SECRETS = {
  STRIPE_LIVE: join('sk_', 'live_', 'dUStPKR0CsTy4Qwb8DwkNhFd'),
  STRIPE_TEST: join('sk_', 'test_', 'dUStPKR0CsTy4Qwb8DwkNhFd'),
  /** Placeholder-looking value: must NOT be reported. */
  STRIPE_LIVE_PLACEHOLDER: join('sk_', 'live_', 'x'.repeat(24)),
  AWS_KEY_ID: join('AK', 'IA', '3XTPLPFT75V2SEH6'),
  GITHUB_PAT_CLASSIC: join('gh', 'p_', 'AkWvj7FAc9QeWJKY40uvSwMFLZDe1f8rESQe'),
  GITHUB_PAT_FINE: join('github', '_pat_', '11ABCDEFG0123456789_abcdefghijKLMNOPQRSTuv'),
  SLACK_BOT: join('xo', 'xb-', '34236671276-8426846563212-joQoaF1LlqsajAIxNKu8iS2G'),
  PEM_BEGIN: join('-----BEGIN RSA ', 'PRIVATE KEY-----'),
  PEM_END: join('-----END RSA ', 'PRIVATE KEY-----'),
} as const;

type FakeSecretName = keyof typeof FAKE_SECRETS;

const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardrail-fixtures-'));

/**
 * Copies a fixture template to a temporary directory, replacing `{{FAKE_<NAME>}}`
 * placeholders with the values above. Placeholders are single-line, so line numbers
 * (checked by the source-location tests) are preserved. Returns the new path.
 */
export function materializeFixture(templatePath: string): string {
  const content = fs.readFileSync(templatePath, 'utf8').replace(/\{\{FAKE_([A-Z_]+)\}\}/g, (_, name: string) => {
    if (!(name in FAKE_SECRETS)) throw new Error(`Unknown fake secret placeholder: ${name}`);
    return FAKE_SECRETS[name as FakeSecretName];
  });
  const target = path.join(outputDir, path.basename(templatePath));
  fs.writeFileSync(target, content);
  return target;
}
