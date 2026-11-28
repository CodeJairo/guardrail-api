import path from 'node:path';
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { materializeFixture } from '../fake-secrets.js';
import { runAudit, type AuditReport } from '../../src/engine/runner.js';
import { generateJsonReport } from '../../src/reporter/json.js';
import { generateSarifReport, owaspSarifTag } from '../../src/reporter/sarif.js';
import { generateMarkdownReport } from '../../src/reporter/markdown.js';
import { generateHtmlReport } from '../../src/reporter/html.js';
import { printConsoleReport } from '../../src/reporter/console.js';
import { findRuleById, formatOwaspCategory, getDynamicRules, getStaticRules, owaspCategoriesFor } from '../../src/rules/registry.js';
import { OWASP_API_TOP10_2023 } from '../../src/rules/types.js';

// Holds {{FAKE_*}} secret placeholders; see test/fake-secrets.ts
const fixturePath = materializeFixture(path.resolve(__dirname, '../fixtures/extended-static-rules.yaml'));
const repoRoot = path.resolve(__dirname, '../..');

let report: AuditReport;
beforeAll(async () => {
  report = await runAudit({ specPathOrUrl: fixturePath, staticOnly: true });
});

describe('OWASP API Top 10 (2023) categories in reports', () => {
  it('every registered rule declares at least one valid category', () => {
    for (const rule of [...getStaticRules(), ...getDynamicRules()]) {
      expect(rule.owasp.length, rule.id).toBeGreaterThan(0);
      for (const category of rule.owasp) expect(Object.keys(OWASP_API_TOP10_2023)).toContain(category);
    }
    expect(owaspCategoriesFor('ST-999')).toEqual([]);
    expect(formatOwaspCategory('API7:2023')).toBe('API7:2023 Server Side Request Forgery');
    expect(owaspSarifTag('API10:2023')).toBe('owasp-api-2023/API10');
  });

  it('runAudit sets finding.owasp from the registry', () => {
    expect(report.findings.length).toBeGreaterThan(0);
    for (const finding of report.findings) {
      expect(finding.owasp).toEqual([...(findRuleById(finding.ruleId)?.owasp ?? [])]);
    }
    expect(report.findings.find((f) => f.ruleId === 'ST-006')?.owasp).toEqual(['API7:2023']);
  });

  it('JSON: exposes owasp on each finding, also for reports built outside runAudit', () => {
    const parsed = JSON.parse(generateJsonReport(report));
    expect(parsed.findings.find((f: any) => f.ruleId === 'ST-005').owasp).toEqual(['API2:2023']);

    const manual: AuditReport = {
      ...report,
      findings: report.findings.map(({ owasp: _owasp, ...rest }) => rest),
    };
    const manualParsed = JSON.parse(generateJsonReport(manual));
    expect(manualParsed.findings.every((f: any) => Array.isArray(f.owasp) && f.owasp.length > 0)).toBe(true);
  });

  it('SARIF: rule tags, descriptions and result properties carry the categories', () => {
    const sarif = JSON.parse(generateSarifReport(report, { srcRoot: repoRoot }));
    const run = sarif.runs[0];
    const rule = (id: string) => run.tool.driver.rules.find((r: any) => r.id === id);

    expect(rule('ST-004').properties.tags).toEqual(
      expect.arrayContaining(['external/cwe/cwe-319', 'external/cwe/cwe-598', 'owasp-api-2023/API8'])
    );
    expect(rule('ST-002').properties.tags).toEqual(expect.arrayContaining(['owasp-api-2023/API3', 'owasp-api-2023/API4']));
    expect(rule('ST-006').fullDescription.text).toContain('OWASP API Security Top 10 (2023): API7:2023 Server Side Request Forgery');
    expect(rule('ST-005').help.text).toContain('API2:2023 Broken Authentication');

    const result = run.results.find((r: any) => r.ruleId === 'ST-007');
    expect(result.properties.owasp).toEqual(['API8:2023']);
  });

  it('Markdown, HTML and console show the categories', () => {
    expect(generateMarkdownReport(report)).toContain('- **OWASP API Top 10:** API7:2023 Server Side Request Forgery');
    expect(generateHtmlReport(report)).toMatch(/<span class="owasp-badge"[^>]*>OWASP API8:2023<\/span>/);

    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      printConsoleReport(report, false, 'CRITICAL');
      const output = log.mock.calls.map((c) => String(c[0])).join('\n');
      expect(output).toContain('OWASP API2:2023');
    } finally {
      log.mockRestore();
    }
  });
});
