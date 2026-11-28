import fs from 'node:fs';
import path from 'node:path';
import { LineCounter, isMap, isScalar, isSeq, parseDocument } from 'yaml';
import type { Node, YAMLMap } from 'yaml';
import type { Finding, SourceLocation } from '../rules/types.js';

/**
 * Maps findings to positions (1-based line/column) inside the original spec
 * text. JSON is valid YAML, so a single YAML CST parser handles both formats.
 *
 * A finding whose `details.specPointer` holds a JSON Pointer into the raw spec
 * (e.g. `/servers/0`, `/components/securitySchemes/oauth`) is mapped to that
 * node first (or to its deepest existing ancestor below the root).
 *
 * Resolution order for a finding with a `path`:
 *   parameter object (details.parameter) / requestBody
 *     -> operation key (paths./pets/{id}.get)
 *     -> path item key (paths./pets/{id})
 *     -> `paths` key
 *     -> line 1
 * Root-level findings (no path):
 *   static:  `security` -> `components.securitySchemes` -> `securityDefinitions` -> line 1
 *   dynamic: `servers` -> `host` -> line 1
 */

const ROOT_LOCATION: SourceLocation = { line: 1, column: 1 };

export type FindingLocator = (finding: Finding) => SourceLocation;

/** Builds a locator for one spec text. Parses once; reuse it for many findings. */
export function createSourceLocator(sourceText: string): FindingLocator {
  const lineCounter = new LineCounter();
  let root: YAMLMap | undefined;
  try {
    const doc = parseDocument(sourceText, { lineCounter, keepSourceTokens: false, uniqueKeys: false });
    if (isMap(doc.contents)) {
      root = doc.contents;
    }
  } catch {
    root = undefined;
  }

  const toLocation = (node: Node | null | undefined): SourceLocation | undefined => {
    if (!node || !node.range) return undefined;
    const pos = lineCounter.linePos(node.range[0]);
    return { line: pos.line, column: pos.col };
  };

  return (finding: Finding): SourceLocation => {
    if (!root) return { ...ROOT_LOCATION };

    const pointer = typeof finding.details?.specPointer === 'string' ? finding.details.specPointer : undefined;
    if (pointer) {
      const loc = toLocation(findPointerNode(root, parseJsonPointer(pointer)));
      if (loc) return loc;
    }

    if (!finding.path) {
      const candidates =
        finding.category === 'dynamic'
          ? [['servers'], ['host']]
          : [['security'], ['components', 'securitySchemes'], ['securityDefinitions']];
      for (const keyPath of candidates) {
        const loc = toLocation(findKeyNode(root, keyPath));
        if (loc) return loc;
      }
      return { ...ROOT_LOCATION };
    }

    const pathsPair = findPair(root, 'paths');
    if (!pathsPair || !isMap(pathsPair.value)) {
      return toLocation(pathsPair?.key) ?? { ...ROOT_LOCATION };
    }

    const pathItemPair = findPair(pathsPair.value, finding.path);
    if (!pathItemPair) {
      return toLocation(pathsPair.key) ?? { ...ROOT_LOCATION };
    }
    const pathItem = isMap(pathItemPair.value) ? pathItemPair.value : undefined;
    const method = finding.method?.toLowerCase();
    const opPair = pathItem && method ? findPair(pathItem, method) : undefined;
    const operation = opPair && isMap(opPair.value) ? opPair.value : undefined;

    const parameter = typeof finding.details?.parameter === 'string' ? finding.details.parameter : undefined;
    const paramIn = typeof finding.details?.in === 'string' ? finding.details.in : undefined;
    if (parameter) {
      // Operation-level parameters override path-level ones.
      const paramNode = findParameter(operation, parameter, paramIn) ?? findParameter(pathItem, parameter, paramIn);
      const loc = toLocation(paramNode);
      if (loc) return loc;
    } else if (operation && /request body/i.test(finding.title)) {
      const loc = toLocation(findPair(operation, 'requestBody')?.key);
      if (loc) return loc;
    }

    return (
      toLocation(opPair?.key) ??
      toLocation(pathItemPair.key) ??
      toLocation(pathsPair.key) ?? { ...ROOT_LOCATION }
    );
  };
}

/** Pure helper: location of a single finding in the given spec text. */
export function locateFinding(sourceText: string, finding: Finding): SourceLocation {
  return createSourceLocator(sourceText)(finding);
}

/**
 * Populates `finding.location` (in place) for local spec files. Remote URL
 * specs and unreadable files are skipped silently. Returns the same array.
 */
export function annotateFindingLocations(findings: Finding[], specPathOrUrl: string): Finding[] {
  if (findings.length === 0 || /^https?:\/\//i.test(specPathOrUrl)) return findings;

  let sourceText: string;
  try {
    sourceText = fs.readFileSync(path.resolve(process.cwd(), specPathOrUrl), 'utf8');
  } catch {
    return findings;
  }

  const locate = createSourceLocator(sourceText);
  for (const finding of findings) {
    if (!finding.location) {
      finding.location = locate(finding);
    }
  }
  return findings;
}

function findPair(map: YAMLMap, key: string) {
  return map.items.find((pair) => (isScalar(pair.key) ? String(pair.key.value) : pair.key) === key) as
    | { key: Node | null; value: Node | null }
    | undefined;
}

function findKeyNode(root: YAMLMap, keyPath: string[]): Node | null | undefined {
  let current: YAMLMap = root;
  for (let i = 0; i < keyPath.length; i++) {
    const pair = findPair(current, keyPath[i]);
    if (!pair) return undefined;
    if (i === keyPath.length - 1) return pair.key;
    if (!isMap(pair.value)) return undefined;
    current = pair.value;
  }
  return undefined;
}

/** Splits an RFC 6901 JSON Pointer (`/a/b~1c`) into unescaped segments. */
export function parseJsonPointer(pointer: string): string[] {
  if (pointer === '') return [];
  return pointer
    .replace(/^\//, '')
    .split('/')
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
}

/** Builds an RFC 6901 JSON Pointer from raw segments, e.g. `['paths', '/pets']` -> `/paths/~1pets`. */
export function toJsonPointer(segments: ReadonlyArray<string | number>): string {
  return segments.map((s) => '/' + String(s).replace(/~/g, '~0').replace(/\//g, '~1')).join('');
}

/**
 * Resolves pointer segments against the YAML tree. Map entries resolve to their
 * key node, sequence entries to the item node. When the pointer cannot be fully
 * resolved, the deepest resolved node is returned (undefined if none).
 */
function findPointerNode(root: YAMLMap, segments: string[]): Node | null | undefined {
  let current: Node | null | undefined = root;
  let best: Node | null | undefined;
  for (const segment of segments) {
    if (isMap(current)) {
      const pair = findPair(current, segment);
      if (!pair) break;
      best = pair.key;
      current = pair.value;
    } else if (isSeq(current)) {
      const index = Number(segment);
      const item: Node | undefined = Number.isInteger(index) ? (current.items[index] as Node | undefined) : undefined;
      if (!item) break;
      best = item;
      current = item;
    } else {
      break;
    }
  }
  return best;
}

function findParameter(container: YAMLMap | undefined, name: string, paramIn?: string): Node | undefined {
  if (!container) return undefined;
  const params = findPair(container, 'parameters')?.value;
  if (!isSeq(params)) return undefined;
  const matches = params.items.filter((item): item is YAMLMap => {
    if (!isMap(item)) return false;
    const nameNode = findPair(item, 'name')?.value;
    return isScalar(nameNode) && String(nameNode.value) === name;
  });
  if (paramIn) {
    const exact = matches.find((item) => {
      const inNode = findPair(item, 'in')?.value;
      return isScalar(inNode) && String(inNode.value) === paramIn;
    });
    if (exact) return exact;
  }
  return matches[0];
}
