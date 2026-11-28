import type { NormalizedApiSpec } from '../types.js';

/** Names of the security schemes referenced by the global or any operation-level requirement. */
export function usedSecuritySchemeNames(spec: NormalizedApiSpec): Set<string> {
  const used = new Set<string>(spec.globalSecurity.map((r) => r.name));
  for (const op of spec.operations) {
    for (const req of op.security ?? []) used.add(req.name);
  }
  return used;
}

/** JSON Pointer segments of a security scheme definition in the raw spec. */
export function securitySchemePointer(spec: NormalizedApiSpec, name: string): string[] {
  return spec.version === '2.0' ? ['securityDefinitions', name] : ['components', 'securitySchemes', name];
}
