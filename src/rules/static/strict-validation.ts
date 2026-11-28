import type { Finding, NormalizedOperation, StaticContext, StaticRule } from '../types.js';

/**
 * Property names (compared case-insensitively, ignoring `_` and `-`) that usually
 * hold server-controlled state. If a client can set them through a request body,
 * that is the classic mass assignment / BOPLA (OWASP API3:2023) scenario:
 * - privilege:      role, roles, admin, isAdmin, superuser, isSuperuser, staff, isStaff,
 *                   permissions, privileges, scopes
 * - money:          balance, credit, credits
 * - trust flags:    verified, isVerified, emailVerified, isEmailVerified, approved, isApproved
 * - ownership:      ownerId, tenantId
 * - credentials:    passwordHash, hashedPassword, passwordSalt, salt
 * Generic names such as `status` or `password` are intentionally excluded: they are
 * legitimate client input in most APIs (order status, signup password) and would
 * bring back the noise this rule is meant to avoid.
 */
export const SENSITIVE_PROPERTY_NAMES: ReadonlySet<string> = new Set([
  'role',
  'roles',
  'admin',
  'isadmin',
  'superuser',
  'issuperuser',
  'staff',
  'isstaff',
  'permissions',
  'privileges',
  'scopes',
  'balance',
  'credit',
  'credits',
  'verified',
  'isverified',
  'emailverified',
  'isemailverified',
  'approved',
  'isapproved',
  'ownerid',
  'tenantid',
  'passwordhash',
  'hashedpassword',
  'passwordsalt',
  'salt',
]);

/** Maximum nesting depth explored inside a request body schema. */
export const MAX_SCHEMA_DEPTH = 12;
/** Maximum number of schema nodes visited per request body (guards against huge/DAG-shaped specs). */
const MAX_SCHEMA_NODES = 5000;
/** Maximum number of entries listed in an aggregated finding's details. */
const MAX_LISTED_ENTRIES = 50;

export const TITLE_UNTYPED_PARAMETER = 'Untyped Parameter in Operation';
export const TITLE_UNBOUNDED_INPUTS = 'Unbounded Input Parameters in Operation';
export const TITLE_UNTYPED_BODY = 'Untyped Request Body Schema';
export const TITLE_MASS_ASSIGNMENT = 'Potential Mass Assignment of Sensitive Request Body Properties';

export interface UnboundedInput {
  name: string;
  in: string;
  type: string;
}

export interface MassAssignmentCandidate {
  path: string;
  reason: 'readOnly' | 'sensitive-name';
}

function normalizePropertyName(name: string): string {
  return name.toLowerCase().replace(/[_-]/g, '');
}

export function isSensitivePropertyName(name: string): boolean {
  return SENSITIVE_PROPERTY_NAMES.has(normalizePropertyName(name));
}

function schemaType(schema: any): string | undefined {
  if (!schema || typeof schema !== 'object') return undefined;
  const t = schema.type;
  if (Array.isArray(t)) {
    // OpenAPI 3.1 allows type arrays such as ['string', 'null']
    return t.find((x) => x !== 'null');
  }
  return typeof t === 'string' ? t : undefined;
}

function isStringConstrained(schema: any): boolean {
  return (
    schema.maxLength !== undefined ||
    schema.pattern !== undefined ||
    schema.enum !== undefined ||
    schema.const !== undefined ||
    schema.format !== undefined
  );
}

function isNumberBounded(schema: any): boolean {
  return (
    schema.minimum !== undefined ||
    schema.maximum !== undefined ||
    schema.exclusiveMinimum !== undefined ||
    schema.exclusiveMaximum !== undefined ||
    schema.enum !== undefined ||
    schema.const !== undefined
  );
}

/** Returns the missing-constraint kind for a scalar schema, or undefined if it is constrained. */
function unboundedKind(schema: any): string | undefined {
  const type = schemaType(schema);
  if (type === 'string' && !isStringConstrained(schema)) return 'string';
  if ((type === 'integer' || type === 'number') && !isNumberBounded(schema)) return type;
  return undefined;
}

function hasTypeInformation(schema: any): boolean {
  return Boolean(
    schemaType(schema) ||
      schema.properties ||
      schema.items ||
      schema.enum ||
      schema.const !== undefined ||
      schema.allOf ||
      schema.oneOf ||
      schema.anyOf
  );
}

function isClosedObject(schema: any): boolean {
  return schema.additionalProperties === false || schema.unevaluatedProperties === false;
}

export interface BodySchemaAnalysis {
  unbounded: UnboundedInput[];
  massAssignment: MassAssignmentCandidate[];
}

/**
 * Walks a (dereferenced, possibly circular) request body schema, collecting unbounded
 * scalar properties and mass assignment candidates with their JSON path (e.g. `body.address.zip`).
 * Cycles are cut with an ancestor set; depth and total visited nodes are capped.
 */
export function analyzeBodySchema(rootSchema: any, rootPath = 'body'): BodySchemaAnalysis {
  const unbounded: UnboundedInput[] = [];
  const massAssignment: MassAssignmentCandidate[] = [];
  const seenUnbounded = new Set<string>();
  const seenMass = new Set<string>();
  const ancestors = new Set<object>();
  let budget = MAX_SCHEMA_NODES;

  const walk = (schema: any, jsonPath: string, depth: number, parentClosed: boolean): void => {
    if (!schema || typeof schema !== 'object' || Array.isArray(schema)) return;
    if (depth > MAX_SCHEMA_DEPTH || budget <= 0 || ancestors.has(schema)) return;
    budget--;
    ancestors.add(schema);

    // allOf members share the parent's "closed" status (common pattern: allOf + additionalProperties:false)
    const closed = parentClosed || isClosedObject(schema);

    if (schema.properties && typeof schema.properties === 'object') {
      for (const [name, propSchema] of Object.entries<any>(schema.properties)) {
        const propPath = `${jsonPath}.${name}`;
        const isReadOnly = Boolean(propSchema && propSchema.readOnly === true);

        if (!closed && (isReadOnly || isSensitivePropertyName(name)) && !seenMass.has(propPath)) {
          seenMass.add(propPath);
          massAssignment.push({ path: propPath, reason: isReadOnly ? 'readOnly' : 'sensitive-name' });
        }

        // readOnly properties are not client input, so they are not reported as unbounded
        if (!isReadOnly) {
          const kind = unboundedKind(propSchema);
          if (kind && !seenUnbounded.has(propPath)) {
            seenUnbounded.add(propPath);
            unbounded.push({ name: propPath, in: 'body', type: kind });
          }
        }

        walk(propSchema, propPath, depth + 1, false);
      }
    }

    if (schema.items) {
      walk(schema.items, `${jsonPath}[]`, depth + 1, false);
    }

    if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
      walk(schema.additionalProperties, `${jsonPath}.*`, depth + 1, false);
    }

    for (const key of ['allOf', 'oneOf', 'anyOf'] as const) {
      if (Array.isArray(schema[key])) {
        for (const sub of schema[key]) {
          walk(sub, jsonPath, depth + 1, key === 'allOf' ? closed : false);
        }
      }
    }

    ancestors.delete(schema);
  };

  walk(rootSchema, rootPath, 0, false);
  return { unbounded, massAssignment };
}

function opLabel(op: NormalizedOperation): string {
  return `${op.method.toUpperCase()} ${op.path}`;
}

function listNames(entries: { name?: string; path?: string }[], max = 10): string {
  const names = entries.slice(0, max).map((e) => `'${e.name ?? e.path}'`);
  return entries.length > max ? `${names.join(', ')} and ${entries.length - max} more` : names.join(', ');
}

export const strictValidationRule: StaticRule = {
  id: 'ST-002',
  name: 'Strict Parameter & Schema Validation',
  description:
    'Verifies that input parameters and request bodies enforce strict typing and constraints (length, bounds, regex), and flags request bodies that expose server-controlled properties (mass assignment)',
  defaultSeverity: 'MEDIUM',
  owasp: ['API3:2023', 'API4:2023'],
  run(context: StaticContext): Finding[] {
    const findings: Finding[] = [];
    const { spec } = context;

    for (const op of spec.operations) {
      const method = op.method.toUpperCase();
      const path = op.path;
      const unbounded: UnboundedInput[] = [];

      // 1. Parameters: untyped ones are reported individually (rare and actionable),
      //    unbounded ones are aggregated into a single finding per operation.
      for (const param of op.parameters) {
        const schema = param.schema || {};

        if (!param.type && !hasTypeInformation(schema)) {
          findings.push({
            ruleId: 'ST-002',
            title: TITLE_UNTYPED_PARAMETER,
            severity: 'MEDIUM',
            category: 'static',
            path,
            method,
            message: `Parameter '${param.name}' in (${param.in}) does not declare a data type or schema.`,
            remediation: `Define an explicit 'schema.type' (e.g. string, integer, boolean) for parameter '${param.name}'.`,
            details: { parameter: param.name, in: param.in },
          });
          continue;
        }

        const kind = unboundedKind({ ...schema, type: param.type || schema.type });
        if (kind) {
          unbounded.push({ name: param.name, in: param.in, type: kind });
        }
      }

      // 2. Request body (recursive)
      let massAssignment: MassAssignmentCandidate[] = [];
      const bodySchema = op.requestBody?.schema;
      if (bodySchema && typeof bodySchema === 'object') {
        if (!hasTypeInformation(bodySchema)) {
          findings.push({
            ruleId: 'ST-002',
            title: TITLE_UNTYPED_BODY,
            severity: 'HIGH',
            category: 'static',
            path,
            method,
            message: `Request body for ${method} ${path} lacks explicit object schema or property definitions.`,
            remediation: 'Define an explicit schema with typed properties and validation rules for the request body.',
          });
        } else {
          const analysis = analyzeBodySchema(bodySchema);
          unbounded.push(...analysis.unbounded);
          massAssignment = analysis.massAssignment;
        }
      }

      if (unbounded.length > 0) {
        findings.push({
          ruleId: 'ST-002',
          title: TITLE_UNBOUNDED_INPUTS,
          severity: 'LOW',
          category: 'static',
          path,
          method,
          message: `${opLabel(op)} accepts ${unbounded.length} input(s) without length/format or numeric bound constraints: ${listNames(unbounded)}.`,
          remediation:
            "Add 'maxLength', 'pattern', 'enum' or 'format' to string inputs and 'minimum'/'maximum' to numeric inputs to reject oversized payloads, injection strings and out-of-range values early.",
          details: {
            count: unbounded.length,
            inputs: unbounded.slice(0, MAX_LISTED_ENTRIES),
            truncated: unbounded.length > MAX_LISTED_ENTRIES,
          },
        });
      }

      if (massAssignment.length > 0) {
        findings.push({
          ruleId: 'ST-002',
          title: TITLE_MASS_ASSIGNMENT,
          severity: 'MEDIUM',
          category: 'static',
          path,
          method,
          message:
            `Request body of ${opLabel(op)} exposes server-controlled properties (${listNames(massAssignment)}) in an object schema ` +
            "that does not set 'additionalProperties: false'. Properties are flagged when they are marked 'readOnly: true' " +
            '(they must never be accepted as input) or have privilege/ownership/balance/verification-style names (role, isAdmin, ownerId, balance, ...).',
          remediation:
            'Do not bind request bodies directly to persistence models: use a dedicated input schema without server-controlled fields, ' +
            "mark them 'readOnly: true' and ignore/reject them server-side, and set 'additionalProperties: false' on the object so unexpected fields are rejected.",
          details: {
            count: massAssignment.length,
            properties: massAssignment.slice(0, MAX_LISTED_ENTRIES),
            truncated: massAssignment.length > MAX_LISTED_ENTRIES,
          },
        });
      }
    }

    return findings;
  },
};
