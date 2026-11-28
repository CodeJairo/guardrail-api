import type { NormalizedOperation, NormalizedParameter } from '../rules/types.js';

/** Fixed, syntactically valid (version 4) UUID used when a parameter is `format: uuid`. */
export const SAMPLE_UUID = '3fa85f64-5717-4562-b3fc-2c963f66afa6';

/** Value used when nothing at all is known about a path parameter (historical default). */
export const DEFAULT_SAMPLE_VALUE = '1';

const PATH_TEMPLATE_PARAM = /\{([a-zA-Z0-9_.-]+)\}/g;

function toPrimitiveString(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return String(value);
  return undefined;
}

/**
 * Picks the first value of an OpenAPI `examples` field, which is either a map of
 * Example Objects (`{ name: { value } }`, parameter level) or an array (JSON Schema 2020-12).
 */
function firstExample(examples: unknown): string | undefined {
  if (Array.isArray(examples)) {
    return examples.length > 0 ? toPrimitiveString(examples[0]) : undefined;
  }
  if (examples && typeof examples === 'object') {
    const first = Object.values(examples as Record<string, unknown>)[0];
    if (first && typeof first === 'object' && 'value' in (first as object)) {
      return toPrimitiveString((first as { value: unknown }).value);
    }
    return toPrimitiveString(first);
  }
  return undefined;
}

function resolveSchemaType(schema: any): string | undefined {
  const type = schema?.type;
  if (Array.isArray(type)) {
    return type.find((t) => t !== 'null');
  }
  return typeof type === 'string' ? type : undefined;
}

/** Unwraps allOf/oneOf/anyOf to the first sub-schema that carries useful information. */
function effectiveSchema(schema: any): any {
  if (!schema || typeof schema !== 'object') return undefined;
  if (resolveSchemaType(schema) || schema.enum || schema.example !== undefined) return schema;
  for (const key of ['allOf', 'oneOf', 'anyOf']) {
    const subs = schema[key];
    if (Array.isArray(subs)) {
      for (const sub of subs) {
        const resolved = effectiveSchema(sub);
        if (resolved) return { ...schema, ...resolved };
      }
    }
  }
  return schema;
}

function numericFallback(schema: any, isInteger: boolean): string {
  let value = 1;
  const { minimum, maximum, exclusiveMinimum } = schema;

  if (typeof minimum === 'number') {
    value = minimum;
    // OpenAPI 3.0 boolean form
    if (exclusiveMinimum === true) value = isInteger ? Math.floor(minimum) + 1 : minimum + 1;
  }
  // OpenAPI 3.1 / JSON Schema numeric form
  if (typeof exclusiveMinimum === 'number') {
    value = isInteger ? Math.floor(exclusiveMinimum) + 1 : exclusiveMinimum + 1;
  }
  if (typeof minimum !== 'number' && typeof exclusiveMinimum !== 'number' && typeof maximum === 'number' && maximum < value) {
    value = maximum;
  }
  if (isInteger) value = Math.ceil(value);
  return String(value);
}

function stringFallback(schema: any): string {
  switch (schema.format) {
    case 'uuid':
      return SAMPLE_UUID;
    case 'date':
      return '2024-01-01';
    case 'date-time':
      return '2024-01-01T00:00:00Z';
    case 'email':
      return 'test@example.com';
    case 'int32':
    case 'int64':
      return DEFAULT_SAMPLE_VALUE;
  }

  let value = 'test';
  if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
    value = value.padEnd(schema.minLength, 'x');
  }
  if (typeof schema.maxLength === 'number' && schema.maxLength > 0 && value.length > schema.maxLength) {
    value = value.slice(0, schema.maxLength);
  }
  return value;
}

/**
 * Derives a sample value from a schema: example, examples[0], default, enum[0],
 * then a type/format based fallback. Returns undefined when the schema says nothing.
 */
export function sampleValueFromSchema(rawSchema: any): string | undefined {
  const schema = effectiveSchema(rawSchema);
  if (!schema) return undefined;

  const fromDocs =
    toPrimitiveString(schema.example) ??
    firstExample(schema.examples) ??
    toPrimitiveString(schema['x-example']) ??
    toPrimitiveString(schema.default) ??
    (Array.isArray(schema.enum) ? schema.enum.map(toPrimitiveString).find((v: unknown) => v !== undefined) : undefined);
  if (fromDocs !== undefined) return fromDocs;

  switch (resolveSchemaType(schema)) {
    case 'integer':
      return numericFallback(schema, true);
    case 'number':
      return numericFallback(schema, false);
    case 'boolean':
      return 'true';
    case 'string':
      return stringFallback(schema);
    default:
      return schema.format === 'uuid' ? SAMPLE_UUID : undefined;
  }
}

/**
 * Resolves a realistic value for one parameter, in priority order:
 *   1. user-supplied value (config `pathParams`, keyed by parameter name)
 *   2. parameter `example` / `examples` (first value)
 *   3. schema `example`, `examples[0]`, `default`, `enum[0]`
 *   4. type/format fallback (integer -> '1' or `minimum`, uuid -> fixed UUID, string -> 'test'...)
 */
export function resolveParameterSample(
  name: string,
  param?: NormalizedParameter,
  overrides: Record<string, string> = {}
): string {
  if (Object.prototype.hasOwnProperty.call(overrides, name) && overrides[name] !== undefined) {
    return String(overrides[name]);
  }
  if (param) {
    const fromParam = toPrimitiveString(param.example) ?? firstExample(param.examples);
    if (fromParam !== undefined) return fromParam;

    const schema = param.schema ?? (param.type ? { type: param.type } : undefined);
    const fromSchema = sampleValueFromSchema(schema);
    if (fromSchema !== undefined) return fromSchema;
  }
  return DEFAULT_SAMPLE_VALUE;
}

/**
 * Returns sample values for every `{param}` in the operation path template,
 * including template variables that the spec forgot to declare as parameters.
 */
export function resolvePathParams(
  op: Pick<NormalizedOperation, 'path' | 'parameters'>,
  overrides: Record<string, string> = {}
): Record<string, string> {
  const values: Record<string, string> = {};
  const declared = new Map(
    op.parameters.filter((p) => p.in === 'path').map((p) => [p.name, p] as const)
  );

  for (const match of op.path.matchAll(PATH_TEMPLATE_PARAM)) {
    const name = match[1];
    if (name in values) continue;
    values[name] = resolveParameterSample(name, declared.get(name), overrides);
  }

  return values;
}

/**
 * Returns a value for a parameter only when it is *known* rather than guessed:
 * a user-supplied override (config `pathParams`) or an example documented in the
 * spec (parameter `example`/`examples`, schema `example`/`examples`/`x-example`).
 * Defaults, enums and type-based fallbacks are not considered known.
 */
export function knownParameterSample(
  name: string,
  param?: NormalizedParameter,
  overrides: Record<string, string> = {}
): string | undefined {
  if (Object.prototype.hasOwnProperty.call(overrides, name) && overrides[name] !== undefined) {
    return String(overrides[name]);
  }
  if (!param) return undefined;
  const fromParam = toPrimitiveString(param.example) ?? firstExample(param.examples);
  if (fromParam !== undefined) return fromParam;
  const schema = effectiveSchema(param.schema);
  if (!schema) return undefined;
  return (
    toPrimitiveString(schema.example) ??
    firstExample(schema.examples) ??
    toPrimitiveString(schema['x-example'])
  );
}
