/** Maximum nesting depth explored inside a request body schema. */
export const MAX_SCHEMA_DEPTH = 12;
/** Maximum number of schema nodes visited per walk (guards against huge/DAG-shaped specs). */
export const MAX_SCHEMA_NODES = 5000;

export interface SchemaPropertyVisit {
  /** Property name as declared in `properties`. */
  name: string;
  /** The property's (dereferenced) schema. */
  schema: any;
  /** JSON path of the property, e.g. `body.address.zip` or `body.items[].url`. */
  path: string;
}

/**
 * Visits every named property of a (dereferenced, possibly circular) schema:
 * `properties`, array `items`, object `additionalProperties` and allOf/oneOf/anyOf
 * members. Cycles are cut with an ancestor set; depth and visited nodes are capped.
 * Each property path is reported at most once.
 */
export function walkSchemaProperties(
  rootSchema: any,
  visit: (property: SchemaPropertyVisit) => void,
  rootPath = 'body'
): void {
  const ancestors = new Set<object>();
  const seen = new Set<string>();
  let budget = MAX_SCHEMA_NODES;

  const walk = (schema: any, jsonPath: string, depth: number): void => {
    if (!schema || typeof schema !== 'object' || Array.isArray(schema)) return;
    if (depth > MAX_SCHEMA_DEPTH || budget <= 0 || ancestors.has(schema)) return;
    budget--;
    ancestors.add(schema);

    if (schema.properties && typeof schema.properties === 'object') {
      for (const [name, propSchema] of Object.entries<any>(schema.properties)) {
        const propPath = `${jsonPath}.${name}`;
        if (!seen.has(propPath)) {
          seen.add(propPath);
          visit({ name, schema: propSchema, path: propPath });
        }
        walk(propSchema, propPath, depth + 1);
      }
    }
    if (schema.items) {
      walk(schema.items, `${jsonPath}[]`, depth + 1);
    }
    if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
      walk(schema.additionalProperties, `${jsonPath}.*`, depth + 1);
    }
    for (const key of ['allOf', 'oneOf', 'anyOf'] as const) {
      if (Array.isArray(schema[key])) {
        for (const sub of schema[key]) walk(sub, jsonPath, depth + 1);
      }
    }

    ancestors.delete(schema);
  };

  walk(rootSchema, rootPath, 0);
}
