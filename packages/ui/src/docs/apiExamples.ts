import type {Body, Field, PublicApi} from "./apiDocsModel.ts";

// The JSON examples of /docs/api (p7 11.5): a request body and an answer written from the flat model of `publicApi.generated.json`, with values that are made
// up. They show the shape (which members, what kind of value, how deep) and claim nothing about limits or formats beyond that: the page says so under each one,
// and the field tables above it carry the real limits.
//
// The values are fixed, never drawn at random, so a page and a test see the same text. An address is from a documentation range (RFC 5737), a name is the
// word "Example", and nothing looks like a token, a key or a real host, so a secret scanner and the reader both take them for what they are.

export const EXAMPLE_UUID = "00000000-0000-4000-8000-000000000001";
export const EXAMPLE_TIME = "2026-01-01T00:00:00Z";
export const EXAMPLE_IP = "192.0.2.10";
export const EXAMPLE_CIDR = "192.0.2.0/24";

/** How many levels of named schemas are opened: enough to see a list of objects with a member that is an object, and no deeper. */
const MAX_DEPTH = 4;

export type Json = null | boolean | number | string | Json[] | {[key: string]: Json};

function stringFor(name: string, format: string): Json {
  if (format === "uuid") return EXAMPLE_UUID;
  if (format === "date-time") return EXAMPLE_TIME;
  if (format === "date") return "2026-01-01";
  if (/cidr/.test(name)) return EXAMPLE_CIDR;
  if (/(^|_)ips?($|_)/.test(name)) return EXAMPLE_IP;
  if (/domain|host/.test(name)) return "example.com";
  if (/(^|_)name$/.test(name)) return "Example";
  return "example";
}

/** The first member of an enum text such as `"a" | "b"` or `1 | 2`, or `undefined` when the text is not a list of literals. */
function firstLiteral(type: string): Json | undefined {
  const first = type.split(" | ")[0]!.trim();
  if (!/^("|-?\d|true$|false$|null$)/.test(first)) return undefined;
  try {
    return JSON.parse(first) as Json;
  } catch {
    return undefined;
  }
}

export function exampleBuilder(api: PublicApi, options: {requiredOnly?: boolean} = {}) {
  const fieldsOf = (fields: readonly Field[], depth: number): Json => {
    const out: {[key: string]: Json} = {};
    for (const field of fields) {
      if (options.requiredOnly && !field.required) continue;
      out[field.name] = ofType(field.type, field.name, depth);
    }
    return out;
  };

  const ofSchema = (name: string, depth: number): Json => {
    const schema = api.schemas[name];
    if (!schema) return "example";
    if (schema.enum && schema.enum.length > 0) return schema.enum[0] as Json;
    if (schema.fields) return depth >= MAX_DEPTH ? {} : fieldsOf(schema.fields, depth + 1);
    if (schema.items) return depth >= MAX_DEPTH ? [] : [ofType(schema.items, name, depth + 1)];
    return ofType(schema.type, name, depth);
  };

  function ofType(type: string, name: string, depth: number): Json {
    const text = type.trim();
    if (text.startsWith("[") && text.endsWith("]")) return depth >= MAX_DEPTH ? [] : [ofType(text.slice(1, -1), name, depth)];
    if (text.startsWith("{string:") && text.endsWith("}")) return depth >= MAX_DEPTH ? {} : {example: ofType(text.slice(8, -1), name, depth + 1)};
    const literal = firstLiteral(text);
    if (literal !== undefined) return literal;
    if (text.includes(" | ")) {
      const part = text.split(" | ").map((p) => p.trim()).find((p) => p !== "null");
      return part ? ofType(part, name, depth) : null;
    }
    if (api.schemas[text]) return ofSchema(text, depth);
    switch (text) {
      case "integer":
      case "number":
        return 1;
      case "boolean":
        return true;
      case "object":
        return {};
      case "string":
        return stringFor(name, "");
      case "any":
        return "example";
      default:
        // `uuid`, `date-time` and the other formats of a string are the whole text of its type.
        return stringFor(name, text);
    }
  }

  return {
    /** The example of a request or answer body, or `undefined` for one that is not JSON (an image, a CSV, a file). */
    body(body: Body): Json | undefined {
      if (body.mediaType !== "application/json") return undefined;
      if (body.ref) return ofSchema(body.ref, 0);
      if (body.fields) return fieldsOf(body.fields, 1);
      if (body.type) return ofType(body.type, "value", 0);
      return undefined;
    },
  };
}

/** The text of the example of a body, two-space indented, or `undefined` when the body has none. */
export function exampleText(api: PublicApi, body: Body | undefined, options: {requiredOnly?: boolean} = {}): string | undefined {
  if (!body) return undefined;
  const value = exampleBuilder(api, options).body(body);
  return value === undefined ? undefined : JSON.stringify(value, null, 2);
}
