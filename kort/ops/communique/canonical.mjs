// Canonical JSON per schemas/CANONICAL_JSON.md.
// Handles: string, number (integer only; floats are schema-illegal), boolean,
// null, array, object. Throws on anything else.

export function canonicalize(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';

  if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw new Error(`non-integer number not permitted in communique canonical JSON: ${value}`);
    }
    return String(value);
  }

  if (typeof value === 'string') return encodeString(value);

  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }

  if (typeof value === 'object') {
    const keys = Object.keys(value).sort(); // ascending Unicode codepoint
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue; // skip undefined
      parts.push(encodeString(k) + ':' + canonicalize(value[k]));
    }
    return '{' + parts.join(',') + '}';
  }

  throw new Error(`unsupported value kind: ${typeof value}`);
}

function encodeString(s) {
  // Minimal JSON string escaping per RFC 8259, raw UTF-8 for non-ASCII.
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ch = s[i];
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\b') out += '\\b';
    else if (ch === '\f') out += '\\f';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (c < 0x20) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out + '"';
}
