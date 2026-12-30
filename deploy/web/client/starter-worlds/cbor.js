// Strict JSON-safe integer parser and RFC 8949 section 4.2.1 core deterministic CBOR encoder.

import { blake3Hex } from "./blake3.js";

export const MAX_SAFE_JSON_INT = 9007199254740991;
export const MAX_JSON_DEPTH = 16;

const UTF8 = new TextEncoder();
const TEMPLATE_DIGEST_DOMAIN = UTF8.encode("PiglorOS.StarterWorldTemplate.v1\0");

export class StarterWorldError extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.detail = detail;
  }
}

function isWhitespace(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function isHex(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

// Parse strict JSON whose numbers are JSON-safe integers (no floats, exponents, or -0),
// objects have unique keys (returned as Map instances), and nesting depth is at most 16.
export function parseStrictJson(text) {
  if (typeof text !== "string") {
    throw new StarterWorldError("invalid-json", "input must be a string");
  }
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len && isWhitespace(text.charCodeAt(pos))) {
      pos += 1;
    }
  }

  function parseString() {
    pos += 1; // opening quote
    let out = "";
    while (pos < len) {
      const code = text.charCodeAt(pos);
      if (code === 0x22) {
        pos += 1;
        return out;
      }
      if (code < 0x20) {
        throw new StarterWorldError("invalid-json", "unescaped control character in string");
      }
      if (code === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new StarterWorldError("invalid-json", "unterminated escape sequence");
        }
        const esc = text.charCodeAt(pos);
        pos += 1;
        switch (esc) {
          case 0x22: out += '"'; break;
          case 0x5c: out += "\\"; break;
          case 0x2f: out += "/"; break;
          case 0x62: out += "\b"; break;
          case 0x66: out += "\f"; break;
          case 0x6e: out += "\n"; break;
          case 0x72: out += "\r"; break;
          case 0x74: out += "\t"; break;
          case 0x75: {
            if (pos + 4 > len) {
              throw new StarterWorldError("invalid-json", "short unicode escape");
            }
            for (let i = 0; i < 4; i += 1) {
              if (!isHex(text.charCodeAt(pos + i))) {
                throw new StarterWorldError("invalid-json", "invalid hex in unicode escape");
              }
            }
            const unit = Number.parseInt(text.slice(pos, pos + 4), 16);
            pos += 4;
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                pos + 6 > len ||
                text.charCodeAt(pos) !== 0x5c ||
                text.charCodeAt(pos + 1) !== 0x75
              ) {
                throw new StarterWorldError("invalid-json", "unpaired high surrogate");
              }
              for (let i = 2; i < 6; i += 1) {
                if (!isHex(text.charCodeAt(pos + i))) {
                  throw new StarterWorldError("invalid-json", "invalid low surrogate hex");
                }
              }
              const low = Number.parseInt(text.slice(pos + 2, pos + 6), 16);
              if (low < 0xdc00 || low > 0xdfff) {
                throw new StarterWorldError("invalid-json", "invalid low surrogate range");
              }
              pos += 6;
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new StarterWorldError("invalid-json", "unpaired low surrogate");
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new StarterWorldError("invalid-json", "invalid escape character");
        }
      } else {
        if (code >= 0xd800 && code <= 0xdbff) {
          if (pos + 1 >= len) {
            throw new StarterWorldError("invalid-json", "unpaired high surrogate");
          }
          const low = text.charCodeAt(pos + 1);
          if (low < 0xdc00 || low > 0xdfff) {
            throw new StarterWorldError("invalid-json", "unpaired high surrogate");
          }
          out += text.slice(pos, pos + 2);
          pos += 2;
        } else if (code >= 0xdc00 && code <= 0xdfff) {
          throw new StarterWorldError("invalid-json", "unpaired low surrogate");
        } else {
          out += text[pos];
          pos += 1;
        }
      }
    }
    throw new StarterWorldError("invalid-json", "unterminated string");
  }

  function parseNumber() {
    const start = pos;
    if (text.charCodeAt(pos) === 0x2d) {
      pos += 1;
    }
    if (pos >= len) {
      throw new StarterWorldError("invalid-json", "incomplete number");
    }
    const first = text.charCodeAt(pos);
    if (first === 0x30) {
      pos += 1;
      if (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        throw new StarterWorldError("invalid-json", "leading zero in number");
      }
    } else if (first >= 0x31 && first <= 0x39) {
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    } else {
      throw new StarterWorldError("invalid-json", "invalid number token");
    }

    let nonSafe = false;
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      nonSafe = true;
      pos += 1;
      const fracStart = pos;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
      if (pos === fracStart) {
        throw new StarterWorldError("invalid-json", "missing fractional digits");
      }
    }
    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      nonSafe = true;
      pos += 1;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      const expStart = pos;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
      if (pos === expStart) {
        throw new StarterWorldError("invalid-json", "missing exponent digits");
      }
    }
    const token = text.slice(start, pos);
    if (nonSafe || token === "-0") {
      throw new StarterWorldError(
        "non-safe-integer",
        "numbers must be JSON-safe integers without fractional parts, exponents, or -0",
      );
    }
    const big = BigInt(token);
    if (big < -BigInt(MAX_SAFE_JSON_INT) || big > BigInt(MAX_SAFE_JSON_INT)) {
      throw new StarterWorldError(
        "non-safe-integer",
        "integer outside JSON-safe range",
      );
    }
    const value = Number(big);
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new StarterWorldError("non-safe-integer", "invalid safe integer");
    }
    return value;
  }

  function parseValue(depth) {
    skipWs();
    if (pos >= len) {
      throw new StarterWorldError("invalid-json", "unexpected end of JSON");
    }
    const code = text.charCodeAt(pos);
    if (code === 0x22) {
      return parseString();
    }
    if (code === 0x7b) {
      if (depth === MAX_JSON_DEPTH) {
        throw new StarterWorldError(
          "json-depth-exceeded",
          "JSON nesting depth exceeds the allowed limit of 16",
        );
      }
      pos += 1;
      skipWs();
      const map = new Map();
      if (pos < len && text.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return map;
      }
      while (true) {
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x22) {
          throw new StarterWorldError("invalid-json", "expected object key string");
        }
        const key = parseString();
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
          throw new StarterWorldError("invalid-json", "expected ':' after object key");
        }
        pos += 1;
        const val = parseValue(depth + 1);
        if (map.has(key)) {
          throw new StarterWorldError("duplicate-json-key", "JSON object contains a duplicate key");
        }
        map.set(key, val);
        skipWs();
        if (pos < len && text.charCodeAt(pos) === 0x2c) {
          pos += 1;
          continue;
        }
        if (pos < len && text.charCodeAt(pos) === 0x7d) {
          pos += 1;
          return map;
        }
        throw new StarterWorldError("invalid-json", "expected ',' or '}' in object");
      }
    }
    if (code === 0x5b) {
      if (depth === MAX_JSON_DEPTH) {
        throw new StarterWorldError(
          "json-depth-exceeded",
          "JSON nesting depth exceeds the allowed limit of 16",
        );
      }
      pos += 1;
      skipWs();
      const items = [];
      if (pos < len && text.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return items;
      }
      while (true) {
        items.push(parseValue(depth + 1));
        skipWs();
        if (pos < len && text.charCodeAt(pos) === 0x2c) {
          pos += 1;
          continue;
        }
        if (pos < len && text.charCodeAt(pos) === 0x5d) {
          pos += 1;
          return items;
        }
        throw new StarterWorldError("invalid-json", "expected ',' or ']' in array");
      }
    }
    if (code === 0x74 && text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (code === 0x66 && text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (code === 0x6e && text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (code === 0x2d || (code >= 0x30 && code <= 0x39)) {
      return parseNumber();
    }
    throw new StarterWorldError("invalid-json", "unexpected token in JSON");
  }

  const value = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new StarterWorldError("invalid-json", "trailing characters after JSON value");
  }
  return value;
}

// Convert a strict parsed AST (with Map objects) into plain JS objects/arrays/primitives.
export function astToPlain(value) {
  if (value instanceof Map) {
    const out = Object.create(null);
    for (const [key, val] of value.entries()) {
      out[key] = astToPlain(val);
    }
    return out;
  }
  if (Array.isArray(value)) {
    return value.map(astToPlain);
  }
  return value;
}

function pushHead(out, major, value) {
  const prefix = major << 5;
  const big = typeof value === "bigint" ? value : BigInt(value);
  if (big < 24n) {
    out.push(prefix + Number(big));
  } else if (big <= 0xffn) {
    out.push(prefix + 0x18, Number(big));
  } else if (big <= 0xffffn) {
    const n = Number(big);
    out.push(prefix + 0x19, (n >>> 8) & 0xff, n & 0xff);
  } else if (big <= 0xffffffffn) {
    const n = Number(big);
    out.push(
      prefix + 0x1a,
      (n >>> 24) & 0xff,
      (n >>> 16) & 0xff,
      (n >>> 8) & 0xff,
      n & 0xff,
    );
  } else {
    out.push(prefix + 0x1b);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((big >> shift) & 0xffn));
    }
  }
}

function encodeTstr(text) {
  const utf8 = UTF8.encode(text);
  const out = [];
  pushHead(out, 3, utf8.length);
  for (const byte of utf8) {
    out.push(byte);
  }
  return out;
}

export function compareByteArrays(left, right) {
  const limit = Math.min(left.length, right.length);
  for (let i = 0; i < limit; i += 1) {
    if (left[i] !== right[i]) {
      return left[i] - right[i];
    }
  }
  return left.length - right.length;
}

function encodeInto(out, value) {
  if (value === null) {
    out.push(0xf6);
    return;
  }
  if (typeof value === "boolean") {
    out.push(value ? 0xf5 : 0xf4);
    return;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new StarterWorldError("non-safe-integer", "cannot encode non-safe integer to CBOR");
    }
    if (value >= 0) {
      pushHead(out, 0, value);
    } else {
      pushHead(out, 1, -1n - BigInt(value));
    }
    return;
  }
  if (typeof value === "string") {
    const encoded = encodeTstr(value);
    for (const byte of encoded) {
      out.push(byte);
    }
    return;
  }
  if (Array.isArray(value)) {
    pushHead(out, 4, value.length);
    for (const item of value) {
      encodeInto(out, item);
    }
    return;
  }
  if (value instanceof Map) {
    const entries = [...value.entries()].map(([key, val]) => [encodeTstr(key), val]);
    entries.sort(([left], [right]) => compareByteArrays(left, right));
    pushHead(out, 5, entries.length);
    for (const [keyBytes, val] of entries) {
      for (const byte of keyBytes) {
        out.push(byte);
      }
      encodeInto(out, val);
    }
    return;
  }
  throw new StarterWorldError("invalid-json", "unsupported value for canonical CBOR");
}

// Encode a strict JSON AST into RFC 8949 section 4.2.1 core deterministic CBOR bytes.
export function encodeCanonicalCbor(value) {
  const out = [];
  encodeInto(out, value);
  return Uint8Array.from(out);
}

// Compute the lowercase hex BLAKE3 digest of a starter-world template `body` AST.
export function templateBodyDigest(bodyAst) {
  const canonical = encodeCanonicalCbor(bodyAst);
  const input = new Uint8Array(TEMPLATE_DIGEST_DOMAIN.length + canonical.length);
  input.set(TEMPLATE_DIGEST_DOMAIN, 0);
  input.set(canonical, TEMPLATE_DIGEST_DOMAIN.length);
  return blake3Hex(input);
}
