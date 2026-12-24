import { createHmac, timingSafeEqual } from 'node:crypto';

/*
 * cookiecage core.
 *
 * Zero runtime dependencies beyond node:crypto for HMAC-SHA256.
 * The CommonJS build in cjs/index.cjs is generated from this file by
 * scripts/build-cjs.mjs so both module formats have identical behavior.
 */

export const CODE = Object.freeze({
  INVALID_INPUT: 'ERR_COOKIECAGE_INVALID_INPUT',
  OPTIONS: 'ERR_COOKIECAGE_INVALID_OPTIONS',
  NAME: 'ERR_COOKIECAGE_INVALID_NAME',
  VALUE: 'ERR_COOKIECAGE_INVALID_VALUE',
  CRLF: 'ERR_COOKIECAGE_CRLF',
  CONTROL_CHARACTER: 'ERR_COOKIECAGE_CONTROL_CHARACTER',
  NON_ASCII: 'ERR_COOKIECAGE_NON_ASCII',
  PROTOTYPE_KEY: 'ERR_COOKIECAGE_PROTOTYPE_KEY',
  PREFIX: 'ERR_COOKIECAGE_PREFIX_INVARIANT',
  SAMESITE: 'ERR_COOKIECAGE_SAMESITE_INVARIANT',
  PARTITIONED: 'ERR_COOKIECAGE_PARTITIONED_INVARIANT',
  DOMAIN: 'ERR_COOKIECAGE_INVALID_DOMAIN',
  PATH: 'ERR_COOKIECAGE_INVALID_PATH',
  MAX_AGE: 'ERR_COOKIECAGE_INVALID_MAX_AGE',
  EXPIRES: 'ERR_COOKIECAGE_INVALID_EXPIRES',
  LIMIT_EXCEEDED: 'ERR_COOKIECAGE_LIMIT_EXCEEDED',
  PARSE: 'ERR_COOKIECAGE_PARSE',
  DUPLICATE: 'ERR_COOKIECAGE_DUPLICATE_COOKIE',
  ENCODING: 'ERR_COOKIECAGE_ENCODING',
  WEAK_KEY: 'ERR_COOKIECAGE_WEAK_KEY',
  KEYRING: 'ERR_COOKIECAGE_INVALID_KEYRING',
  SIGNATURE: 'ERR_COOKIECAGE_INVALID_SIGNATURE',
  EXPIRED: 'ERR_COOKIECAGE_COOKIE_EXPIRED'
});

const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const COOKIE_OCTET_RE = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*$/;
const ASCII_PRINTABLE_RE = /^[\x20-\x7E]*$/;
const CRLF_RE = /[\r\n]/;
const CONTROL_RE = /[\x00-\x1F\x7F-\x9F]/;
const NON_ASCII_RE = /[^\x00-\x7F]/;
const UNPAIRED_SURROGATE_RE = /[\uD800-\uDFFF]/u;
const NUMERIC_LABEL_RE = /^(?:[0-9]+|0x[0-9a-f]*)$/;
const KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const EXPIRY_RE = /^[0-9]{1,16}$/;
const IPV4_SHAPE_RE = /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/;
const DNS_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const PLACEHOLDER_SECRET_RE = /^(?:change[-_ .]?me|changeme|password|secret|test[-_ .]?secret|example[-_ .]?secret|placeholder|replace[-_ .]?me|(?:my|your)[-_ .]?(?:[a-z]+[-_ .])?secret)(?:[-_ .]|$)/;
const HEX = '0123456789ABCDEF';
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const DEFAULT_PATH = '/';
const DEFAULT_MAX_VALUE_BYTES = 4096;
const DEFAULT_MAX_SERIALIZED_BYTES = 4096;
const DEFAULT_MAX_HEADER_BYTES = 16384;
const DEFAULT_MAX_COOKIES = 100;
const DEFAULT_MAX_COOKIE_BYTES = 4096;
const DEFAULT_MAX_SIGNED_BYTES = 4096;
const DEFAULT_MIN_SECRET_BYTES = 32;
const MAX_MAX_AGE_SECONDS = 34560000;
const MAX_KEYRING_KEYS = 32;
const MAX_CONFIG_LIMIT = 1048576;

const COMMON_PUBLIC_SUFFIXES = new Set([
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'com.br', 'net.br', 'org.br',
  'com.cn', 'net.cn', 'org.cn', 'edu.cn', 'gov.cn',
  'com.hk', 'net.hk', 'org.hk',
  'co.in', 'firm.in', 'net.in', 'org.in', 'gen.in',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'co.kr', 'or.kr', 'ne.kr', 'ac.kr',
  'com.mx', 'net.mx', 'org.mx',
  'co.nz', 'net.nz', 'org.nz',
  'com.sg', 'net.sg', 'org.sg',
  'com.tr', 'net.tr', 'org.tr',
  'com.tw', 'net.tw', 'org.tw',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'plc.uk',
  'co.za', 'org.za', 'net.za'
]);

const SERIALIZE_OPTION_KEYS = [
  'domain', 'path', 'maxAge', 'expires', 'httpOnly', 'secure', 'sameSite',
  'partitioned', 'encodeValue', 'strictPercentEncoding', 'maxValueBytes',
  'maxSerializedBytes', 'allowIpLiteral', 'additionalPublicSuffixes'
];
const DELETE_OPTION_KEYS = SERIALIZE_OPTION_KEYS.filter((key) => key !== 'maxAge' && key !== 'expires');
const PARSE_OPTION_KEYS = [
  'maxHeaderBytes', 'maxCookies', 'maxCookieBytes', 'duplicatePolicy',
  'decodeValues', 'strictPercentEncoding'
];
const SIGN_OPTION_KEYS = [
  'maxAge', 'now', 'minSecretBytes', 'allowWeakKeysForTests',
  'maxValueBytes', 'maxSignedBytes'
];
const VERIFY_OPTION_KEYS = [
  'now', 'minSecretBytes', 'allowWeakKeysForTests',
  'maxValueBytes', 'maxSignedBytes'
];
const GUARD_SIGN_OPTION_KEYS = SIGN_OPTION_KEYS.concat(['keyOrKeyring']);
const GUARD_VERIFY_OPTION_KEYS = VERIFY_OPTION_KEYS.concat(['keyOrKeyring']);
const GUARD_OPTION_KEYS = ['serialize', 'delete', 'parse', 'sign', 'verify', 'keyOrKeyring'];

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function byteLength(text) {
  return Buffer.byteLength(text, 'utf8');
}

function copyDetailNumber(target, source, key) {
  if (Number.isSafeInteger(source[key])) target[key] = source[key];
}

export class CookieCageError extends Error {
  constructor(code, reason, details = {}) {
    super(String(code) + ': ' + String(reason));
    this.name = 'CookieCageError';
    this.code = String(code);
    this.reason = String(reason);
    const source = isPlainObject(details) ? details : {};
    if (typeof source.field === 'string') this.field = source.field;
    if (typeof source.keyId === 'string' && KEY_ID_RE.test(source.keyId)) this.keyId = source.keyId;
    copyDetailNumber(this, source, 'limit');
    copyDetailNumber(this, source, 'actual');
    copyDetailNumber(this, source, 'index');
  }

  toJSON() {
    const output = {
      name: this.name,
      code: this.code,
      reason: this.reason,
      message: this.message
    };
    if (this.field !== undefined) output.field = this.field;
    if (this.keyId !== undefined) output.keyId = this.keyId;
    if (this.limit !== undefined) output.limit = this.limit;
    if (this.actual !== undefined) output.actual = this.actual;
    if (this.index !== undefined) output.index = this.index;
    return output;
  }
}

function fail(code, reason, details) {
  throw new CookieCageError(code, reason, details);
}

function assertNoReservedKeys(object, label) {
  for (const key of Object.keys(object)) {
    if (RESERVED_KEYS.has(key)) {
      fail(CODE.PROTOTYPE_KEY, label + ' contains a reserved prototype key', { field: key });
    }
  }
}

function readOptions(options, label, allowedKeys) {
  if (options === undefined) return {};
  if (!isPlainObject(options)) {
    fail(CODE.OPTIONS, label + ' must be a plain object');
  }
  assertNoReservedKeys(options, label);
  for (const key of Object.keys(options)) {
    if (!allowedKeys.includes(key)) {
      fail(CODE.OPTIONS, label + ' contains an unknown option', { field: key });
    }
  }
  return options;
}

function validateHeaderText(text, field) {
  if (typeof text !== 'string') {
    fail(CODE.INVALID_INPUT, field + ' must be a string', { field });
  }
  if (ASCII_PRINTABLE_RE.test(text)) return;
  if (CRLF_RE.test(text)) {
    fail(CODE.CRLF, field + ' contains a CR or LF character', { field });
  }
  if (CONTROL_RE.test(text)) {
    fail(CODE.CONTROL_CHARACTER, field + ' contains a control character', { field });
  }
  if (NON_ASCII_RE.test(text)) {
    fail(CODE.NON_ASCII, field + ' contains a non-ASCII character', { field });
  }
}

function validateCookieName(name, field = 'name') {
  validateHeaderText(name, field);
  if (name.length === 0) {
    fail(CODE.NAME, 'cookie name must not be empty', { field });
  }
  if (!TOKEN_RE.test(name)) {
    fail(CODE.NAME, 'cookie name is not an RFC 6265 token', { field });
  }
  if (RESERVED_KEYS.has(name)) {
    fail(CODE.PROTOTYPE_KEY, 'cookie name is a reserved prototype key', { field });
  }
  return name;
}

function asciiStartsWithIgnoreCase(value, prefix) {
  return value.length >= prefix.length && value.slice(0, prefix.length).toLowerCase() === prefix;
}

function validatePercentEncoding(text, field) {
  let index = text.indexOf('%');
  while (index !== -1) {
    if (index + 2 >= text.length) {
      fail(CODE.ENCODING, field + ' contains a truncated percent escape', { field });
    }
    const hex = text.slice(index + 1, index + 3);
    if (!/^[0-9A-Fa-f]{2}$/.test(hex)) {
      fail(CODE.ENCODING, field + ' contains a malformed percent escape', { field });
    }
    const byte = parseInt(hex, 16);
    if (byte <= 0x1F || byte === 0x7F) {
      fail(CODE.CONTROL_CHARACTER, field + ' contains a percent-encoded control character', { field });
    }
    index = text.indexOf('%', index + 3);
  }
}

function isCookieOctetByte(byte) {
  return byte === 0x21 ||
    (byte >= 0x23 && byte <= 0x2B) ||
    (byte >= 0x2D && byte <= 0x3A) ||
    (byte >= 0x3C && byte <= 0x5B) ||
    (byte >= 0x5D && byte <= 0x7E);
}

function percentEncodeUtf8(text) {
  const bytes = Buffer.from(text, 'utf8');
  let output = '';
  for (const byte of bytes) {
    if (byte !== 0x25 && isCookieOctetByte(byte)) {
      output += String.fromCharCode(byte);
    } else {
      output += '%' + HEX[(byte >> 4) & 0xF] + HEX[byte & 0xF];
    }
  }
  return output;
}

function validateCookieValue(value, field, options) {
  if (typeof value !== 'string') {
    fail(CODE.INVALID_INPUT, field + ' must be a string', { field });
  }
  const inputBytes = options.asciiAlreadyValidated ? value.length : byteLength(value);
  if (inputBytes > options.maxValueBytes) {
    fail(CODE.LIMIT_EXCEEDED, field + ' exceeds the configured value byte limit', {
      field,
      limit: options.maxValueBytes,
      actual: inputBytes
    });
  }

  let output = value;
  if (options.encodeValue) {
    if (CONTROL_RE.test(value)) {
      if (CRLF_RE.test(value)) {
        fail(CODE.CRLF, field + ' contains a CR or LF character', { field });
      }
      fail(CODE.CONTROL_CHARACTER, field + ' contains a control character', { field });
    }
    if (UNPAIRED_SURROGATE_RE.test(value)) {
      fail(CODE.ENCODING, field + ' contains an unpaired surrogate and cannot be encoded as UTF-8', { field });
    }
    output = percentEncodeUtf8(value);
  } else if (!COOKIE_OCTET_RE.test(value)) {
    if (CRLF_RE.test(value)) {
      fail(CODE.CRLF, field + ' contains a CR or LF character', { field });
    }
    if (CONTROL_RE.test(value)) {
      fail(CODE.CONTROL_CHARACTER, field + ' contains a control character', { field });
    }
    if (NON_ASCII_RE.test(value)) {
      fail(CODE.NON_ASCII, field + ' contains a non-ASCII character', { field });
    }
    fail(CODE.VALUE, field + ' is not valid RFC 6265 cookie-octet data', { field });
  }

  if (options.strictPercentEncoding) validatePercentEncoding(output, field);
  if (output.length > options.maxValueBytes) {
    fail(CODE.LIMIT_EXCEEDED, field + ' exceeds the configured encoded byte limit', {
      field,
      limit: options.maxValueBytes,
      actual: output.length
    });
  }
  return output;
}

function readBoolean(options, key, defaultValue) {
  if (!hasOwn(options, key) || options[key] === undefined) return defaultValue;
  if (typeof options[key] !== 'boolean') {
    fail(CODE.OPTIONS, key + ' must be a boolean', { field: key });
  }
  return options[key];
}

function readLimit(options, key, defaultValue, maximum) {
  if (!hasOwn(options, key) || options[key] === undefined) return defaultValue;
  const value = options[key];
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    fail(CODE.OPTIONS, key + ' must be a safe positive integer within the supported range', { field: key });
  }
  return value;
}

function normalizeSameSite(value) {
  if (value === undefined) return 'Lax';
  if (typeof value !== 'string') {
    fail(CODE.SAMESITE, 'sameSite must be Strict, Lax or None', { field: 'sameSite' });
  }
  const lower = value.toLowerCase();
  if (lower === 'strict') return 'Strict';
  if (lower === 'lax') return 'Lax';
  if (lower === 'none') return 'None';
  fail(CODE.SAMESITE, 'sameSite must be Strict, Lax or None', { field: 'sameSite' });
}

function normalizeAdditionalPublicSuffixes(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 100) {
    fail(CODE.OPTIONS, 'additionalPublicSuffixes must be an array of at most 100 entries', { field: 'additionalPublicSuffixes' });
  }
  const output = [];
  for (let index = 0; index < value.length; index += 1) {
    const suffix = value[index];
    if (typeof suffix !== 'string') {
      fail(CODE.OPTIONS, 'additionalPublicSuffixes entries must be strings', { field: 'additionalPublicSuffixes', index });
    }
    validateHeaderText(suffix, 'additionalPublicSuffixes');
    if (suffix.trim() !== suffix || suffix.length === 0 || suffix.endsWith('.')) {
      fail(CODE.OPTIONS, 'additionalPublicSuffixes entries must be canonical DNS names', { field: 'additionalPublicSuffixes', index });
    }
    const normalized = suffix.toLowerCase().replace(/^\.+/, '');
    const labels = normalized.split('.');
    if (normalized.length === 0 || labels.some((label) => !DNS_LABEL_RE.test(label))) {
      fail(CODE.OPTIONS, 'additionalPublicSuffixes entries must be valid DNS names', { field: 'additionalPublicSuffixes', index });
    }
    output.push(normalized);
  }
  return output;
}

function ipv4Parts(text) {
  if (!IPV4_SHAPE_RE.test(text)) return null;
  const parts = text.split('.').map((part) => {
    if (part.length > 1 && part.startsWith('0')) return Number.NaN;
    return Number(part);
  });
  return parts;
}

function validateDomain(domain, allowIpLiteral, additionalPublicSuffixes) {
  validateHeaderText(domain, 'domain');
  if (domain.length === 0) {
    fail(CODE.DOMAIN, 'domain must not be empty', { field: 'domain' });
  }
  if (domain.trim() !== domain) {
    fail(CODE.DOMAIN, 'domain must not have leading or trailing whitespace', { field: 'domain' });
  }
  let normalized = domain.toLowerCase();
  if (normalized.startsWith('.')) normalized = normalized.slice(1);
  if (normalized.length === 0 || normalized.endsWith('.')) {
    fail(CODE.DOMAIN, 'domain must not be empty or end in a root dot', { field: 'domain' });
  }
  if (normalized.length > 253) {
    fail(CODE.DOMAIN, 'domain exceeds the DNS name length limit', { field: 'domain', limit: 253, actual: normalized.length });
  }

  const ipv4 = ipv4Parts(normalized);
  if (ipv4 !== null) {
    const valid = ipv4.every((part) => Number.isInteger(part) && part >= 0 && part <= 255);
    if (!valid) {
      fail(CODE.DOMAIN, 'domain is a malformed IPv4 literal', { field: 'domain' });
    }
    if (!allowIpLiteral) {
      fail(CODE.DOMAIN, 'domain IP literals are not allowed by default', { field: 'domain' });
    }
    return normalized;
  }
  if (normalized.includes(':') || normalized.includes('[') || normalized.includes(']')) {
    fail(CODE.DOMAIN, 'IPv6 literals are not valid cookie Domain values in this library', { field: 'domain' });
  }

  const labels = normalized.split('.');
  if (labels.some((label) => label.length === 0 || label.length > 63 || !DNS_LABEL_RE.test(label))) {
    fail(CODE.DOMAIN, 'domain contains an invalid DNS label', { field: 'domain' });
  }
  if (NUMERIC_LABEL_RE.test(labels[labels.length - 1])) {
    fail(CODE.DOMAIN, 'domain ends in a number, which browsers read as an IPv4 address', { field: 'domain' });
  }
  if (labels.length < 2) {
    fail(CODE.DOMAIN, 'domain must not be a bare top-level or single-label name', { field: 'domain' });
  }
  if (COMMON_PUBLIC_SUFFIXES.has(normalized) || additionalPublicSuffixes.includes(normalized)) {
    fail(CODE.DOMAIN, 'domain is a public suffix and cannot receive cookies safely', { field: 'domain' });
  }
  return normalized;
}

function validatePath(path, strictPercentEncoding) {
  validateHeaderText(path, 'path');
  if (!path.startsWith('/')) {
    fail(CODE.PATH, 'path must start with /', { field: 'path' });
  }
  if (path.includes(';')) {
    fail(CODE.PATH, 'path must not contain a semicolon', { field: 'path' });
  }
  if (!COOKIE_OCTET_RE.test(path)) {
    fail(CODE.PATH, 'path is not valid RFC 6265 cookie-octet data', { field: 'path' });
  }
  if (strictPercentEncoding) validatePercentEncoding(path, 'path');
  return path;
}

function readMaxAge(value) {
  if (value === undefined) return undefined;
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_MAX_AGE_SECONDS) {
    fail(CODE.MAX_AGE, 'maxAge must be an integer from 0 to 34560000 seconds', { field: 'maxAge' });
  }
  return value;
}

function pad2(number) {
  return String(number).padStart(2, '0');
}

function formatImfFixdate(date) {
  const year = date.getUTCFullYear();
  if (!Number.isInteger(year) || year < 0 || year > 9999) {
    fail(CODE.EXPIRES, 'expires must have a year from 0000 to 9999 for IMF-fixdate output', { field: 'expires' });
  }
  return DAY_NAMES[date.getUTCDay()] + ', ' +
    pad2(date.getUTCDate()) + ' ' +
    MONTH_NAMES[date.getUTCMonth()] + ' ' +
    String(year).padStart(4, '0') + ' ' +
    pad2(date.getUTCHours()) + ':' +
    pad2(date.getUTCMinutes()) + ':' +
    pad2(date.getUTCSeconds()) + ' GMT';
}

function readExpires(value) {
  if (value === undefined) return undefined;
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    fail(CODE.EXPIRES, 'expires must be a valid finite Date object', { field: 'expires' });
  }
  return formatImfFixdate(value);
}

function serializeOptions(input) {
  const options = readOptions(input, 'serializeCookie options', SERIALIZE_OPTION_KEYS);
  return {
    domain: hasOwn(options, 'domain') ? options.domain : undefined,
    path: hasOwn(options, 'path') ? options.path : undefined,
    maxAge: hasOwn(options, 'maxAge') ? options.maxAge : undefined,
    expires: hasOwn(options, 'expires') ? options.expires : undefined,
    httpOnly: readBoolean(options, 'httpOnly', true),
    secure: readBoolean(options, 'secure', true),
    sameSite: normalizeSameSite(hasOwn(options, 'sameSite') ? options.sameSite : undefined),
    partitioned: readBoolean(options, 'partitioned', false),
    encodeValue: readBoolean(options, 'encodeValue', false),
    strictPercentEncoding: readBoolean(options, 'strictPercentEncoding', true),
    maxValueBytes: readLimit(options, 'maxValueBytes', DEFAULT_MAX_VALUE_BYTES, MAX_CONFIG_LIMIT),
    maxSerializedBytes: readLimit(options, 'maxSerializedBytes', DEFAULT_MAX_SERIALIZED_BYTES, MAX_CONFIG_LIMIT),
    allowIpLiteral: readBoolean(options, 'allowIpLiteral', false),
    additionalPublicSuffixes: normalizeAdditionalPublicSuffixes(hasOwn(options, 'additionalPublicSuffixes') ? options.additionalPublicSuffixes : undefined)
  };
}

export function serializeCookie(name, value, inputOptions) {
  const options = serializeOptions(inputOptions);
  validateCookieName(name);

  let domain;
  if (options.domain !== undefined) {
    if (typeof options.domain !== 'string') {
      fail(CODE.INVALID_INPUT, 'domain must be a string', { field: 'domain' });
    }
    domain = validateDomain(options.domain, options.allowIpLiteral, options.additionalPublicSuffixes);
  }

  let path = DEFAULT_PATH;
  if (options.path !== undefined) {
    if (typeof options.path !== 'string') {
      fail(CODE.INVALID_INPUT, 'path must be a string', { field: 'path' });
    }
    path = validatePath(options.path, options.strictPercentEncoding);
  }

  const maxAge = readMaxAge(options.maxAge);
  const expires = readExpires(options.expires);
  const encodedValue = validateCookieValue(value, 'value', options);

  if (asciiStartsWithIgnoreCase(name, '__host-')) {
    if (!secureIsTrue(options.secure) || path !== '/' || domain !== undefined) {
      fail(CODE.PREFIX, '__Host- cookies require Secure, Path=/ and no Domain attribute', { field: 'name' });
    }
  }
  if (asciiStartsWithIgnoreCase(name, '__secure-') && !secureIsTrue(options.secure)) {
    fail(CODE.PREFIX, '__Secure- cookies require the Secure attribute', { field: 'name' });
  }
  if (options.sameSite === 'None' && !secureIsTrue(options.secure)) {
    fail(CODE.SAMESITE, 'SameSite=None cookies require the Secure attribute', { field: 'sameSite' });
  }
  if (options.partitioned && !secureIsTrue(options.secure)) {
    fail(CODE.PARTITIONED, 'Partitioned cookies require the Secure attribute', { field: 'partitioned' });
  }

  let output = name + '=' + encodedValue;
  if (domain !== undefined) output += '; Domain=' + domain;
  output += '; Path=' + path;
  if (maxAge !== undefined) output += '; Max-Age=' + String(maxAge);
  if (expires !== undefined) output += '; Expires=' + expires;
  if (options.httpOnly) output += '; HttpOnly';
  if (options.secure) output += '; Secure';
  output += '; SameSite=' + options.sameSite;
  if (options.partitioned) output += '; Partitioned';

  if (output.length > options.maxSerializedBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'serialized cookie exceeds the configured byte limit', {
      limit: options.maxSerializedBytes,
      actual: output.length
    });
  }
  return output;
}

function secureIsTrue(value) {
  return value === true;
}

export function deleteCookie(name, inputOptions) {
  const options = readOptions(inputOptions, 'deleteCookie options', DELETE_OPTION_KEYS);
  const merged = {};
  for (const key of Object.keys(options)) merged[key] = options[key];
  merged.maxAge = 0;
  merged.expires = new Date(0);
  return serializeCookie(name, '', merged);
}

function decodePercentEncoded(text, field) {
  validatePercentEncoding(text, field);
  const bytes = [];
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === '%') {
      bytes.push(parseInt(text.slice(index + 1, index + 3), 16));
      index += 2;
    } else {
      bytes.push(text.charCodeAt(index));
    }
  }
  let decoded;
  try {
    decoded = UTF8_DECODER.decode(new Uint8Array(bytes));
  } catch {
    fail(CODE.ENCODING, field + ' contains percent-encoded bytes that are not valid UTF-8', { field });
  }
  if (CRLF_RE.test(decoded)) {
    fail(CODE.CRLF, field + ' decodes to a CR or LF character', { field });
  }
  if (CONTROL_RE.test(decoded)) {
    fail(CODE.CONTROL_CHARACTER, field + ' decodes to a control character', { field });
  }
  return decoded;
}

function parseOptions(input) {
  const options = readOptions(input, 'parseCookieHeader options', PARSE_OPTION_KEYS);
  const duplicatePolicy = hasOwn(options, 'duplicatePolicy') && options.duplicatePolicy !== undefined ? options.duplicatePolicy : 'reject';
  if (duplicatePolicy !== 'reject' && duplicatePolicy !== 'first' && duplicatePolicy !== 'last') {
    fail(CODE.OPTIONS, 'duplicatePolicy must be reject, first or last', { field: 'duplicatePolicy' });
  }
  return {
    maxHeaderBytes: readLimit(options, 'maxHeaderBytes', DEFAULT_MAX_HEADER_BYTES, MAX_CONFIG_LIMIT),
    maxCookies: readLimit(options, 'maxCookies', DEFAULT_MAX_COOKIES, 1000),
    maxCookieBytes: readLimit(options, 'maxCookieBytes', DEFAULT_MAX_COOKIE_BYTES, 65536),
    duplicatePolicy,
    decodeValues: readBoolean(options, 'decodeValues', false),
    strictPercentEncoding: readBoolean(options, 'strictPercentEncoding', true)
  };
}

function parseCookieValue(rawValue, options) {
  let inner = rawValue;
  let quoted = false;
  if (rawValue.startsWith('"') || rawValue.endsWith('"')) {
    if (rawValue.length < 2 || !rawValue.startsWith('"') || !rawValue.endsWith('"')) {
      fail(CODE.VALUE, 'cookie value has mismatched quotes', { field: 'value' });
    }
    quoted = true;
    inner = rawValue.slice(1, -1);
  }
  const validated = validateCookieValue(inner, 'value', {
    encodeValue: false,
    strictPercentEncoding: options.strictPercentEncoding || options.decodeValues,
    maxValueBytes: options.maxCookieBytes,
    asciiAlreadyValidated: true
  });
  const value = options.decodeValues ? decodePercentEncoded(validated, 'value') : validated;
  return quoted ? '"' + value + '"' : value;
}

export function parseCookieHeader(header, inputOptions) {
  const options = parseOptions(inputOptions);
  if (typeof header !== 'string') {
    fail(CODE.INVALID_INPUT, 'header must be a string', { field: 'header' });
  }
  if (header.length > options.maxHeaderBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'Cookie header exceeds the configured byte limit', {
      field: 'header',
      limit: options.maxHeaderBytes,
      actual: header.length
    });
  }
  validateHeaderText(header, 'header');
  if (header.length === 0) {
    fail(CODE.PARSE, 'Cookie header must contain at least one cookie pair', { field: 'header' });
  }

  const segments = header.split(';');
  if (segments.length > options.maxCookies) {
    fail(CODE.LIMIT_EXCEEDED, 'Cookie header exceeds the configured cookie count', {
      field: 'header',
      limit: options.maxCookies,
      actual: segments.length
    });
  }

  const output = Object.create(null);
  for (let index = 0; index < segments.length; index += 1) {
    const rawSegment = segments[index];
    let contentStart = 0;
    while (contentStart < rawSegment.length && rawSegment.charCodeAt(contentStart) === 32) contentStart += 1;
    const segment = contentStart === 0 ? rawSegment : rawSegment.slice(contentStart);
    if (segment.length === 0) {
      fail(CODE.PARSE, 'Cookie header contains an empty cookie segment', { field: 'header', index });
    }
    if (segment.length > options.maxCookieBytes) {
      fail(CODE.LIMIT_EXCEEDED, 'cookie segment exceeds the configured byte limit', {
        field: 'cookie',
        limit: options.maxCookieBytes,
        actual: segment.length,
        index
      });
    }
    const equals = segment.indexOf('=');
    if (equals <= 0) {
      fail(CODE.PARSE, 'cookie segment must contain a non-empty name followed by =', { field: 'cookie', index });
    }
    const name = segment.slice(0, equals);
    validateCookieName(name);
    const value = parseCookieValue(segment.slice(equals + 1), options);

    if (hasOwn(output, name)) {
      if (options.duplicatePolicy === 'reject') {
        fail(CODE.DUPLICATE, 'Cookie header contains a duplicate cookie name', { field: name, index });
      }
      if (options.duplicatePolicy === 'first') continue;
    }
    output[name] = value;
  }
  return output;
}

function signOptions(input, verifyMode = false) {
  const keys = verifyMode ? VERIFY_OPTION_KEYS : SIGN_OPTION_KEYS;
  const label = verifyMode ? 'verifyCookieValue options' : 'signCookieValue options';
  const options = readOptions(input, label, keys);
  const allowWeakKeysForTests = readBoolean(options, 'allowWeakKeysForTests', false);
  const minSecretBytes = hasOwn(options, 'minSecretBytes') && options.minSecretBytes !== undefined
    ? readLimit(options, 'minSecretBytes', DEFAULT_MIN_SECRET_BYTES, 1024)
    : (allowWeakKeysForTests ? 1 : DEFAULT_MIN_SECRET_BYTES);
  let maxAge;
  if (!verifyMode && hasOwn(options, 'maxAge') && options.maxAge !== undefined) {
    if (!Number.isSafeInteger(options.maxAge) || options.maxAge < 1 || options.maxAge > MAX_MAX_AGE_SECONDS) {
      fail(CODE.MAX_AGE, 'signing maxAge must be an integer from 1 to 34560000 seconds', { field: 'maxAge' });
    }
    maxAge = options.maxAge;
  }
  return {
    maxAge,
    now: hasOwn(options, 'now') ? options.now : undefined,
    minSecretBytes,
    allowWeakKeysForTests,
    maxValueBytes: readLimit(options, 'maxValueBytes', DEFAULT_MAX_VALUE_BYTES, 65536),
    maxSignedBytes: readLimit(options, 'maxSignedBytes', DEFAULT_MAX_SIGNED_BYTES, 65536)
  };
}

function normalizeSecret(secret, index) {
  let buffer;
  if (typeof secret === 'string') {
    if (secret.length === 0) {
      fail(CODE.WEAK_KEY, 'secret must not be empty', { index });
    }
    if (secret.trim() !== secret) {
      fail(CODE.WEAK_KEY, 'secret must not have leading or trailing whitespace', { index });
    }
    buffer = Buffer.from(secret, 'utf8');
  } else if (secret instanceof Uint8Array) {
    if (secret.length === 0) {
      fail(CODE.WEAK_KEY, 'secret must not be empty', { index });
    }
    buffer = Buffer.from(secret);
  } else {
    fail(CODE.KEYRING, 'key secret must be a string or Uint8Array', { index });
  }
  return buffer;
}

function repeatsShorterText(text) {
  for (let size = 1; size <= text.length / 2; size += 1) {
    if (text.length % size === 0 && text.slice(size) === text.slice(0, -size)) return true;
  }
  return false;
}

function validateSecretStrength(buffer, options, index) {
  const minimum = options.allowWeakKeysForTests ? options.minSecretBytes : Math.max(DEFAULT_MIN_SECRET_BYTES, options.minSecretBytes);
  if (buffer.length < minimum) {
    fail(CODE.WEAK_KEY, 'secret is shorter than the required minimum length', {
      limit: minimum,
      actual: buffer.length,
      index
    });
  }
  if (options.allowWeakKeysForTests) return;

  const distinct = new Set(buffer).size;
  if (distinct < 8) {
    fail(CODE.WEAK_KEY, 'secret does not contain enough byte diversity', { index });
  }
  const printable = buffer.toString('utf8').toLowerCase();
  if (repeatsShorterText(printable.replace(/[\s_.-]+/g, ''))) {
    fail(CODE.WEAK_KEY, 'secret repeats a shorter text', { index });
  }
  if (PLACEHOLDER_SECRET_RE.test(printable)) {
    fail(CODE.WEAK_KEY, 'secret appears to be a placeholder or weak well-known value', { index });
  }
}

function normalizeKeyring(keyOrKeyring, options) {
  let entries;
  if (typeof keyOrKeyring === 'string' || keyOrKeyring instanceof Uint8Array) {
    entries = [{ id: 'k1', secret: keyOrKeyring }];
  } else {
    if (!isPlainObject(keyOrKeyring)) {
      fail(CODE.KEYRING, 'keyOrKeyring must be a secret or a keyring object');
    }
    assertNoReservedKeys(keyOrKeyring, 'keyring');
    for (const key of Object.keys(keyOrKeyring)) {
      if (key !== 'keys') fail(CODE.KEYRING, 'keyring contains an unknown property', { field: key });
    }
    const keyList = hasOwn(keyOrKeyring, 'keys') ? keyOrKeyring.keys : undefined;
    if (!Array.isArray(keyList) || keyList.length === 0) {
      fail(CODE.KEYRING, 'keyring keys must be a non-empty array');
    }
    if (keyList.length > MAX_KEYRING_KEYS) {
      fail(CODE.KEYRING, 'keyring exceeds the maximum active key count', { limit: MAX_KEYRING_KEYS, actual: keyList.length });
    }
    entries = keyList;
  }

  const seen = new Set();
  const keys = [];
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    if (!isPlainObject(entry)) {
      fail(CODE.KEYRING, 'keyring entries must be plain objects', { index });
    }
    assertNoReservedKeys(entry, 'keyring entry');
    for (const key of Object.keys(entry)) {
      if (key !== 'id' && key !== 'secret') fail(CODE.KEYRING, 'keyring entry contains an unknown property', { field: key, index });
    }
    const entryId = hasOwn(entry, 'id') ? entry.id : undefined;
    const entrySecret = hasOwn(entry, 'secret') ? entry.secret : undefined;
    if (typeof entryId !== 'string' || !KEY_ID_RE.test(entryId) || RESERVED_KEYS.has(entryId)) {
      fail(CODE.KEYRING, 'key id must be a URL-safe token of 1 to 64 characters', { index });
    }
    if (seen.has(entryId)) {
      fail(CODE.KEYRING, 'keyring contains a duplicate key id', { keyId: entryId, index });
    }
    seen.add(entryId);
    const secret = normalizeSecret(entrySecret, index);
    validateSecretStrength(secret, options, index);
    keys.push(Object.freeze({ id: entryId, secret }));
  }
  return Object.freeze({ keys: Object.freeze(keys) });
}

function readNow(value) {
  if (value === undefined) return Date.now();
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime()) || value.getTime() < 0) {
      fail(CODE.OPTIONS, 'now Date must be finite and not before the Unix epoch', { field: 'now' });
    }
    return Math.floor(value.getTime());
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    fail(CODE.OPTIONS, 'now must be a nonnegative safe integer millisecond timestamp or a valid Date', { field: 'now' });
  }
  return value;
}

function encodeBase64Url(buffer) {
  return buffer.toString('base64url');
}

function isCanonicalBase64Url(text) {
  if (!BASE64URL_RE.test(text) || text.length % 4 === 1) return false;
  const remainder = text.length % 4;
  if (remainder === 0) return true;
  const lastBits = BASE64URL_ALPHABET.indexOf(text[text.length - 1]);
  return remainder === 2 ? (lastBits & 0x0F) === 0 : (lastBits & 0x03) === 0;
}

function decodeBase64Url(text, field) {
  if (!isCanonicalBase64Url(text)) {
    fail(CODE.ENCODING, field + ' is not valid canonical unpadded base64url', { field });
  }
  return Buffer.from(text, 'base64url');
}

function macInput(name, keyId, expiresAt, payload) {
  return 'cookiecage-v1\n' + name + '\n' + keyId + '\n' + String(expiresAt) + '\n' + payload;
}

function macFor(secret, name, keyId, expiresAt, payload) {
  return createHmac('sha256', secret).update(macInput(name, keyId, expiresAt, payload), 'utf8').digest();
}

function signWithKeyring(name, value, keyring, options) {
  validateCookieName(name);
  if (typeof value !== 'string') {
    fail(CODE.INVALID_INPUT, 'value must be a string', { field: 'value' });
  }
  if (UNPAIRED_SURROGATE_RE.test(value)) {
    fail(CODE.ENCODING, 'value contains an unpaired surrogate and cannot be encoded as UTF-8', { field: 'value' });
  }
  const valueBytes = byteLength(value);
  if (valueBytes > options.maxValueBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'value exceeds the configured signing byte limit', {
      field: 'value',
      limit: options.maxValueBytes,
      actual: valueBytes
    });
  }

  const now = readNow(options.now);
  let expiresAt = 0;
  if (options.maxAge !== undefined) {
    expiresAt = now + options.maxAge * 1000;
    if (!Number.isSafeInteger(expiresAt)) {
      fail(CODE.EXPIRES, 'signing expiration exceeds the safe timestamp range', { field: 'maxAge' });
    }
  }

  const key = keyring.keys[0];
  const payload = encodeBase64Url(Buffer.from(value, 'utf8'));
  const mac = encodeBase64Url(macFor(key.secret, name, key.id, expiresAt, payload));
  const signed = 'v1.' + key.id + '.' + String(expiresAt) + '.' + payload + '.' + mac;
  if (signed.length > options.maxSignedBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'signed value exceeds the configured byte limit', {
      limit: options.maxSignedBytes,
      actual: signed.length
    });
  }
  return signed;
}

export function signCookieValue(name, value, keyOrKeyring, inputOptions) {
  const options = signOptions(inputOptions, false);
  const keyring = normalizeKeyring(keyOrKeyring, options);
  return signWithKeyring(name, value, keyring, options);
}

function decodeUtf8Fatal(bytes, field) {
  try {
    return UTF8_DECODER.decode(bytes);
  } catch {
    fail(CODE.ENCODING, field + ' is not valid UTF-8', { field });
  }
}

function parseSignedValue(signedValue, options) {
  if (typeof signedValue !== 'string') {
    fail(CODE.INVALID_INPUT, 'signedValue must be a string', { field: 'signedValue' });
  }
  if (signedValue.length > options.maxSignedBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'signed value exceeds the configured byte limit', {
      field: 'signedValue',
      limit: options.maxSignedBytes,
      actual: signedValue.length
    });
  }
  validateHeaderText(signedValue, 'signedValue');
  const parts = signedValue.split('.');
  if (parts.length !== 5 || parts[0] !== 'v1') {
    fail(CODE.SIGNATURE, 'signed value does not use the cookiecage v1 format', { field: 'signedValue' });
  }
  const keyId = parts[1];
  if (!KEY_ID_RE.test(keyId)) {
    fail(CODE.SIGNATURE, 'signed value contains an invalid key id', { field: 'signedValue' });
  }
  if (!EXPIRY_RE.test(parts[2])) {
    fail(CODE.SIGNATURE, 'signed value contains an invalid expiration field', { field: 'signedValue' });
  }
  const expiresAt = Number(parts[2]);
  if (!Number.isSafeInteger(expiresAt) || String(expiresAt) !== parts[2]) {
    fail(CODE.SIGNATURE, 'signed value expiration is outside the safe timestamp range or is not canonical', { field: 'signedValue' });
  }
  const payload = parts[3];
  const macText = parts[4];
  if (!isCanonicalBase64Url(payload) || !isCanonicalBase64Url(macText)) {
    fail(CODE.SIGNATURE, 'signed value contains malformed or noncanonical base64url data', { field: 'signedValue' });
  }
  const mac = decodeBase64Url(macText, 'signedValue');
  if (mac.length !== 32) {
    fail(CODE.SIGNATURE, 'signed value contains a wrong-length HMAC-SHA256 tag', {
      field: 'signedValue',
      limit: 32,
      actual: mac.length
    });
  }
  return { keyId, expiresAt, payload, mac };
}

function verifyWithKeyring(name, signedValue, keyring, options) {
  validateCookieName(name);
  const parsed = parseSignedValue(signedValue, options);

  let matchedIndex = -1;
  for (let index = 0; index < keyring.keys.length; index += 1) {
    const key = keyring.keys[index];
    const expected = macFor(key.secret, name, parsed.keyId, parsed.expiresAt, parsed.payload);
    const equal = timingSafeEqual(expected, parsed.mac);
    if (equal && key.id === parsed.keyId && matchedIndex === -1) matchedIndex = index;
  }
  if (matchedIndex === -1) {
    fail(CODE.SIGNATURE, 'signed value failed HMAC-SHA256 verification', { field: 'signedValue', keyId: parsed.keyId });
  }

  const now = readNow(options.now);
  if (parsed.expiresAt !== 0 && now >= parsed.expiresAt) {
    fail(CODE.EXPIRED, 'signed cookie value is expired', {
      field: 'signedValue',
      keyId: parsed.keyId,
      limit: parsed.expiresAt,
      actual: now
    });
  }

  const payloadBytes = decodeBase64Url(parsed.payload, 'payload');
  if (payloadBytes.length > options.maxValueBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'signed payload exceeds the configured value byte limit', {
      field: 'payload',
      limit: options.maxValueBytes,
      actual: payloadBytes.length
    });
  }
  const value = decodeUtf8Fatal(payloadBytes, 'payload');
  const result = Object.create(null);
  result.value = value;
  result.keyId = parsed.keyId;
  result.rotated = matchedIndex !== 0;
  result.expiresAt = parsed.expiresAt === 0 ? null : parsed.expiresAt;
  return Object.freeze(result);
}

export function verifyCookieValue(name, signedValue, keyOrKeyring, inputOptions) {
  const options = signOptions(inputOptions, true);
  const keyring = normalizeKeyring(keyOrKeyring, options);
  return verifyWithKeyring(name, signedValue, keyring, options);
}

function mergePlainOptions(base, overrides, label, allowedKeys) {
  const first = readOptions(base, label, allowedKeys);
  const second = readOptions(overrides, label, allowedKeys);
  const output = {};
  for (const key of Object.keys(first)) output[key] = first[key];
  for (const key of Object.keys(second)) output[key] = second[key];
  return output;
}

function copyGuardDefaults(input, label, allowedKeys) {
  const options = readOptions(input, label, allowedKeys);
  const output = {};
  for (const key of Object.keys(options)) {
    const value = options[key];
    if (Array.isArray(value)) output[key] = value.slice();
    else output[key] = value instanceof Date ? new Date(value.getTime()) : value;
  }
  return output;
}

function splitGuardKeyOption(options) {
  const hasKey = hasOwn(options, 'keyOrKeyring') && options.keyOrKeyring !== undefined;
  const keyOrKeyring = hasKey ? options.keyOrKeyring : undefined;
  const rest = {};
  for (const key of Object.keys(options)) {
    if (key !== 'keyOrKeyring') rest[key] = options[key];
  }
  return { hasKey, keyOrKeyring, rest };
}

export function createCookieJarGuard(inputOptions) {
  const options = readOptions(inputOptions, 'createCookieJarGuard options', GUARD_OPTION_KEYS);
  const serializeDefaults = copyGuardDefaults(hasOwn(options, 'serialize') ? options.serialize : undefined, 'guard serialize options', SERIALIZE_OPTION_KEYS);
  const deleteDefaults = copyGuardDefaults(hasOwn(options, 'delete') ? options.delete : undefined, 'guard delete options', DELETE_OPTION_KEYS);
  const parseDefaults = copyGuardDefaults(hasOwn(options, 'parse') ? options.parse : undefined, 'guard parse options', PARSE_OPTION_KEYS);
  const signDefaults = copyGuardDefaults(hasOwn(options, 'sign') ? options.sign : undefined, 'guard sign options', GUARD_SIGN_OPTION_KEYS);
  const verifyDefaults = copyGuardDefaults(hasOwn(options, 'verify') ? options.verify : undefined, 'guard verify options', GUARD_VERIFY_OPTION_KEYS);

  let configuredKeyring = null;
  if (hasOwn(options, 'keyOrKeyring') && options.keyOrKeyring !== undefined) {
    const defaultSplit = splitGuardKeyOption(signDefaults);
    const strengthOptions = signOptions(defaultSplit.rest, false);
    configuredKeyring = normalizeKeyring(options.keyOrKeyring, strengthOptions);
  }

  function resolveKeyring(split, fallback, strengthOptions) {
    if (split.hasKey) return normalizeKeyring(split.keyOrKeyring, strengthOptions);
    if (fallback !== null) return normalizeKeyring(fallback, strengthOptions);
    fail(CODE.KEYRING, 'cookie jar guard has no keyOrKeyring configured');
  }

  return Object.freeze({
    serialize(name, value, callOptions) {
      const merged = mergePlainOptions(serializeDefaults, callOptions, 'guard serialize options', SERIALIZE_OPTION_KEYS);
      return serializeCookie(name, value, merged);
    },
    delete(name, callOptions) {
      const merged = mergePlainOptions(deleteDefaults, callOptions, 'guard delete options', DELETE_OPTION_KEYS);
      return deleteCookie(name, merged);
    },
    parse(header, callOptions) {
      const merged = mergePlainOptions(parseDefaults, callOptions, 'guard parse options', PARSE_OPTION_KEYS);
      return parseCookieHeader(header, merged);
    },
    sign(name, value, callOptions) {
      const merged = mergePlainOptions(signDefaults, callOptions, 'guard sign options', GUARD_SIGN_OPTION_KEYS);
      const split = splitGuardKeyOption(merged);
      const strength = signOptions(split.rest, false);
      const keyring = resolveKeyring(split, configuredKeyring, strength);
      return signWithKeyring(name, value, keyring, strength);
    },
    verify(name, signedValue, callOptions) {
      const merged = mergePlainOptions(verifyDefaults, callOptions, 'guard verify options', GUARD_VERIFY_OPTION_KEYS);
      const split = splitGuardKeyOption(merged);
      const strength = signOptions(split.rest, true);
      const keyring = resolveKeyring(split, configuredKeyring, strength);
      return verifyWithKeyring(name, signedValue, keyring, strength);
    }
  });
}

const cookiecage = Object.freeze({
  CODE,
  CookieCageError,
  serializeCookie,
  deleteCookie,
  parseCookieHeader,
  signCookieValue,
  verifyCookieValue,
  createCookieJarGuard
});

export default cookiecage;
