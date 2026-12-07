// Encoding helpers, a minimal CBOR decoder, authenticatorData parsing and
// signature verification. Enough to inspect what an authenticator returned
// without pulling in a library.

export const enc = new TextEncoder();
export const dec = new TextDecoder();

export function toBytes(x) {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  if (Array.isArray(x)) return Uint8Array.from(x);
  throw new TypeError('expected BufferSource');
}

export function b64url(buf) {
  let s = '';
  for (const c of toBytes(buf)) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function hex(buf) {
  return Array.from(toBytes(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function ascii(buf) {
  const b = toBytes(buf);
  let end = b.length;
  while (end > 0 && b[end - 1] === 0) end--;
  return dec.decode(b.subarray(0, end));
}

export function equal(a, b) {
  a = toBytes(a);
  b = toBytes(b);
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export function concat(...parts) {
  const bufs = parts.map(toBytes);
  const out = new Uint8Array(bufs.reduce((n, b) => n + b.length, 0));
  let pos = 0;
  for (const b of bufs) {
    out.set(b, pos);
    pos += b.length;
  }
  return out;
}

export async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', toBytes(data)));
}

// The salt the client actually hands to a CTAP2 authenticator's hmac-secret
// extension: SHA-256("WebAuthn PRF" || 0x00 || input).
export function prfToHmacSecretSalt(input) {
  return sha256(concat(enc.encode('WebAuthn PRF'), [0], input));
}

// BufferSources → base64url, recursively. Mirrors the *JSON option/response
// shapes from WebAuthn L3 closely enough to diff by eye.
export function toJSONable(v) {
  if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return b64url(v);
  if (Array.isArray(v)) return v.map(toJSONable);
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = toJSONable(val);
    return out;
  }
  return v;
}

// ---- CBOR (RFC 8949), definite-length subset used by WebAuthn ----

export function cborDecode(input, offset = 0) {
  const bytes = toBytes(input);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = offset;

  function readArg(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return bytes[pos++];
    if (ai === 25) { const v = view.getUint16(pos); pos += 2; return v; }
    if (ai === 26) { const v = view.getUint32(pos); pos += 4; return v; }
    if (ai === 27) { const v = view.getBigUint64(pos); pos += 8; return Number(v); }
    throw new Error(`CBOR: unsupported additional info ${ai} at ${pos - 1}`);
  }

  function item() {
    if (pos >= bytes.length) throw new Error('CBOR: unexpected end of input');
    const ib = bytes[pos++];
    const major = ib >> 5;
    const ai = ib & 0x1f;
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      if (ai === 23) return undefined;
      if (ai === 26) { const v = view.getFloat32(pos); pos += 4; return v; }
      if (ai === 27) { const v = view.getFloat64(pos); pos += 8; return v; }
      throw new Error(`CBOR: unsupported simple/float ${ai}`);
    }
    const arg = readArg(ai);
    switch (major) {
      case 0: return arg;
      case 1: return -1 - arg;
      case 2: { const v = bytes.slice(pos, pos + arg); pos += arg; return v; }
      case 3: { const v = dec.decode(bytes.subarray(pos, pos + arg)); pos += arg; return v; }
      case 4: return Array.from({ length: arg }, item);
      case 5: {
        const m = new Map();
        for (let i = 0; i < arg; i++) m.set(item(), item());
        return m;
      }
      case 6: return { tag: arg, value: item() };
    }
  }

  const value = item();
  return { value, offset: pos };
}

// CBOR Maps → plain objects for display.
export function cborToJSON(v) {
  if (v instanceof Map) {
    const o = {};
    for (const [k, val] of v) o[String(k)] = cborToJSON(val);
    return o;
  }
  if (v instanceof Uint8Array) return { $hex: hex(v) };
  if (Array.isArray(v)) return v.map(cborToJSON);
  return v;
}

// ---- authenticatorData ----

function uuid(b) {
  const h = hex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function parseAuthData(input) {
  const bytes = toBytes(input);
  if (bytes.length < 37) throw new Error(`authenticatorData too short (${bytes.length} bytes)`);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const f = bytes[32];
  const out = {
    rpIdHash: bytes.slice(0, 32),
    flagsByte: f,
    flags: {
      UP: !!(f & 0x01),
      UV: !!(f & 0x04),
      BE: !!(f & 0x08),
      BS: !!(f & 0x10),
      AT: !!(f & 0x40),
      ED: !!(f & 0x80),
    },
    signCount: view.getUint32(33),
  };
  let pos = 37;
  if (out.flags.AT) {
    out.aaguid = uuid(bytes.subarray(pos, pos + 16));
    pos += 16;
    const len = view.getUint16(pos);
    pos += 2;
    out.credentialId = bytes.slice(pos, pos + len);
    pos += len;
    const pk = cborDecode(bytes, pos);
    out.cosePublicKey = pk.value;
    pos = pk.offset;
  }
  if (out.flags.ED) {
    const ext = cborDecode(bytes, pos);
    out.extensions = ext.value;
    pos = ext.offset;
  }
  out.trailingBytes = bytes.length - pos;
  return out;
}

// ---- COSE key → JWK, signature verification ----

export function coseToJwk(cose) {
  const kty = cose.get(1);
  const alg = cose.get(3);
  if (kty === 2 && (alg === -7 || alg === -35)) {
    const [crv, want] = alg === -7 ? ['P-256', 1] : ['P-384', 2];
    if (cose.get(-1) !== want) throw new Error(`alg ${alg} expects EC2 curve ${want} (${crv}), got ${cose.get(-1)}`);
    return { alg, jwk: { kty: 'EC', crv, x: b64url(cose.get(-2)), y: b64url(cose.get(-3)) } };
  }
  if (kty === 7 && ML_DSA[alg]) {
    // AKP key (draft-ietf-cose-dilithium): -1 = raw public key.
    const { name, pubLen } = ML_DSA[alg];
    const pub = cose.get(-1);
    if (!(pub instanceof Uint8Array) || pub.length !== pubLen) {
      throw new Error(`${name} public key must be ${pubLen} bytes, got ${pub?.length}`);
    }
    return { alg, jwk: { kty: 'AKP', alg: name, pub: b64url(pub) } };
  }
  if (kty === 3 && alg === -257) {
    return { alg, jwk: { kty: 'RSA', n: b64url(cose.get(-1)), e: b64url(cose.get(-2)), alg: 'RS256' } };
  }
  if (kty === 1 && alg === -8) {
    return { alg, jwk: { kty: 'OKP', crv: 'Ed25519', x: b64url(cose.get(-2)) } };
  }
  throw new Error(`unsupported COSE key kty=${kty} alg=${alg}`);
}

// ASN.1 DER ECDSA-Sig-Value → raw r||s as WebCrypto expects.
function derToRaw(sig, size = 32) {
  let p = 2;
  if (sig[0] !== 0x30) throw new Error('signature is not a DER SEQUENCE');
  if (sig[1] & 0x80) p = 2 + (sig[1] & 0x7f);
  const readInt = () => {
    if (sig[p] !== 0x02) throw new Error('expected DER INTEGER');
    const len = sig[p + 1];
    let v = sig.slice(p + 2, p + 2 + len);
    p += 2 + len;
    while (v.length > size && v[0] === 0) v = v.slice(1);
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  return concat(readInt(), readInt());
}

const ML_DSA = {
  [-48]: { name: 'ML-DSA-44', pubLen: 1312 },
  [-49]: { name: 'ML-DSA-65', pubLen: 1952 },
  [-50]: { name: 'ML-DSA-87', pubLen: 2592 },
};

const ALGS = {
  [-7]: { import: { name: 'ECDSA', namedCurve: 'P-256' }, verify: { name: 'ECDSA', hash: 'SHA-256' }, der: 32 },
  [-35]: { import: { name: 'ECDSA', namedCurve: 'P-384' }, verify: { name: 'ECDSA', hash: 'SHA-384' }, der: 48 },
  [-257]: { import: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, verify: { name: 'RSASSA-PKCS1-v1_5' } },
  [-8]: { import: { name: 'Ed25519' }, verify: { name: 'Ed25519' } },
};
// ML-DSA uses the WebCrypto "modern algorithms" API (raw-public import, empty
// context). Browsers without it fail at importKey with NotSupportedError.
for (const [alg, { name }] of Object.entries(ML_DSA)) {
  ALGS[alg] = { import: { name }, verify: { name }, raw: true };
}

export async function verifyAssertionSignature(jwk, alg, authData, clientDataJSON, signature) {
  const a = ALGS[alg];
  if (!a) throw new Error(`no verifier for alg ${alg}`);
  const key = a.raw
    ? await crypto.subtle.importKey('raw-public', fromB64url(jwk.pub), a.import, false, ['verify'])
    : await crypto.subtle.importKey('jwk', jwk, a.import, false, ['verify']);
  const signed = concat(authData, await sha256(clientDataJSON));
  const sig = a.der ? derToRaw(toBytes(signature), a.der) : toBytes(signature);
  return crypto.subtle.verify(a.verify, key, sig, signed);
}

// Best-effort guess of the signing algorithm from the signature alone, for
// assertions by credentials the harness has no stored public key for. Shape
// only: it cannot tell a valid signature from garbage of the right size.
const ML_DSA_SIG_LEN = { 2420: -48, 3309: -49, 4627: -50 };

function derEcdsaIntLens(sig) {
  // SEQUENCE { INTEGER r, INTEGER s } with short-form lengths (always true for
  // P-256/P-384). Returns the r/s lengths without leading zero padding, or null.
  if (sig.length < 8 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;
  const lens = [];
  let i = 2;
  for (let k = 0; k < 2; k++) {
    if (sig[i] !== 0x02) return null;
    const len = sig[i + 1];
    if (len === 0 || len > 0x7f || i + 2 + len > sig.length) return null;
    let start = i + 2;
    while (start < i + 2 + len - 1 && sig[start] === 0) start++;
    lens.push(i + 2 + len - start);
    i += 2 + len;
  }
  return i === sig.length ? lens : null;
}

export function inferAlgFromSignature(signature) {
  const sig = toBytes(signature);
  const n = sig.length;
  const ints = derEcdsaIntLens(sig);
  if (ints) {
    const max = Math.max(...ints);
    if (max <= 32) return { alg: -7, why: `DER ECDSA, ${n} bytes, r/s ≤ 32 bytes` };
    if (max <= 48) return { alg: -35, why: `DER ECDSA, ${n} bytes, r/s ≤ 48 bytes` };
    return { alg: null, why: `DER ECDSA with ${max}-byte integers (curve not supported by harness)` };
  }
  if (ML_DSA_SIG_LEN[n]) return { alg: ML_DSA_SIG_LEN[n], why: `${n} bytes` };
  if (n === 64) return { alg: -8, why: '64 raw bytes' };
  if (n === 256 || n === 384 || n === 512) return { alg: -257, why: `${n} bytes = ${n * 8}-bit RSA modulus (hash not distinguishable)` };
  return { alg: null, why: `${n} bytes, no known shape` };
}
