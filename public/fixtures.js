// Fixed inputs for every request the harness makes. Nothing here is random,
// so the same scenario always produces byte-identical options. Values are
// readable ASCII, zero-padded to 32 bytes, so they're easy to spot in
// authenticator-side hex dumps.

const enc = new TextEncoder();

function fixed(str, len = 32) {
  const bytes = enc.encode(str);
  if (bytes.length > len) throw new Error(`fixture "${str}" exceeds ${len} bytes`);
  const out = new Uint8Array(len);
  out.set(bytes);
  return out;
}

// The RP ID is the page's own host, so the harness works on localhost and on
// any deployed origin (e.g. <user>.github.io) without edits.
export const RP_ID = location.hostname;

// An IP address is a valid origin but never a valid RP ID.
export const RP_ID_IS_IP = /^[\d.]+$|:/.test(RP_ID);

// Only the local server (server.js) has /api/log; static hosting doesn't.
export const HAS_LOG_SERVER = RP_ID === 'localhost';
export const RP_NAME = 'Passkey Sandbox';

export const USER_ID = enc.encode('prf-harness-user-0001');
export const USER_NAME = `prf-harness@${RP_ID}`;
export const USER_DISPLAY_NAME = 'Passkey Sandbox User';

// Alternate user details for signalCurrentUserDetails. Signal the renamed
// values, then the originals to restore.
export const USER_NAME_RENAMED = `prf-harness-renamed@${RP_ID}`;
export const USER_DISPLAY_NAME_RENAMED = 'Passkey Sandbox User (renamed)';

export const REG_CHALLENGE = fixed('prf-harness:registration:chal:01');
export const AUTH_CHALLENGE = fixed('prf-harness:assertion:chal:01');

export const SALTS = {
  SALT_FIRST: fixed('prf-harness:salt:first:v1'),
  SALT_SECOND: fixed('prf-harness:salt:second:v1'),
  SALT_BYCRED: fixed('prf-harness:salt:by-cred:v1'),
};

// A credential ID no authenticator has, for allowCredentials lists that must
// tolerate unknown entries.
export const DECOY_CREDENTIAL_ID = fixed('prf-harness:decoy-credential:01');

export const TIMEOUT_MS = 120_000;

// Algorithms selectable for pubKeyCredParams. The order the user ticks them
// in is the order they're sent (first ticked = most preferred); this list only
// sets the display order. COSE IDs: ES256/ES384/RS256 from the IANA COSE
// registry, ML-DSA from draft-ietf-cose-dilithium.
export const ALGORITHMS = [
  { id: 'ML-DSA-87', alg: -50 },
  { id: 'ML-DSA-65', alg: -49 },
  { id: 'ML-DSA-44', alg: -48 },
  { id: 'ES384', alg: -35 },
  { id: 'ES256', alg: -7 },
  { id: 'RS256', alg: -257 },
];

// ES256, RS256 so existing runs keep requesting the same algorithms.
export const DEFAULT_ALG_ORDER = [-7, -257];

export const algName = (alg) => ALGORITHMS.find((a) => a.alg === alg)?.id ?? (alg === -8 ? 'EdDSA' : String(alg));
