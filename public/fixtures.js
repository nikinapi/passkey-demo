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

export const RP_ID = 'localhost';
export const RP_NAME = 'PRF Test Harness';

export const USER_ID = enc.encode('prf-harness-user-0001');
export const USER_NAME = 'prf-harness@localhost';
export const USER_DISPLAY_NAME = 'PRF Harness User';

// Alternate user details for signalCurrentUserDetails. Signal the renamed
// values, then the originals to restore.
export const USER_NAME_RENAMED = 'prf-harness-renamed@localhost';
export const USER_DISPLAY_NAME_RENAMED = 'PRF Harness User (renamed)';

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

// ES256, RS256. EdDSA is left out so the requested algorithms stay stable.
export const PUB_KEY_CRED_PARAMS = [
  { type: 'public-key', alg: -7 },
  { type: 'public-key', alg: -257 },
];
