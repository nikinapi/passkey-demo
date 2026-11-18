import * as F from './fixtures.js';
import * as D from './decode.js';

const $ = (id) => document.getElementById(id);
const STORE_CREDS = 'prf-harness:creds';
const STORE_PRF = 'prf-harness:prf-outputs';

const load = (k, fallback) => {
  try { return JSON.parse(localStorage.getItem(k)) ?? fallback; } catch { return fallback; }
};
const save = (k, v) => localStorage.setItem(k, JSON.stringify(v));

// Each scenario is a fixed request shape. `salts` names the fixtures whose PRF
// outputs are expected back, keyed by result slot (first/second).
const SCENARIOS = {
  'reg-prf': {
    kind: 'create', label: 'Register · prf: {}',
    prf: () => ({}),
  },
  'reg-prf-eval': {
    kind: 'create', label: 'Register · prf.eval {first, second}',
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST, second: F.SALTS.SALT_SECOND } }),
    salts: { first: 'SALT_FIRST', second: 'SALT_SECOND' }, optionalResults: true,
  },
  'reg-no-prf': {
    kind: 'create', label: 'Register · no PRF',
    prf: null,
  },
  'get-first': {
    kind: 'get', label: 'Assert · prf.eval {first}',
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST } }),
    salts: { first: 'SALT_FIRST' },
  },
  'get-both': {
    kind: 'get', label: 'Assert · prf.eval {first, second}',
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST, second: F.SALTS.SALT_SECOND } }),
    salts: { first: 'SALT_FIRST', second: 'SALT_SECOND' },
  },
  'get-by-cred': {
    kind: 'get', label: 'Assert · prf.evalByCredential',
    needsSelected: true, allow: 'selected',
    prf: (cred) => ({ evalByCredential: { [cred.id]: { first: F.SALTS.SALT_BYCRED } } }),
    salts: { first: 'SALT_BYCRED' },
  },
  'get-discoverable': {
    kind: 'get', label: 'Assert · discoverable (empty allowCredentials) + eval {first}',
    allow: 'none',
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST } }),
    salts: { first: 'SALT_FIRST' },
  },
  'get-no-prf': {
    kind: 'get', label: 'Assert · no PRF',
    prf: null,
  },
};

// Signal API calls. Each builds its payload from fixtures and the local
// credential store; all IDs are base64url strings as the API requires.
const SIGNALS = {
  'unknown-selected': {
    method: 'signalUnknownCredential',
    label: 'signalUnknownCredential(selected) · "deleted on server"',
    needsSelected: true,
    payload: (cred) => ({ rpId: F.RP_ID, credentialId: cred.id }),
  },
  'accepted-all': {
    method: 'signalAllAcceptedCredentials',
    label: 'signalAllAcceptedCredentials(all stored)',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), allAcceptedCredentialIds: creds().map((c) => c.id) }),
  },
  'accepted-except-selected': {
    method: 'signalAllAcceptedCredentials',
    label: 'signalAllAcceptedCredentials(all stored − selected)',
    needsSelected: true,
    payload: (cred) => ({
      rpId: F.RP_ID,
      userId: D.b64url(F.USER_ID),
      allAcceptedCredentialIds: creds().filter((c) => c.id !== cred.id).map((c) => c.id),
    }),
  },
  'accepted-none': {
    method: 'signalAllAcceptedCredentials',
    label: 'signalAllAcceptedCredentials([]) · "user has no passkeys"',
    confirm: 'Signal an empty accepted list? Compliant providers may remove or hide every passkey for this user on localhost.',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), allAcceptedCredentialIds: [] }),
  },
  'details-renamed': {
    method: 'signalCurrentUserDetails',
    label: 'signalCurrentUserDetails(renamed)',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), name: F.USER_NAME_RENAMED, displayName: F.USER_DISPLAY_NAME_RENAMED }),
  },
  'details-original': {
    method: 'signalCurrentUserDetails',
    label: 'signalCurrentUserDetails(original)',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), name: F.USER_NAME, displayName: F.USER_DISPLAY_NAME }),
  },
};

let lastReport = null;

// ---------- settings / credential store ----------

function settings() {
  return {
    attachment: $('attachment').value,
    residentKey: $('residentKey').value,
    userVerification: $('userVerification').value,
    attestation: $('attestation').value,
    hints: $('hints').value,
    excludeStored: $('excludeStored').checked,
    scopeToSelected: $('scopeToSelected').checked,
  };
}

function creds() { return load(STORE_CREDS, []); }

function selectedCred() {
  const id = $('creds').value;
  return creds().find((c) => c.id === id) ?? null;
}

function upsertCred(rec) {
  const list = creds().filter((c) => c.id !== rec.id);
  list.unshift(rec);
  save(STORE_CREDS, list);
  renderCreds(rec.id);
}

function updateCred(id, patch) {
  save(STORE_CREDS, creds().map((c) => (c.id === id ? { ...c, ...patch } : c)));
}

function renderCreds(selectId) {
  const sel = $('creds');
  const keep = selectId ?? sel.value;
  sel.replaceChildren();
  const list = creds();
  if (!list.length) sel.append(new Option('(none — register first)', ''));
  for (const c of list) {
    const label = `${c.id.slice(0, 16)}… · ${c.aaguid ?? '?'} · ${c.createdAt.slice(0, 19)}`;
    sel.append(new Option(label, c.id));
  }
  if (keep && list.some((c) => c.id === keep)) sel.value = keep;
}

// ---------- option builders (synchronous: Safari needs the call inside the tap) ----------

function buildCreate(sc, s) {
  const authenticatorSelection = {
    residentKey: s.residentKey,
    requireResidentKey: s.residentKey === 'required',
    userVerification: s.userVerification,
  };
  if (s.attachment) authenticatorSelection.authenticatorAttachment = s.attachment;

  const extensions = { credProps: true };
  if (sc.prf) extensions.prf = sc.prf();

  const publicKey = {
    rp: { id: F.RP_ID, name: F.RP_NAME },
    user: { id: F.USER_ID, name: F.USER_NAME, displayName: F.USER_DISPLAY_NAME },
    challenge: F.REG_CHALLENGE,
    pubKeyCredParams: F.PUB_KEY_CRED_PARAMS,
    authenticatorSelection,
    attestation: s.attestation,
    timeout: F.TIMEOUT_MS,
    excludeCredentials: s.excludeStored
      ? creds().map((c) => ({ type: 'public-key', id: D.fromB64url(c.id) }))
      : [],
    extensions,
  };
  if (s.hints) publicKey.hints = [s.hints];
  return { publicKey };
}

function buildGet(sc, s, cred) {
  let allowCredentials = [];
  const scope = sc.allow === 'selected' || (sc.allow !== 'none' && s.scopeToSelected);
  if (scope && cred) {
    allowCredentials = [{ type: 'public-key', id: D.fromB64url(cred.id), ...(cred.transports?.length ? { transports: cred.transports } : {}) }];
  }
  const publicKey = {
    rpId: F.RP_ID,
    challenge: F.AUTH_CHALLENGE,
    allowCredentials,
    userVerification: s.userVerification,
    timeout: F.TIMEOUT_MS,
    extensions: sc.prf ? { prf: sc.prf(cred) } : {},
  };
  if (s.hints) publicKey.hints = [s.hints];
  return { publicKey };
}

// ---------- run ----------

async function run(key) {
  const sc = SCENARIOS[key];
  const s = settings();
  const cred = selectedCred();
  if (sc.needsSelected && !cred) {
    showError(key, 'Select a stored credential first (evalByCredential needs allowCredentials).');
    return;
  }

  const options = sc.kind === 'create' ? buildCreate(sc, s) : buildGet(sc, s, cred);
  const report = {
    scenario: key,
    label: sc.label,
    at: new Date().toISOString(),
    origin: location.origin,
    userAgent: navigator.userAgent,
    settings: s,
    request: D.toJSONable(options),
  };

  // Kick off the ceremony before touching anything async so the tap's
  // transient user activation is still valid.
  const t0 = performance.now();
  const pending = sc.kind === 'create'
    ? navigator.credentials.create(options)
    : navigator.credentials.get(options);

  $('resultTitle').textContent = `— ${sc.label} (waiting for authenticator…)`;
  $('request').textContent = JSON.stringify(report.request, null, 2);
  $('response').textContent = '';
  $('authdata').textContent = '';
  $('checks').replaceChildren();

  try {
    const credential = await pending;
    report.durationMs = Math.round(performance.now() - t0);
    report.response = serializeCredential(credential);
    const analysis = sc.kind === 'create'
      ? await analyzeRegistration(sc, s, credential)
      : await analyzeAssertion(sc, s, credential);
    Object.assign(report, analysis);
  } catch (e) {
    report.durationMs = Math.round(performance.now() - t0);
    report.error = { name: e.name, message: e.message };
    report.checks = [];
  }
  render(report);
  postLog(report);
}

// Calls a Signal API method and records the outcome as checks. A resolved
// promise only means the browser accepted the call, not that anything changed.
async function sendSignal(add, method, payload) {
  if (typeof PublicKeyCredential === 'undefined' || typeof PublicKeyCredential[method] !== 'function') {
    add(`${method} available`, false, 'not implemented by this browser');
    return;
  }
  add(`${method} available`, true);
  try {
    await PublicKeyCredential[method](payload);
    add(`${method} resolved`, true, 'browser accepted the signal — verify on the authenticator');
  } catch (e) {
    add(`${method} resolved`, false, `${e.name}: ${e.message}`);
  }
}

async function runSignal(key) {
  const sig = SIGNALS[key];
  const cred = selectedCred();
  if (sig.needsSelected && !cred) {
    render({ scenario: key, label: sig.label, durationMs: 0, error: { name: 'HarnessError', message: 'Select a stored credential first.' }, checks: [] });
    return;
  }
  if (sig.confirm && !confirm(sig.confirm)) return;

  const payload = sig.payload(cred);
  const report = {
    scenario: `signal:${key}`,
    label: sig.label,
    at: new Date().toISOString(),
    origin: location.origin,
    userAgent: navigator.userAgent,
    request: { method: sig.method, payload },
  };
  $('request').textContent = JSON.stringify(report.request, null, 2);
  const { checks, add } = checker();
  const t0 = performance.now();
  await sendSignal(add, sig.method, payload);
  report.durationMs = Math.round(performance.now() - t0);
  report.checks = checks;
  render(report);
  postLog(report);
}

function serializeCredential(cred) {
  const r = cred.response;
  const out = {
    id: cred.id,
    rawId: D.b64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? null,
    response: { clientDataJSON: D.b64url(r.clientDataJSON) },
    clientExtensionResults: D.toJSONable(cred.getClientExtensionResults()),
  };
  if (r.attestationObject) {
    out.response.attestationObject = D.b64url(r.attestationObject);
    out.response.transports = r.getTransports?.() ?? null;
  } else {
    out.response.authenticatorData = D.b64url(r.authenticatorData);
    out.response.signature = D.b64url(r.signature);
    out.response.userHandle = r.userHandle ? D.b64url(r.userHandle) : null;
  }
  return out;
}

function checker() {
  const checks = [];
  // ok: true = pass, false = fail, null = informational
  const add = (name, ok, detail = '') => checks.push({ name, ok, detail: String(detail) });
  return { checks, add };
}

async function commonChecks(add, s, clientDataJSON, expectedType, expectedChallenge, ad) {
  const cd = JSON.parse(D.dec.decode(clientDataJSON));
  add(`clientData.type = ${expectedType}`, cd.type === expectedType, cd.type);
  add('clientData.challenge = fixture', cd.challenge === D.b64url(expectedChallenge), cd.challenge);
  add('clientData.origin = page origin', cd.origin === location.origin, cd.origin);
  if (cd.crossOrigin !== undefined) add('clientData.crossOrigin', cd.crossOrigin === false, cd.crossOrigin);

  const rpHash = await D.sha256(D.enc.encode(F.RP_ID));
  add(`rpIdHash = SHA-256("${F.RP_ID}")`, D.equal(ad.rpIdHash, rpHash), D.hex(ad.rpIdHash));
  add('flags.UP (user present)', ad.flags.UP);
  add('flags.UV (user verified)',
    s.userVerification === 'required' ? ad.flags.UV : null,
    `${ad.flags.UV} (requested: ${s.userVerification})`);
  add('flags.BE / BS (backup eligible / state)', null, `BE=${ad.flags.BE} BS=${ad.flags.BS}`);
  if (ad.flags.BS) add('BS implies BE', ad.flags.BE);
  add('signCount', null, ad.signCount);
  add('no trailing authData bytes', ad.trailingBytes === 0, ad.trailingBytes);
  return cd;
}

// Records each PRF output keyed by (credential, salt, UV). CTAP2 hmac-secret
// keeps separate secrets for UV and non-UV, so outputs legitimately differ
// across that boundary; within it they must be identical forever.
function checkStable(add, credId, saltName, uv, out) {
  const store = load(STORE_PRF, {});
  const k = `${credId}|${saltName}|uv=${uv ? 1 : 0}`;
  const h = D.hex(out);
  const name = `PRF(${saltName}, uv=${uv ? 1 : 0}) stable across ceremonies`;
  if (!(k in store)) {
    store[k] = h;
    save(STORE_PRF, store);
    add(name, null, 'first observation recorded');
  } else {
    add(name, store[k] === h, store[k] === h ? 'matches previous' : `previously ${store[k]}`);
  }
}

function checkPrfResults(add, sc, credId, uv, ext) {
  const results = ext.prf?.results;
  if (!sc.salts) {
    add('no prf.results when not requested', !results, results ? 'unexpected results' : '');
    return;
  }
  if (!results) {
    add('prf.results returned', sc.optionalResults ? null : false,
      sc.optionalResults ? 'not returned — allowed at registration; try an assertion' : 'missing');
    return;
  }
  for (const [slot, saltName] of Object.entries(sc.salts)) {
    const out = results[slot];
    if (!out) {
      add(`prf.results.${slot} returned`, false, 'missing');
      continue;
    }
    const bytes = D.toBytes(out);
    add(`prf.results.${slot} is 32 bytes`, bytes.length === 32, `${bytes.length} bytes: ${D.hex(bytes)}`);
    checkStable(add, credId, saltName, uv, bytes);
  }
  if (!sc.salts.second) {
    add('prf.results.second absent', results.second === undefined, results.second ? 'unexpected' : '');
  } else if (results.first && results.second) {
    add('first ≠ second (different salts)', !D.equal(results.first, results.second));
  }
}

async function analyzeRegistration(sc, s, cred) {
  const { checks, add } = checker();
  const r = cred.response;
  const att = D.cborDecode(r.attestationObject).value;
  const fmt = att.get('fmt');
  const authData = att.get('authData');
  const ad = D.parseAuthData(authData);

  await commonChecks(add, s, r.clientDataJSON, 'webauthn.create', F.REG_CHALLENGE, ad);
  add('flags.AT (attested credential data)', ad.flags.AT);
  add('authData credentialId = rawId', !!ad.credentialId && D.equal(ad.credentialId, cred.rawId));
  add('AAGUID', null, ad.aaguid);
  add('attestation fmt', null, `${fmt} ${JSON.stringify(D.cborToJSON(att.get('attStmt'))).slice(0, 200)}`);
  add('authenticatorAttachment', null, cred.authenticatorAttachment);
  add('transports', null, JSON.stringify(r.getTransports?.() ?? null));
  if (ad.extensions) add('authData extensions', null, JSON.stringify(D.cborToJSON(ad.extensions)));

  const ext = cred.getClientExtensionResults();
  add('credProps.rk', null, ext.credProps?.rk);
  if (sc.prf) {
    add('prf.enabled = true', ext.prf?.enabled === true, ext.prf?.enabled);
  } else {
    add('no prf output when not requested', ext.prf === undefined, JSON.stringify(D.toJSONable(ext.prf)));
  }
  if (sc.salts) checkPrfResults(add, sc, cred.id, ad.flags.UV, ext);

  let key = {};
  try {
    key = D.coseToJwk(ad.cosePublicKey);
    add('credential public key', true, `alg ${key.alg}`);
  } catch (e) {
    add('credential public key', false, e.message);
  }

  upsertCred({
    id: cred.id,
    createdAt: new Date().toISOString(),
    aaguid: ad.aaguid,
    alg: key.alg ?? null,
    jwk: key.jwk ?? null,
    transports: r.getTransports?.() ?? [],
    attachment: cred.authenticatorAttachment ?? null,
    rk: ext.credProps?.rk ?? null,
    prfEnabled: ext.prf?.enabled ?? null,
    signCount: ad.signCount,
  });

  return { checks, authData: decodedForDisplay(ad) };
}

async function analyzeAssertion(sc, s, cred) {
  const { checks, add } = checker();
  const r = cred.response;
  const ad = D.parseAuthData(r.authenticatorData);
  await commonChecks(add, s, r.clientDataJSON, 'webauthn.get', F.AUTH_CHALLENGE, ad);
  add('flags.AT absent on assertion', !ad.flags.AT);
  if (ad.extensions) add('authData extensions', null, JSON.stringify(D.cborToJSON(ad.extensions)));
  add('authenticatorAttachment', null, cred.authenticatorAttachment);

  const userHandle = r.userHandle ? new Uint8Array(r.userHandle) : null;
  add('userHandle = fixture user.id',
    userHandle ? D.equal(userHandle, F.USER_ID) : null,
    userHandle ? D.ascii(userHandle) : 'null (allowed for non-discoverable)');

  const stored = creds().find((c) => c.id === cred.id);
  if (sc.allow === 'selected' || (sc.allow !== 'none' && s.scopeToSelected && selectedCred())) {
    add('credential is the allowed one', cred.id === selectedCred()?.id, cred.id);
  }
  if (!stored) {
    add('credential known to harness', null, 'not registered from this page — signature not verified');
    if ($('autoSignalUnknown').checked) {
      await sendSignal(add, 'signalUnknownCredential', { rpId: F.RP_ID, credentialId: cred.id });
    }
  } else {
    if (stored.jwk) {
      try {
        const ok = await D.verifyAssertionSignature(stored.jwk, stored.alg, r.authenticatorData, r.clientDataJSON, r.signature);
        add('signature verifies with stored public key', ok, `alg ${stored.alg}`);
      } catch (e) {
        add('signature verifies with stored public key', false, e.message);
      }
    }
    if (stored.signCount || ad.signCount) {
      add('signCount increased', ad.signCount > stored.signCount, `${stored.signCount} → ${ad.signCount}`);
    }
    updateCred(cred.id, { signCount: ad.signCount });
  }

  const ext = cred.getClientExtensionResults();
  checkPrfResults(add, sc, cred.id, ad.flags.UV, ext);
  return { checks, authData: decodedForDisplay(ad) };
}

function decodedForDisplay(ad) {
  return {
    rpIdHash: D.hex(ad.rpIdHash),
    flags: `0x${ad.flagsByte.toString(16).padStart(2, '0')} ${JSON.stringify(ad.flags)}`,
    signCount: ad.signCount,
    ...(ad.aaguid && { aaguid: ad.aaguid }),
    ...(ad.credentialId && { credentialId: D.b64url(ad.credentialId) }),
    ...(ad.cosePublicKey && { cosePublicKey: D.cborToJSON(ad.cosePublicKey) }),
    ...(ad.extensions && { extensions: D.cborToJSON(ad.extensions) }),
    trailingBytes: ad.trailingBytes,
  };
}

// ---------- rendering ----------

function render(report) {
  lastReport = report;
  const status = report.error
    ? `${report.error.name}`
    : `${report.checks.filter((c) => c.ok === false).length} failed`;
  $('resultTitle').textContent = `— ${report.label} · ${status} · ${report.durationMs} ms`;

  const rows = [];
  if (report.error) {
    rows.push(row('✗', 'bad', report.error.name, report.error.message));
  }
  for (const c of report.checks) {
    const [icon, cls] = c.ok === true ? ['✓', 'ok'] : c.ok === false ? ['✗', 'bad'] : ['·', 'muted'];
    rows.push(row(icon, cls, c.name, c.detail));
  }
  $('checks').replaceChildren(...rows);
  $('response').textContent = report.response ? JSON.stringify(report.response, null, 2) : '';
  $('authdata').textContent = report.authData ? JSON.stringify(report.authData, null, 2) : '';
}

function row(icon, cls, name, detail) {
  const tr = document.createElement('tr');
  const a = document.createElement('td');
  a.className = cls;
  a.textContent = icon;
  const b = document.createElement('th');
  b.textContent = name;
  const c = document.createElement('td');
  c.className = 'mono';
  c.textContent = detail ?? '';
  tr.append(a, b, c);
  return tr;
}

function showError(key, msg) {
  render({ scenario: key, label: SCENARIOS[key].label, durationMs: 0, error: { name: 'HarnessError', message: msg }, checks: [] });
}

function postLog(report) {
  fetch('/api/log', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(report),
  }).catch(() => {});
}

async function renderEnv() {
  const rows = [
    ['origin', location.origin, null],
    ['isSecureContext', window.isSecureContext, window.isSecureContext],
    ['hostname is RP ID', location.hostname === F.RP_ID, location.hostname === F.RP_ID],
    ['PublicKeyCredential', typeof PublicKeyCredential !== 'undefined', typeof PublicKeyCredential !== 'undefined'],
  ];
  if (typeof PublicKeyCredential !== 'undefined') {
    try {
      rows.push(['platform authenticator (UVPA)', await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), null]);
    } catch (e) { rows.push(['platform authenticator (UVPA)', e.message, false]); }
    for (const m of ['signalUnknownCredential', 'signalAllAcceptedCredentials', 'signalCurrentUserDetails']) {
      const ok = typeof PublicKeyCredential[m] === 'function';
      rows.push([m, ok ? 'available' : 'not implemented', ok ? true : null]);
    }
    if (PublicKeyCredential.getClientCapabilities) {
      try {
        const caps = await PublicKeyCredential.getClientCapabilities();
        rows.push(['capability extension:prf', caps['extension:prf'] ?? '(not reported)', null]);
        rows.push(['getClientCapabilities()', JSON.stringify(caps), null]);
      } catch (e) { rows.push(['getClientCapabilities()', e.message, null]); }
    } else {
      rows.push(['getClientCapabilities()', 'not implemented', null]);
    }
  }
  rows.push(['userAgent', navigator.userAgent, null]);
  $('env').replaceChildren(...rows.map(([k, v, ok]) =>
    row(ok === true ? '✓' : ok === false ? '✗' : '·', ok === true ? 'ok' : ok === false ? 'bad' : 'muted', k, String(v))));

  if (!window.isSecureContext || location.hostname !== F.RP_ID) {
    const b = $('banner');
    b.hidden = false;
    b.textContent = `Open this page as http://${F.RP_ID}:${location.port || 80}/ — WebAuthn needs a secure context and the hostname must match the RP ID "${F.RP_ID}" (127.0.0.1 won't work).`;
  }
}

async function renderFixtures() {
  const entries = [
    ['rp.id', D.enc.encode(F.RP_ID)],
    ['user.id', F.USER_ID],
    ['registration challenge', F.REG_CHALLENGE],
    ['assertion challenge', F.AUTH_CHALLENGE],
    ...Object.entries(F.SALTS),
  ];
  const head = document.createElement('tr');
  for (const h of ['', 'name', 'ascii / hex / base64url', 'CTAP hmac-secret salt']) {
    const th = document.createElement('th');
    th.textContent = h;
    head.append(th);
  }
  const rows = [head];
  for (const [name, bytes] of entries) {
    const tr = row('', 'muted', name, `${D.ascii(bytes)}\n${D.hex(bytes)}\n${D.b64url(bytes)}`);
    tr.children[2].style.whiteSpace = 'pre-wrap';
    const td = document.createElement('td');
    td.className = 'mono';
    td.textContent = name.startsWith('SALT_') ? D.hex(await D.prfToHmacSecretSalt(bytes)) : '';
    tr.append(td);
    rows.push(tr);
  }
  $('fixtures').replaceChildren(...rows);
}

function renderScenarios() {
  const groups = { create: 'Registration', get: 'Assertion' };
  const nodes = [];
  for (const [kind, title] of Object.entries(groups)) {
    const h = document.createElement('div');
    h.className = 'muted';
    h.textContent = title;
    const box = document.createElement('div');
    box.className = 'buttons';
    for (const [key, sc] of Object.entries(SCENARIOS)) {
      if (sc.kind !== kind) continue;
      const btn = document.createElement('button');
      btn.textContent = sc.label;
      btn.addEventListener('click', () => run(key));
      box.append(btn);
    }
    nodes.push(h, box);
  }
  $('scenarios').replaceChildren(...nodes);

  const box = document.createElement('div');
  box.className = 'buttons';
  for (const [key, sig] of Object.entries(SIGNALS)) {
    const btn = document.createElement('button');
    btn.textContent = sig.label;
    btn.addEventListener('click', () => runSignal(key));
    box.append(btn);
  }
  $('signals').replaceChildren(box);
}

$('forget').addEventListener('click', () => {
  const id = $('creds').value;
  if (!id) return;
  save(STORE_CREDS, creds().filter((c) => c.id !== id));
  const prf = load(STORE_PRF, {});
  for (const k of Object.keys(prf)) if (k.startsWith(id + '|')) delete prf[k];
  save(STORE_PRF, prf);
  renderCreds();
});

$('forgetAll').addEventListener('click', () => {
  if (!confirm('Forget all stored credentials and PRF history? (Passkeys on the authenticator are not deleted.)')) return;
  localStorage.removeItem(STORE_CREDS);
  localStorage.removeItem(STORE_PRF);
  renderCreds();
});

$('copy').addEventListener('click', async () => {
  if (!lastReport) return;
  await navigator.clipboard.writeText(JSON.stringify(lastReport, null, 2));
  $('copy').textContent = 'Copied';
  setTimeout(() => { $('copy').textContent = 'Copy full report JSON'; }, 1200);
});

renderScenarios();
renderCreds();
renderEnv();
renderFixtures();
