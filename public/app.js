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
  'reg-no-prf': {
    kind: 'create', label: 'Register · no PRF',
    prf: null,
  },
  'get-no-prf': {
    kind: 'get', label: 'Assert · no PRF',
    prf: null,
  },
  'reg-prf': {
    kind: 'create', label: 'Register · prf: {}',
    prf: () => ({}),
  },
  'reg-prf-eval': {
    kind: 'create', label: 'Register · prf.eval {first, second}',
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST, second: F.SALTS.SALT_SECOND } }),
    salts: { first: 'SALT_FIRST', second: 'SALT_SECOND' }, optionalResults: true,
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
  'get-allow-no-transports': {
    kind: 'get', label: 'Assert · allowCredentials [selected] without transports + eval {first}',
    needsSelected: true, allow: 'selected', noTransports: true,
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST } }),
    salts: { first: 'SALT_FIRST' },
  },
  'get-allow-with-decoy': {
    kind: 'get', label: 'Assert · allowCredentials [decoy, selected] + eval {first}',
    needsSelected: true, allow: 'selected', decoy: true,
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST } }),
    salts: { first: 'SALT_FIRST' },
  },
  'get-discoverable': {
    kind: 'get', label: 'Assert · discoverable (empty allowCredentials) + eval {first}',
    allow: 'none',
    prf: () => ({ eval: { first: F.SALTS.SALT_FIRST } }),
    salts: { first: 'SALT_FIRST' },
  },
};

// Signal API calls. Each builds its payload from fixtures and the local
// credential store; all IDs are base64url strings as the API requires.
const SIGNALS = {
  'unknown-selected': {
    method: 'signalUnknownCredential',
    label: 'signalUnknownCredential(selected)',
    sub: 'Tell the provider this passkey no longer exists on the server.',
    needsSelected: true,
    payload: (cred) => ({ rpId: F.RP_ID, credentialId: cred.id }),
  },
  'accepted-all': {
    method: 'signalAllAcceptedCredentials',
    label: 'signalAllAcceptedCredentials(all stored)',
    sub: 'Say every stored passkey is still valid.',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), allAcceptedCredentialIds: creds().map((c) => c.id) }),
  },
  'accepted-except-selected': {
    method: 'signalAllAcceptedCredentials',
    label: 'signalAllAcceptedCredentials(all stored − selected)',
    sub: 'Say all but the selected passkey are valid; it may get hidden.',
    needsSelected: true,
    payload: (cred) => ({
      rpId: F.RP_ID,
      userId: D.b64url(F.USER_ID),
      allAcceptedCredentialIds: creds().filter((c) => c.id !== cred.id).map((c) => c.id),
    }),
  },
  'accepted-none': {
    method: 'signalAllAcceptedCredentials',
    label: 'signalAllAcceptedCredentials([])',
    sub: 'Say the user has no valid passkeys; all may get hidden.',
    confirm: 'Signal an empty accepted list? Compliant providers may remove or hide every passkey for this user on ' + F.RP_ID + '.',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), allAcceptedCredentialIds: [] }),
  },
  'details-renamed': {
    method: 'signalCurrentUserDetails',
    label: 'signalCurrentUserDetails(renamed)',
    sub: 'Change the saved account name to the renamed one.',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), name: F.USER_NAME_RENAMED, displayName: F.USER_DISPLAY_NAME_RENAMED }),
  },
  'details-original': {
    method: 'signalCurrentUserDetails',
    label: 'signalCurrentUserDetails(original)',
    sub: 'Change the saved account name back to the original.',
    payload: () => ({ rpId: F.RP_ID, userId: D.b64url(F.USER_ID), name: F.USER_NAME, displayName: F.USER_DISPLAY_NAME }),
  },
};

let lastReport = null;
let lastRun = null;

// ---------- settings / credential store ----------

function settings() {
  return {
    attachment: $('attachment').value,
    residentKey: $('residentKey').value,
    userVerification: $('userVerification').value,
    attestation: $('attestation').value,
    hints: $('hints').value,
    algs: [...algOrder],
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
    const label = `${c.id.slice(0, 16)}… · ${c.alg != null ? F.algName(c.alg) : '?'} · ${c.aaguid ?? '?'} · ${c.createdAt.slice(0, 19)}`;
    sel.append(new Option(label, c.id));
  }
  if (keep && list.some((c) => c.id === keep)) sel.value = keep;
  updateAvailability();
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
    pubKeyCredParams: s.algs.map((alg) => ({ type: 'public-key', alg })),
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
    const withTransports = !sc.noTransports && cred.transports?.length;
    allowCredentials = [{ type: 'public-key', id: D.fromB64url(cred.id), ...(withTransports ? { transports: cred.transports } : {}) }];
    if (sc.decoy) allowCredentials.unshift({ type: 'public-key', id: F.DECOY_CREDENTIAL_ID });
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
  if (sc.kind === 'create' && !s.algs.length) {
    showError(key, 'Select at least one public key algorithm in Setup.');
    return;
  }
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

  lastRun = () => run(key);
  showPending(sc.label, report.request, 'Waiting for authenticator…');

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
    if (e.name === 'NotAllowedError' && options.publicKey.allowCredentials?.length) {
      report.checks.push({
        name: 'hint',
        ok: null,
        detail: 'Failed with a non-empty allowCredentials. If the discoverable scenario succeeds for the same passkey, '
          + 'the authenticator/provider is not matching the credential ID (for a third-party iOS provider: '
          + 'check the credential ID it registered in ASCredentialIdentityStore).',
      });
    }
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
    lastRun = null;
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
  lastRun = () => runSignal(key);
  showPending(sig.label, report.request, 'Sending signal…');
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
    add('credential public key', true, `${F.algName(key.alg)} (${key.alg})`);
  } catch (e) {
    add('credential public key', false, e.message);
  }
  const gotAlg = ad.cosePublicKey?.get(3);
  add('alg is one of pubKeyCredParams', s.algs.includes(gotAlg), `${F.algName(gotAlg)} (${gotAlg})`);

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
    const guess = D.inferAlgFromSignature(r.signature);
    add('inferred alg (from signature shape)', null,
      guess.alg != null ? `${F.algName(guess.alg)} (${guess.alg}) · ${guess.why}` : `unknown · ${guess.why}`);
    if ($('autoSignalUnknown').checked) {
      await sendSignal(add, 'signalUnknownCredential', { rpId: F.RP_ID, credentialId: cred.id });
    }
  } else {
    if (stored.jwk) {
      try {
        const ok = await D.verifyAssertionSignature(stored.jwk, stored.alg, r.authenticatorData, r.clientDataJSON, r.signature);
        add('signature verifies with stored public key', ok, F.algName(stored.alg));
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

// diamond.ok / diamond.fail icons, tinted by the surrounding .ok / .bad colour.
function statusIcon(cls) {
  const i = document.createElement('span');
  i.className = 'si';
  i.style.setProperty('--i', `url(icons/diamond.${{ ok: 'ok', bad: 'fail' }[cls] ?? 'minus'}.svg)`);
  return i;
}

function setBadge(badge, kind, title) {
  badge.textContent = '';
  badge.className = `badge ${kind}`;
  badge.title = title;
  badge.style.setProperty('--i', `url(icons/diamond.${kind}.svg)`);
}

function setStatus(title, sub, cls = '') {
  const s = $('status');
  s.className = cls;
  s.textContent = '';
  if (cls === 'ok' || cls === 'bad') s.append(statusIcon(cls));
  s.append(title);
  const span = document.createElement('span');
  span.className = 'sub';
  span.textContent = sub;
  s.append(span);
}

function showPending(label, request, msg) {
  setStatus(msg, label);
  $('request').textContent = JSON.stringify(request, null, 2);
  $('response').textContent = '';
  $('authdata').textContent = '';
  $('checks').replaceChildren();
  $('badge').hidden = true;
  lastReport = null;
  updateCopyButtons();
}

function render(report) {
  lastReport = report;
  updateCopyButtons();
  const failed = report.checks.filter((c) => c.ok === false).length;
  const passed = report.checks.filter((c) => c.ok === true).length;
  const sub = `${report.label} · ${report.durationMs} ms`;
  const badge = $('badge');
  badge.hidden = false;
  if (report.error) {
    setStatus(`${report.error.name}`, sub, 'bad');
    setBadge(badge, 'fail', report.error.name);
  } else if (failed) {
    setStatus(`${failed} failed, ${passed} passed`, sub, 'bad');
    setBadge(badge, 'fail', `${failed} failed`);
  } else {
    setStatus(`${passed} passed`, sub, 'ok');
    setBadge(badge, 'ok', `${passed} passed`);
  }
  const rerun = $('rerun');
  rerun.hidden = !lastRun;
  rerun.textContent = `Run again: ${report.label}`;
  showTab('result');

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
  if (icon) a.append(statusIcon(cls));
  const b = document.createElement('th');
  b.textContent = name;
  const c = document.createElement('td');
  c.className = 'mono';
  c.textContent = detail ?? '';
  tr.append(a, b, c);
  return tr;
}

function showError(key, msg) {
  lastRun = null;
  render({ scenario: key, label: SCENARIOS[key].label, durationMs: 0, error: { name: 'HarnessError', message: msg }, checks: [] });
}

function postLog(report) {
  if (!F.HAS_LOG_SERVER) return;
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
    ['RP ID is a domain (not an IP)', F.RP_ID, !F.RP_ID_IS_IP],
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

  if (!window.isSecureContext || F.RP_ID_IS_IP) {
    const b = $('banner');
    b.hidden = false;
    b.textContent = `Open this page as http://localhost:${location.port || 80}/ or over HTTPS on a domain. WebAuthn needs a secure context and a domain RP ID; "${F.RP_ID}" won't work.`;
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
  const rows = [];
  for (const [name, bytes] of entries) {
    let text = `${D.ascii(bytes)}\nhex ${D.hex(bytes)}\nb64u ${D.b64url(bytes)}`;
    if (name.startsWith('SALT_')) text += `\nCTAP salt ${D.hex(await D.prfToHmacSecretSalt(bytes))}`;
    const tr = row('', 'muted', name, text);
    tr.children[2].style.whiteSpace = 'pre-wrap';
    rows.push(tr);
  }
  $('fixtures').replaceChildren(...rows);
}

// ---------- Run tab ----------

function itemButton(title, sub, onClick) {
  const btn = document.createElement('button');
  btn.className = 'item';
  const grow = document.createElement('span');
  grow.className = 'grow';
  grow.textContent = title;
  if (sub) {
    const s = document.createElement('span');
    s.className = 'sub';
    s.textContent = sub;
    grow.append(s);
  }
  btn.append(grow);
  btn.addEventListener('click', onClick);
  return btn;
}

const needsSelectedButtons = [];

function renderScenarios() {
  for (const kind of ['create', 'get']) {
    const items = [];
    for (const [key, sc] of Object.entries(SCENARIOS)) {
      if (sc.kind !== kind) continue;
      // Drop the "Register · " / "Assert · " prefix; the group header says it.
      const title = sc.label.split(' · ').slice(1).join(' · ');
      const btn = itemButton(title, sc.needsSelected ? 'needs a selected credential' : '', () => run(key));
      if (sc.needsSelected) needsSelectedButtons.push(btn);
      items.push(btn);
    }
    $(`scenarios-${kind}`).replaceChildren(...items);
  }

  const items = [];
  for (const [key, sig] of Object.entries(SIGNALS)) {
    const btn = itemButton(sig.label.split(' · ')[0], sig.sub, () => runSignal(key));
    if (sig.needsSelected) needsSelectedButtons.push(btn);
    items.push(btn);
  }
  $('signals').replaceChildren(...items);
  updateAvailability();
}

function updateAvailability() {
  const has = !!selectedCred();
  for (const b of needsSelectedButtons) b.disabled = !has;
}

// ---------- settings persistence + summary ----------

const STORE_SETTINGS = 'prf-harness:settings';
const ALG_ID = (a) => `alg-${a.id}`;
const SETTING_IDS = ['attachment', 'residentKey', 'userVerification', 'attestation', 'hints', 'excludeStored', 'scopeToSelected', 'autoSignalUnknown'];

// COSE algs in priority order: ticking appends, unticking removes.
let algOrder = [...F.DEFAULT_ALG_ORDER];

// Algorithm checkboxes are generated from F.ALGORITHMS. Each row shows its
// position in pubKeyCredParams, which follows the order the boxes were ticked.
function renderAlgorithms() {
  const group = $('algorithms');
  group.replaceChildren();
  for (const a of F.ALGORITHMS) {
    const rank = algOrder.indexOf(a.alg);
    const label = document.createElement('label');
    label.className = 'item';
    const grow = document.createElement('span');
    grow.className = 'grow';
    grow.textContent = a.id;
    const sub = document.createElement('span');
    sub.className = 'sub';
    sub.textContent = `COSE ${a.alg}`;
    grow.append(sub);
    const pos = document.createElement('span');
    pos.className = 'sub';
    pos.style.marginRight = '8px';
    pos.textContent = rank < 0 ? '' : `#${rank + 1}`;
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.id = ALG_ID(a);
    box.checked = rank >= 0;
    box.addEventListener('change', () => {
      algOrder = algOrder.filter((x) => x !== a.alg);
      if (box.checked) algOrder.push(a.alg);
      renderAlgorithms();
      onSettingsChange();
    });
    label.append(grow, pos, box);
    group.append(label);
  }
}

function loadSettings() {
  const saved = load(STORE_SETTINGS, {});
  for (const id of SETTING_IDS) {
    if (!(id in saved)) continue;
    const el = $(id);
    if (el.type === 'checkbox') el.checked = saved[id];
    else el.value = saved[id];
  }
  const known = new Set(F.ALGORITHMS.map((a) => a.alg));
  if (Array.isArray(saved.algOrder)) algOrder = saved.algOrder.filter((x) => known.has(x));
  renderAlgorithms();
}

function onSettingsChange() {
  const out = {};
  for (const id of SETTING_IDS) {
    const el = $(id);
    out[id] = el.type === 'checkbox' ? el.checked : el.value;
  }
  out.algOrder = algOrder;
  save(STORE_SETTINGS, out);
  renderSettingsSummary();
}

function renderSettingsSummary() {
  const s = settings();
  const parts = [
    s.attachment || 'any attachment',
    `rk ${s.residentKey}`,
    `uv ${s.userVerification}`,
    `att ${s.attestation}`,
    s.algs.length ? s.algs.map(F.algName).join(' > ') : 'NO ALGORITHM',
  ];
  if (s.hints) parts.push(`hint ${s.hints}`);
  if (s.excludeStored) parts.push('exclude stored');
  parts.push(s.scopeToSelected ? 'allow [selected]' : 'allow []');
  const el = $('settingsSummary');
  el.replaceChildren();
  const grow = document.createElement('span');
  grow.className = 'grow';
  grow.textContent = 'Settings';
  const sub = document.createElement('span');
  sub.className = 'sub';
  sub.textContent = parts.join(' · ');
  grow.append(sub);
  el.append(grow);
}

// ---------- tabs ----------

const TABS = ['run', 'result', 'setup', 'info'];
// Must match the side-by-side breakpoint in index.html.
const splitView = matchMedia('(min-width: 1100px)');
const isSplitPair = (a, b) => [a, b].every((t) => t === 'run' || t === 'result');

function showTab(name) {
  if (!TABS.includes(name)) name = 'run';
  const main = document.querySelector('main');
  const prev = main.dataset.tab;
  main.dataset.tab = name;
  for (const el of document.querySelectorAll('.tab')) el.classList.toggle('active', el.dataset.tab === name);
  for (const el of document.querySelectorAll('#tabbar button')) el.classList.toggle('active', el.dataset.tab === name);
  if (location.hash !== `#${name}`) history.replaceState(null, '', `#${name}`);
  // Run and Result share the screen in split view; keep the scenario list where it was.
  if (splitView.matches && isSplitPair(prev, name)) {
    document.querySelector('.tab[data-tab=result]').scrollTop = 0;
  } else {
    window.scrollTo(0, 0);
  }
}

for (const btn of document.querySelectorAll('#tabbar button')) {
  btn.addEventListener('click', () => showTab(btn.dataset.tab));
}
window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));

// ---------- wiring ----------

$('creds').addEventListener('change', updateAvailability);
for (const id of SETTING_IDS) $(id).addEventListener('change', onSettingsChange);

$('rerun').addEventListener('click', () => lastRun?.());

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

function copyValue(what) {
  if (!lastReport) return undefined;
  return what === 'report' ? lastReport : lastReport[what];
}
function updateCopyButtons() {
  for (const btn of document.querySelectorAll('button.copy')) btn.disabled = copyValue(btn.dataset.copy) === undefined;
}
for (const btn of document.querySelectorAll('[data-copy]')) {
  const original = btn.textContent;
  btn.addEventListener('click', async (e) => {
    e.preventDefault(); // inside <summary>: don't toggle the section
    e.stopPropagation();
    const value = copyValue(btn.dataset.copy);
    if (value === undefined) return;
    await navigator.clipboard.writeText(JSON.stringify(value, null, 2));
    if (btn.classList.contains('copy')) {
      btn.classList.add('done');
      setTimeout(() => btn.classList.remove('done'), 1200);
    } else {
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = original; }, 1200);
    }
  });
}

$('logNote').hidden = !F.HAS_LOG_SERVER;
loadSettings();
renderSettingsSummary();
renderScenarios();
renderCreds();
renderEnv();
renderFixtures();
showTab(location.hash.slice(1));
