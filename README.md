# Passkey Sandbox (localhost)

A zero-dependency page for testing how an authenticator or passkey provider handles the
WebAuthn `prf` extension. Every request is byte-for-byte predictable, so you can diff
what the authenticator receives and returns between runs. It runs on `http://localhost`,
which browsers treat as a secure context and accept as an RP ID, so you don't need a
domain or TLS.

```sh
npm start              # or: node server.js   (PORT=9000 to change port)
open http://localhost:8080
```

Results are also appended to `logs/runs.jsonl`, and a one-line summary is printed in the
server terminal. That's useful when the browser is in a simulator.

## Fixed inputs (`public/fixtures.js`)

| | value (ASCII, zero-padded to 32 bytes) |
|---|---|
| rp.id | page hostname (`localhost` locally) |
| user.id | `prf-harness-user-0001` |
| registration challenge | `prf-harness:registration:chal:01` |
| assertion challenge | `prf-harness:assertion:chal:01` |
| SALT_FIRST | `prf-harness:salt:first:v1` |
| SALT_SECOND | `prf-harness:salt:second:v1` |
| SALT_BYCRED | `prf-harness:salt:by-cred:v1` |

The page also shows each salt after the client's PRF→`hmac-secret` transform,
`SHA-256("WebAuthn PRF" || 0x00 || salt)`, which is what a CTAP2 authenticator actually receives:

```
SALT_FIRST   f6dde31725d0003d2a092dbf5074e067c95141de2c23cecb8e95161b8d6b8845
SALT_SECOND  91e985c34ac8223fb42f6e5faf88340ed9cc4aefc25b4a7cc55b1a1a6e90263f
SALT_BYCRED  1103d00bf8ef62194e5ffa08053aadd83404fe59fd7d760e75d06011d91eb800
```

## Scenarios

- Register without PRF, with `prf: {}`, or with `prf.eval {first, second}`.
- Assert without PRF, or with `eval {first}`, `eval {first, second}`, `evalByCredential`,
  discoverable (empty `allowCredentials`), `allowCredentials` without transports, or
  `allowCredentials` with a decoy ID ahead of the selected one.

The Setup tab controls attachment, residentKey, userVerification, attestation,
hints, pubKeyCredParams algorithms (ML-DSA-87/65/44, ES384, ES256, RS256; default
ES256 + RS256), excludeCredentials, and allowCredentials scoping.

## Signals

The Signal API lets the site tell the browser and passkey provider what changed on the
server. All payloads use the fixed `rp.id` / `user.id`.

| button | call | simulates |
|---|---|---|
| `signalUnknownCredential(selected)` | `signalUnknownCredential` | the selected passkey was deleted server-side |
| `signalAllAcceptedCredentials(all stored)` | `signalAllAcceptedCredentials` | resync: these are all the valid passkeys |
| `signalAllAcceptedCredentials(all stored − selected)` | `signalAllAcceptedCredentials` | the selected passkey was revoked |
| `signalAllAcceptedCredentials([])` | `signalAllAcceptedCredentials` | the user has no passkeys left (asks first) |
| `signalCurrentUserDetails(renamed / original)` | `signalCurrentUserDetails` | the account's name / displayName changed |

There's also an opt-in checkbox to send `signalUnknownCredential` automatically when an
assertion returns a credential the page doesn't know, which is what a real RP does.

The promises resolve with no result whether or not anything happened. A green diamond only
means the browser accepted the call. To confirm the effect, look in the provider or
Passwords app, or run a discoverable assertion and see whether the passkey is still
offered, or under which name.

## Checks on every response

- clientData type, challenge, and origin; rpIdHash; UP/UV/BE/BS/AT flags; no trailing bytes.
- AAGUID, attestation format, transports, authData extensions, and credProps.
- Assertion signature, verified against the public key captured at registration (ES256 / RS256).
- signCount increases (skipped while it stays 0, as with synced passkeys).
- userHandle matches the fixed user.id.
- `prf.enabled`, 32-byte outputs, `first ≠ second`, no `second` unless requested,
  and no results when PRF wasn't requested.
- **PRF stability:** each output is stored per (credential, salt, UV flag) and compared
  on every later ceremony. The UV flag is part of the key because CTAP2 `hmac-secret`
  keeps separate secrets for UV and non-UV.

## GitHub Pages

`.github/workflows/pages.yml` publishes `public/` to GitHub Pages on every push to
`main`. The RP ID is the page's hostname, so the deployed page works without edits. The
server-side result log isn't available there.

## iOS Simulator

The simulator shares the Mac's network stack, so `http://localhost:8080` in Simulator
Safari reaches the server running on the Mac.

1. Boot a simulator running iOS 18 or later. PRF arrived in Safari 18.
2. Turn on biometrics: **Features → Face ID → Enrolled**. When a prompt appears, choose
   **Features → Face ID → Matching Face**.
3. `npm run sim` (runs `xcrun simctl openurl booted http://localhost:8080`).
4. To test a third-party passkey provider, install your app in the simulator and enable
   it under **Settings → General → AutoFill & Passwords**. Then pick it in the
   create/get sheet.

Run the server **on the Mac itself**. If it runs inside a container or VM, the
simulator's `localhost` won't reach it unless you publish the port (e.g.
`podman run -p 127.0.0.1:8080:8080 …`) and start the server with `HOST=0.0.0.0`.

Use `localhost`, not `127.0.0.1`. An IP address can't be an RP ID, and the page shows a
banner if you open it that way.

### Physical devices

`localhost` on a phone means the phone itself, so this setup only works in the simulator
or in a desktop browser. A physical device needs HTTPS on a real hostname whose
registrable domain matches the RP ID. If you go that route, change `RP_ID` in
`fixtures.js`.

## Notes

- `user.id` is fixed, so platform authenticators usually *replace* the previous passkey
  when you register again. Use "Forget" to drop stale IDs from the list.
- The WebAuthn options are built synchronously inside the button tap. Safari rejects
  `create()`/`get()` once the tap's user activation has been lost to an earlier `await`.
- The stored credentials and PRF history live in `localStorage`, scoped to origin and port.
