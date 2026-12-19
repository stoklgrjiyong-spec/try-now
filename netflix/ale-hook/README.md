# ale-hook — runtime WebCrypto capture for Netflix CLCS/ALE

Captures the ephemeral key material that never enters a HAR, so
`netflix_decode.py decrypt` can decrypt the `encryptedStringValue` fields and
the `encryptedCard`/`AleProvision` artifacts after the fact.

## Files

| File | Purpose |
|---|---|
| `hook-console.js` | **Console-only version** — paste into DevTools console, no extension/server |
| `recaptcha-mint.js` | Console snippet: mints the 4 reCAPTCHA Enterprise tokens needed by `netflix_flow.py live` |
| `hook.js` | MAIN-world WebCrypto hook for the add-on build (same hooks + optional collector POST) |
| `manifest.json` | Firefox MV3 add-on, `content_scripts` with `"world": "MAIN"`, `run_at: document_start` (Firefox 128+) |
| `manifest-fallback.json` | Fallback for older Firefox: isolated-world content script that injects `hook.js` via `<script>` |
| `inject.js` | The isolated-world injector used by the fallback manifest |
| `collector.py` | Local HTTP collector on `127.0.0.1:8765/ale` that writes `ale-capture.json` |

## What is captured

1. `keypairs[]` — the ALE ephemeral RSA-OAEP-2048 keypair.
   `hook.js` forces `extractable=true` in `crypto.subtle.generateKey`, then
   exports the private key as PKCS#8 PEM and the public key as SPKI.
2. `rsa_decrypts[]` — the 16-byte ALE session key.
   Captured as the plaintext output when the page calls
   `crypto.subtle.decrypt({name:"RSA-OAEP"}, priv, wrappedkey)`.
   Includes `wrappedkey_b64u` (to match the provision `kid`) and `key_hex`.
3. `provisions[]` — `AleProvision` / `AleProvisionMopEncryption` GraphQL
   responses (kid, wrappedkey, token header) from fetch/XHR.

Either the PEM (path 1) or the raw session key (path 2) is enough for
`netflix_decode.py decrypt --capture`.

## Run

### Option A — DevTools console only (simplest)

1. Open `https://www.netflix.com/id-en/` in Firefox.
2. Open DevTools console (F12 → Console). If Firefox asks, type `allow pasting`.
3. Paste the entire content of `ale-hook/hook-console.js` and press Enter.
   It prints: `[ALE-HOOK] installed. Now do the signup flow...`
4. Continue the signup flow (email → password → plan → card). At the
   `AleProvision` step the console shows:
   ```
   [ALE-HOOK] keypair captured { bits: 2048, spki_sha256: '…' }
   [ALE-HOOK] session key captured { len: 16, hex: '…' }
   [ALE-HOOK] capture complete — run __ale_download() to save ale-capture.json
   ```
5. In the console run:
   ```js
   __ale_download()     // saves ale-capture.json
   // or: copy(__ale_dump())  -> paste into a file
   // check anytime: __ale_status()
   ```
6. Decrypt the HAR:
   ```bash
   python3 netflix_decode.py dl/netflixregis.bin decrypt --capture ale-capture.json
   ```

Notes:
- Paste **after the landing page loads, before submitting the email step** —
  `AleProvision` (where the RSA keypair is generated) fires during the signup
  step, not at page load.
- The signup flow is a SPA (one page load, GraphQL screen updates), so the
  hook survives the whole flow. If the page is reloaded, paste it again.
- `hook-console.js` has no network calls at all — the capture stays in the tab
  until you call `__ale_download()` / `copy(__ale_dump())`.

### Option B — Firefox add-on (auto, survives reloads)

1. Start the collector (optional, but it auto-saves every capture):
   ```bash
   python3 ale-hook/collector.py --out ale-capture.json
   ```
2. In Firefox open `about:debugging#/runtime/this-firefox` →
   **Load Temporary Add-on…** → select `ale-hook/manifest.json`.
3. Open `https://www.netflix.com/id-en/` and walk the signup flow until the
   step you want (email → password → plan → card).
   Console shows:
   ```
   [ALE-HOOK] hook installed (waiting for RSA-OAEP generateKey / decrypt)
   [ALE-HOOK] keypair captured { bits: 2048, spki_sha256: '…' }
   [ALE-HOOK] session key captured { len: 16, hex: '…' }
   ```
4. Export the capture (one of):
   - collector saved `ale-capture.json` automatically, or
   - DevTools console on the page: `__ale_download()` (downloads
     `ale-capture.json`), or
   - DevTools console: `copy(__ale_dump())` then paste into a file.
5. Decrypt the HAR:
   ```bash
   python3 netflix_decode.py dl/netflixregis.bin decrypt --capture ale-capture.json
   ```

### Option C — fallback add-on

If `world: "MAIN"` is rejected by your Firefox build:

```bash
mkdir -p /tmp/ale-hook-fallback
cp ale-hook/hook.js ale-hook/inject.js ale-hook/manifest-fallback.json /tmp/ale-hook-fallback/
cp /tmp/ale-hook-fallback/manifest-fallback.json /tmp/ale-hook-fallback/manifest.json
```
Load `/tmp/ale-hook-fallback/manifest.json` as a temporary add-on.

## Capture format

```json
{
  "hook_version": "1.0",
  "keypairs": [{
    "algorithm": "RSA-OAEP",
    "modulus_length": 2048,
    "forced_extractable": true,
    "private_key_pem": "-----BEGIN PRIVATE KEY-----…",
    "public_key_spki_b64u": "MIIBIjAN…",
    "spki_sha256_hex": "…"
  }],
  "rsa_decrypts": [{
    "algorithm": "RSA-OAEP",
    "wrappedkey_b64u": "UZvFqAhW…",
    "wrappedkey_len": 256,
    "key_hex": "4077f9c9…",
    "key_len": 16
  }],
  "provisions": [{ "url": "https://www.netflix.com/graphql", "response": {…} }]
}
```

## Notes

- The collector binds `127.0.0.1` only and accepts `POST /ale` with CORS open
  for `https://www.netflix.com`.
- `hook.js` posts to `http://127.0.0.1:8765/ale` on every capture; set
  `COLLECTOR = null` at the top of `hook.js` to disable auto-post.
- Both `AleProvision` (CLCS) and `AleProvisionMopEncryption` (MOP) use
  RSA-OAEP-2048 and are captured by the same hooks.
- Private keys / session keys are sensitive. Keep `ale-capture.json` local and
  delete it when done.
- Temporary add-ons disappear on Firefox restart.
