# netflix — CLCS signup flow analysis toolkit

Tools built from `dl/netflixregis.bin` (Firefox HAR of the Netflix `id-en`
signup flow, GraphQL CLCS state machine + ALE field encryption).

## Files

| Path | What it does |
|---|---|
| `har_analyze.py` | HAR explorer: `summary`, `endpoints`, `graphql`, `flow`, `search`, `dump`, `sensitive` |
| `netflix_flow.py` | Rebuilds and drives the 13-step GraphQL flow: `plan`, `dry`, `live` (with live `serverState`/`serverScreenUpdate` chaining) |
| `netflix_decode.py` | Offline decoder for ALE/JWE artifacts: `report`, `decrypt`, `selftest` |
| `ale-hook/hook-console.js` | Paste-in-DevTools-console WebCrypto hook (captures ALE RSA keypair + 16-byte session key) |
| `ale-hook/hook.js` + `manifest.json` | Same hook as a Firefox MV3 add-on (`world: MAIN`) |
| `ale-hook/collector.py` | Optional local collector on `127.0.0.1:8765/ale` that saves `ale-capture.json` |
| `dl/netflixregis.bin` | Source HAR capture (25 MB, 340 entries, 13 GraphQL calls) |

## Quick start

```bash
# 1. inspect the flow
python3 har_analyze.py dl/netflixregis.bin summary
python3 har_analyze.py dl/netflixregis.bin flow
python3 netflix_flow.py  dl/netflixregis.bin plan
python3 netflix_flow.py  dl/netflixregis.bin dry

# 2. decode artifact layers (JWE headers, provision metadata, protobuf states)
python3 netflix_decode.py dl/netflixregis.bin report

# 3. capture the runtime ALE key in the browser (console only, no add-on)
#    open https://www.netflix.com/id-en/ -> DevTools console -> paste ale-hook/hook-console.js
#    walk the signup flow, then in console: __ale_download()
python3 netflix_decode.py dl/netflixregis.bin decrypt --capture ale-capture.json
```

## Features

| Feature | Mode (aliases) | Flow |
|---|---|---|
| **REK** — registration / signup | `run` (default, alias `rek`) | interactive email + password (+ card at `ENTER_CARD`) → emailRegisterSendLink → emailRegisterLinkSent → registration → AleProvision → planSelection → PAYMENT_PICKER → ENTER_CARD |
| **LOK / ARK** — login to `/browse` | `login` (aliases `lok`, `ark`) | interactive email + password → `CLCSHookV2` GraphQL → identification → collectOtp → "Use password instead" → passwordLogin → CLCSSendFeedback → GET `/browse` → `CLCSInterstitialProfileGate` |

Everything is driven through `/graphql` (`CLCSWebInitSignup`, `CLCSHookV2`,
`CLCSScreenUpdate`, `AleProvision`, `CLCSPreloadScreens`, `CLCSSendFeedback`,
`CLCSInterstitialProfileGate`). No HAR file is required.

```bash
# REK (signup) — default mode; prompts email, password, then card details
python3 netflix_flow.py

# LOK/ARK (login -> /browse)
python3 netflix_flow.py login
```

Login credentials: `config.json` supports `"login": {"email": "...", "password": "..."}`.
If present, `login` mode uses them without prompting; if you type email/password
interactively, they are saved into `config.json` under `login` automatically
(and reused on the next run). `--email`/`--password` override config.

### How it works (screen-driven)

Each live response returns a CLCS screen. The script:

1. Reads the screen's `componentTree` and the submit button's
   `requestScreenUpdate_inputFieldRequirements` to know exactly which fields,
   types, `required` flags, initial values and `shouldEncrypt` flags are needed.
2. Fills them: user values (email / password / name / card), screen defaults,
   `countryCode`/`countryIsoCode` from the screen, etc.
3. Encrypts `shouldEncrypt` fields as JWE `dir/A128GCM` with the live ALE key
   (calls `AleProvision` with a fresh RSA-OAEP-2048 keypair when the screen has
   `shouldProvisionAle: true`, then unwraps `wrappedkey`).
4. Builds `encryptedCard` from the screen's `encryptCard_publicKey`
   (RSA-OAEP-SHA1) for `ENTER_CARD`.
5. Handles preload screens (`CLCSPreloadScreens`), poll effects, active error
   alerts, in-app navigation (`/browse`) + `CLCSSendFeedback`.
6. Stops cleanly on no-progress (same screen/state returned) and prints new
   error texts (e.g. "Incorrect password..."), and on `authenticationLinkSent`.

### Proxy (Indonesian IP)

The default `id-en` flow and reCAPTCHA checks expect an Indonesian client IP.
Proxy precedence: `--proxy` > `NETFLIX_PROXY` env > `config.json`
(`{"proxy": "http://user:pass@host:port"}`, searched in CWD then script dir).

- DataImpulse rotating usernames are made **sticky per run** automatically
  (`__sessid-<rand>` appended), because a rotating exit IP breaks the CLCS
  session / ALE binding. `--no-proxy` forces a direct connection.
- TLS/HTTP2 fingerprint: `config.json` sets `"impersonate": "firefox160"` so
  requests go through `curl_cffi` with a real Firefox TLS fingerprint
  (override with `--impersonate chrome136`, `safari184`, ...).
- Locale: `--locale en-ID` (default) / `en-SG` (matched to egress region).

```bash
python3 netflix_flow.py              # uses config.json proxy + firefox160 impersonation
python3 netflix_flow.py login        # login -> /browse
python3 netflix_flow.py --no-proxy   # direct (region mismatch may fail)
```

Without an ID IP Netflix redirects to the SG flow (`identification` screen
different from the `id-en` signup flow).

### Fingerprint / anti-bot

- `--impersonate firefox160` uses `curl_cffi` (TLS + HTTP/2 Firefox impersonation,
  persistent connection, HAR header order). Default from `config.json`
  (`"impersonate": "firefox160"`).
- DataImpulse proxy rotates the exit IP on every request unless a sticky session
  id is in the username: `user__cr.id__sessid-<id>`. A stable Indonesian IP is
  required for the login/session to hold; `config.json` uses a sticky id.
- `--no-proxy` ignores config/env proxy (direct connection).
- `--locale en-ID` (default) or `en-SG` etc.

### reCAPTCHA

Screen updates omit the optional `recaptchaResponseToken` fields by default
(the server accepts the request without them; a low-score minted token makes
the server re-render the same screen with "Something went wrong").
Minting options: `--recaptcha-provider mint` (anchor → `enterprise/reload`)
or `--recaptcha-provider capsolver` (CapSolver API, needs `CAPSOLVER_API_KEY`),
plus standalone `python3 netflix_flow.py mint --site-key <key>`.

### Other modes

| Mode | Purpose |
|---|---|
| `plan` / `dry` | inspect a HAR capture (needs HAR) |
| `live` | replay HAR step sequence (needs HAR) |
| `mint` | standalone reCAPTCHA token mint |

## Live replay (HAR step sequence)

`netflix_flow.py live` bootstraps fresh cookies, chains live `serverState` /
`serverScreenUpdate`, generates fresh ALE RSA keypairs, encrypts
`email`/`password` as JWE, builds `encryptedCard` with the live payment public
key, and mints reCAPTCHA Enterprise tokens headlessly:

  GET  recaptcha/enterprise/anchor?...  -> <input id="recaptcha-token" value="03AIVhkD...">
  POST recaptcha/enterprise/reload?k=KEY (small protobuf) -> )]}' ["rresp","0cAIVhkD..."]

Auto-mint is on by default (`--no-recaptcha-auto` disables). Optional manual
tokens still work via `--recaptcha-tokens recaptcha-tokens.json` (minted with
`ale-hook/recaptcha-mint.js`).

```bash
python3 netflix_flow.py dl/netflixregisnew.har live \
  --email you@example.com --password 'YourPass123!' --name 'Your Name' \
  --card-number 4111111111111111 --card-exp-month 12 --card-exp-year 29 \
  --card-cvv 123 --card-zip 12345 \
  --delay 0.5 --out captures --save-cookies cookies.json

# standalone mint test:
python3 netflix_flow.py dl/netflixregisnew.har mint \
  --site-key 6LdqW_EqAAAAAO87Fb_kcZfNzs0IqJRcKiJDYpUv
```

Useful flags: `--plan-choice`, `--reuse-har-card`, `--device-data FILE`,
`--stop-at-op NAME`, `--reuse-har-secrets` (mock/debug), `--no-bootstrap`,
`--seed-har-cookies`, `--continue-on-error`, `--verbose`.

## Flow summary (from the HAR)

```
#37  MembershipStatus
#89  CLCSWebInitSignup             fields: flwssn, email, recaptcha*
#148 CLCSScreenUpdate              <- #89
#152 CLCSScreenUpdate              <- #148
#157 AleProvision                  RSA-OAEP-2048 ephemeral keypair, wrappedkey + token
#194 CLCSScreenUpdate              fields: email, password (JWE dir/A128GCM, kid n9vd2apPDZ0)
#197 CLCSPreloadScreens            <- #194 preload state
#226 CLCSSendFeedback              node=PLAN_SELECTION
#237 CLCSScreenUpdate              field: planChoice -> PAYMENT_PICKER
#268 CLCSScreenUpdate              <- #237
#310 CLCSScreenUpdate              field: encryptedCard (legacy RSA-OAEP-SHA1 to Netflix key, AID=2)
#312 AleProvisionMopEncryption     MOP key, kid rR2P0URkC0E
#314 CLCSScreenUpdate              <- #268 + #310 effect poll
```

Crypto notes and decode verdicts are documented at the top of `netflix_decode.py`
and printed by `netflix_decode.py HAR report`.

## Notes

- `har_analyze.py` and `netflix_decode.py` need only the Python stdlib, except
  `netflix_decode.py decrypt/selftest` which require `cryptography`.
- `netflix_flow.py live` hits the real endpoint using cookies from the HAR and
  live-chains state values; use `--stop-at-op` to stop early.
- Captured HAR contains session cookies and personal data — keep the repo private.
