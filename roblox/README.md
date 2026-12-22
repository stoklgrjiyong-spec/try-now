# roblox — account registration / login over plain HTTP

`roblox_flow.py` rebuilds the 2026 Roblox web signup and login from
`www.roblox.com.har` (50 MB Firefox/Chrome capture, 646 entries, page
`www.roblox.com/?nu=true`) and drives it with `curl_cffi`. The captchav2
PerimeterX/HUMAN check is passed by running the PX sensor (`main.min.js`) in
jsdom via `node px_sensor.js`, which yields `_pxvid`/`pxcts`; no real browser is
invoked.

## Files

| Path | What |
|---|---|
| `www.roblox.com.har` | source capture (signup of `kuruphun2`, page `?nu=true`) |
| `roblox_flow.py` | HTTP driver: `register`, `login`, `session`, `import-har` |
| `px_sensor.js` + `px-main.min.js` | jsdom runner for the PX sensor (`node px_sensor.js`) |
| `node_modules/` | jsdom (required by `px_sensor.js`) |
| `config.json` | defaults (username/password/birthday, impersonation, optional proxy) |
| `session.json` | saved `.ROBLOSECURITY` cookie + account, written after a successful login |
| `px-block.json` | last PerimeterX block payload (if the sensor cookies are stale) |

## Flow rebuilt from the HAR

```
GET  www.roblox.com/?nu=true                       -> cookies (GuestData, RBXEventTrackerV2, ...)
POST apis.roblox.com/rotating-client-service/v1/register
     {"identifier": uuid, "key": base64(SPKI P-256)}  -> 403 + x-csrf-token header (XSRF token)
POST auth.roblox.com/v1/validators/username         {"Username","Birthday"} -> didGenerateNewUsername + suggestions
POST auth.roblox.com/v2/passwords/validate          {"username","password"} -> {"code":0,"message":"Password is valid"}
GET  apis.roblox.com/user-agreements/v1/agreements-resolution-signup/web -> [{id,...},...]
GET  apis.roblox.com/hba-service/v1/getServerNonce  -> "TJ93MGVBBCM6KCX4"
*    secureAuthenticationIntent:
       key      = fresh EC P-256 keypair
       spki     = base64(DER SubjectPublicKeyInfo)
       ts       = floor(now / 1000)
       message  = f"{spki}|{ts}|{nonce}"
       sig      = base64(raw r||s) of ECDSA-P256-SHA256(message)
     body = {username, password, birthday, gender:3, isTosAgreementBoxChecked:true,
             agreementIds, auditSystemContent, secureAuthenticationIntent}
POST auth.roblox.com/v2/signup                      -> 403 Challenge is required (rblx-challenge-* headers)
*    challenge chain (apis.roblox.com/challenge/v1/continue between steps):
       proofofwork  GET  apis.roblox.com/proof-of-work-service/v1/pow-puzzle?sessionID=...
                    puzzle = {"puzzleType":"1","artifacts":"{\"N\":..,\"A\":..,\"T\":400000}"}
                    solve y = A^(2^T) mod N   (T squarings)
                    POST apis.roblox.com/proof-of-work-service/v1/pow-puzzle
                         {"sessionID":..., "solution":"<decimal y>"}
                         -> {"answerCorrect":true,"redemptionToken":"...","message":""}
       captchav2    POST apis.roblox.com/v2/captcha {"challenge_id": ...}
                         -> {"redemption_token":"..."}            (trusted session)
                         -> PerimeterX block JSON                 (untrusted HTTP client)
POST apis.roblox.com/challenge/v1/continue
     {"challengeId","challengeType","challengeMetadata":JSON({"redemptionToken":...})}
     -> challengeType "" (done) or the next challenge
POST auth.roblox.com/v2/signup  with headers
     rblx-challenge-id / rblx-challenge-type / rblx-challenge-metadata(base64) / x-retry-attempt: 1
     -> {"userId":12253...,"starterPlaceId":-1,"returnUrl":null,"accountBlob":""}
GET  users.roblox.com/v1/users/authenticated        (verifies the .ROBLOSECURITY cookie)
```

The XSRF token is globally usable (`x-csrf-token` on `*.roblox.com`); any POST
without it answers `403 {"errors":[{"code":0,"message":"XSRF token invalid"}]}`
and echoes a fresh token in the `x-csrf-token` response header.

### Verified offline

- SAI signature from HAR entry #318 verifies against its own public key with
  message `spki|clientEpochTimestamp|serverNonce` (ECDSA P-256 / SHA-256, raw r||s).
- Agreements from `agreements-resolution-signup/web` are
  `bcd1bb0e-…` (TermsOfService) and `5c8b04b1-…` (PrivacyPolicy) — fetched live.

## Usage

```bash
cd /root/roblox

# create an account (interactive: prompts username + hidden password;
# Enter keeps the config.json defaults)
python3 roblox_flow.py register
# non-interactive alternatives
python3 roblox_flow.py register --username kuruabc123 --password Kurukuru99_

# login with an existing account
python3 roblox_flow.py login --username kuruphun2 --password Kurukuru99_

# check the saved session
python3 roblox_flow.py session

# seed config.json from the HAR (username/password/birthday)
python3 roblox_flow.py import-har --har /roblox/www.roblox.com.har

# optional: use a proxy (DataImpulse style URL) or manual PX cookies
python3 roblox_flow.py register --proxy 'http://user:pass@host:port'
python3 roblox_flow.py register --px3 <_px3 value> --px-cookies '_pxvid=...; pxcts=...'
python3 roblox_flow.py register --redemption-token <captchav2 token>

# PX sensor alone (prints COOKIES_JSON="...")
node px_sensor.js
node px_sensor.js /path/to/px-main.min.js

# disable the automatic jsdom sensor
python3 roblox_flow.py login --no-px-auto
```

The script uses `curl_cffi` (TLS/HTTP2 Chrome impersonation, `chrome154` by
default) + `cryptography` for the SAI key, and runs `node px_sensor.js` (jsdom)
for the PX sensor cookies. No real browser is invoked.

## Live results (2026-12-21)

- **Registration**: bootstrap, XSRF, username/password validators, agreements,
  HBA nonce + SAI, `POST /v2/signup` → `403 Challenge is required`, challenge
  `captchav2` (`mode CAPTCHA_MODE_INVALID`) → with PX sensor cookies the
  `/v2/captcha` call returns `{"redemption_token": ...}` → `challenge/v1/continue`
  → retried signup returns `200 {"userId": ...}`. (After a few successful
  signups from one IP the signup endpoint answers `429` — rate-limited per IP.)
- **Login** (`kuruphun2`, account created by the HAR capture): `POST /v2/login`
  → challenge `proofofwork` → puzzle fetched and solved in ~1.2 s
  (`answerCorrect: true`) → `challenge/v1/continue` returns the next challenge
  **captchav2** → with PX sensor cookies `/v2/captcha` returns a redemption
  token → retried login returns `200 {"user": {...}}`.
- **Rate limit**: the direct egress IP is limited to 30 `/v2/login` calls per
  hour (`x-ratelimit-limit: 30, 30;w=3600`, `x-envoy-ratelimited: true`); signup
  shares the same budget. A DataImpulse sticky proxy (`--proxy` / config
  `"proxy"`) has its own bucket (750/hour) and works with the same flow
  (`ensure_sticky_proxy` pins one exit IP per run).

## captchav2 = PerimeterX/HUMAN — how it is passed now

`/v2/captcha` brokers to HUMAN Security (PerimeterX, app `PXbf8PROpW`). The
Roblox web client first loads the PX sensor (`main.min.js`), which POSTs a
device payload to `collector-PXbf8PROpW.px-cloud.net/api/v2/collector` and sets
the `_pxvid` + `pxcts` cookies. With those cookies present, `/v2/captcha`
returns `{"redemption_token": ...}` instead of the block payload.

`px_sensor.js` runs `px-main.min.js` in jsdom and prints the resulting cookies;
`roblox_flow.py` invokes it automatically (Node + `node_modules/jsdom`), then
falls back to the manual options if the sensor fails. The sensor's own collector
requests are routed through the same egress proxy (`PX_PROXY` in jsdom's
`ResourceLoader`) and receive the block payload's `uuid`/`vid`/`hostUrl`, because
PX cookies are IP-bound. Since PX also scores the egress IP, the captcha step
retries the sensor up to 4 times with fresh cookies before giving up:



1. **`--px3 <value>` / `--px-cookies '_pxvid=...; pxcts=...'`** — reuse PX
   cookies from a browser session on the same egress IP (cookies are IP-bound
   and short-lived).
2. **`--redemption-token <token>`** — reuse a captchav2 redemption token.
3. **`--no-px-auto`** — disable the automatic jsdom sensor.

The PoW part is fully solvable in pure Python (implemented); the PX sensor
requires `node` + jsdom (`px_sensor.js`).
