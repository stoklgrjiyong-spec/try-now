# disney — Disney+ login + device management (from disneyplus.har)

`disney_flow.py` rebuilds the Disney+ login flow captured in `disneyplus.har`
(Firefox HAR, 2339 entries, page `www.disneyplus.com/en-gb/commerce/account`)
and drives it headlessly with `curl_cffi` (Firefox TLS/HTTP2 impersonation).

## Files

| Path | What it is |
|---|---|
| `disneyplus.har` | Source capture (174 MB) — full login + identity + account flow |
| `disney_flow.py` | Python driver: login / refresh / device management |
| `config.json` | Account credentials, proxy (DataImpulse sticky ID), locale, impersonate |
| `session.json` | Saved tokens (access/refresh/id_token + session), written by the script |

## Flow rebuilt from the HAR

```
1. disney.api.edge.bamgrid.com/graph/v1/device/graphql   registerDevice -> deviceId + deviceGrant
2. login.disney.com/authorize (PKCE S256, twdc_auth_options) -> 302 interaction_token
3. login.disney.com/api/graphql
     getUnauthenticatedAssignments -> checkUserFlow -> getDeliveryMethods
     requestUnauthenticatedOtp (EMAIL, g-recaptcha-token action "otp_send")
     login {loginValue, password} (g-recaptcha-token action "login")
       └─ if LOGIN_OTP_VERIFICATION_REQUIRED:
            redeemUnauthenticatedOtp {alias, passcode, deliveryMethod:"EMAIL", reason:"LOGIN"}
4. POST login.disney.com/migrate-token   {interaction_token, id_token, device_grant}
5. POST login.disney.com/finish-authorize {flow_data, sso_id_token, interaction_token}
     -> 302 www.disneyplus.com/identity/login/passkey?code=<JWE>
6. POST login.disney.com/token  grant_type=authorization_code + code_verifier
     -> access_token / refresh_token / id_token / session
7. POST disney.api.edge.bamgrid.com/v1/public/graphql
     activeSession -> listAccountDevices  (device management)
     exchangeAccessTokenForActionGrant -> logoutAccountDeviceWithActionGrant  (remove device)
```

## Usage

```bash
cd /root/disney

# default: use saved session (refresh if needed) -> device management
python3 disney_flow.py

# full password login, then device management
python3 disney_flow.py login
python3 disney_flow.py login --otp-code 123456      # when Conan demands OTP

# token maintenance
python3 disney_flow.py refresh
python3 disney_flow.py session

# device management
python3 disney_flow.py devices --json
python3 disney_flow.py remove --device-id <deviceId>

# seed config.json + session.json from the HAR (account + latest token response)
python3 disney_flow.py import-har --har /root/disney/disneyplus.har
```

Proxy: `--proxy` > `DISNEY_PROXY` env > `config.json` (`proxy`, DataImpulse;
a `__sessid-<hex>` sticky session is appended per run so the whole flow exits
through one Indonesian IP). `--no-proxy` for direct.

reCAPTCHA v3 Enterprise providers (`--recaptcha-provider`):
- `anchor` — headless Google anchor -> reload mint (`enterprise/anchor` with
  `co=base64(origin:443)` padded with `..`, grab `#recaptcha-token` + `_GRECAPTCHA`
  cookie, POST `enterprise/reload` protobuf `f1=version f2=anchor f5=rand f6="q"
  f8=action f14=sitekey f28=20000 f29=30000`, parse `["rresp", token]`).
  No API key needed, token minted from the same proxy IP.
- `capsolver` — `ReCaptchaV3EnterpriseTask` bound to the same proxy IP
  (`CAPSOLVER_API_KEY` env / config / `/root/prime/.env`).
- `none` — skip the `g-recaptcha-token` header.

Both `anchor` and `capsolver` tokens are accepted by the GraphQL endpoints
(OTP request returns `accepted=true`); password `login` still returns
`LOGIN_OTP_VERIFICATION_REQUIRED` from Conan in both cases.

## Account found in the HAR

- `goes@xliesm.com` / `semutkecil@` (the earlier password attempt on the same flow was the wrong one)
- Account id `6f4ac039-4208-4fb9-85a9-e67f0cd04457`, subscriber: DISNEY_PLUS / DISNEY_PLUS_NO_ADS
- Email delivery method masked `g****@xliesm.com`, mobile `**********276`

## Current results

- **Session**: refresh token from HAR entry #1490 works -> access token
  (`expires_in=259200`), account subscriber, profile `db534a4d-417b-4b18-b438-164a8ff3944b`
  ("A dilarang ganti nama" / Mickey Mouse). Saved in `session.json`.
- **Device management** (`listAccountDevices`, live):
  1. `d3a68d91-62a5-4b5e-ab2f-21bdac7ab3c6` — Firefox Browser, firefox/windows,
     curug/bt ID — active (this session)
  2. `61b870e4-5150-4eac-92a1-46d12a26262e` — Android Chrome Browser, chrome/android,
     dungus cariang/jb ID — session expired 2026-12-19
- **Password login**: the GraphQL flow is faithful to the HAR (device, PKCE, interaction
  token, checkUserFlow, getDeliveryMethods, OTP request, password login with CapSolver
  reCAPTCHA bound to the same proxy IP) but the server answers
  `LOGIN_OTP_VERIFICATION_REQUIRED` — *"Login requires OTP caused by Conan decision
  BotBehaviorDetected"*. The flow therefore has an OTP fallback: request the code, pass
  `--otp-code <code>` (sent to `g****@xliesm.com`), `redeemUnauthenticatedOtp` returns the
  idToken and the rest of the flow continues to `/finish-authorize` -> `/token`.
- **Device removal**: `exchangeAccessTokenForActionGrant` currently returns
  `idp.error.auth.auth-time-expired` (session came from a refresh token, auth_time is
  old). Removing a device needs a fresh authentication (password login + OTP).

---

## Register flow (`disney_register.py`)

`disney_register.py` rebuilds the account **registration** flow from
`disneyregis.har` (WebInspector HAR, 2191 entries, client `DTCI-DISNEYPLUS.WEB`,
locale `en-UK`, region `ID`) and runs it over plain `requests` + Playwright.

Flow: `registerDevice` -> `exchangeDeviceGrantForAccessToken` -> `/authorize`
(PKCE S256 + `twdc_auth_options`) -> `getUnauthenticatedAssignments` ->
`checkUserFlow` -> reCAPTCHA Enterprise (`6Lcx8hUtAAAAAA3X3cEnP2NXw35jJutlVQ_Fb1Ln`,
action `register`) -> `mutation register` -> `/migrate-token` ->
`getAuthenticatedAssignments` -> `checkAccessPolicy` ->
`updateMarketingAndLegal` -> `/finish-authorize` -> `/token`
(authorization_code + code_verifier) -> optional `activeSession`.

```bash
cd /root/disney
pip install requests playwright && playwright install chromium

# dry run (device + authorize + checkUserFlow only)
python3 disney_register.py --email user@example.com --password 'Passw0rd!23' \
  --proxy http://user:pass@host:port --dry-run

# full register
python3 disney_register.py --email user@example.com --password 'Passw0rd!23' \
  --region ID --ui-locales en-UK \
  --proxy http://user:pass@host:port --out tokens.json
```

- reCAPTCHA token: minted headlessly via Playwright by default; pass a fresh
  token with `--recaptcha-token` to skip the browser.
- `/graph/v1/device/graphql` is geofenced by egress IP (`Forbidden location`
  outside supported regions); use `--proxy` with an ID exit.
- Additional profile fields: `--first-name`, `--last-name`, `--date-of-birth`,
  `--gender`; `--marketing` (JSON array); `--legal-assertions`.
- `disneyregis.har` (320 MB) is gitignored; keep it locally.
