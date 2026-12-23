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

- reCAPTCHA token: minted by pure requests via the enterprise `anchor` ->
  `reload` protobuf call by default (`--recaptcha-provider anchor`);
  `--recaptcha-provider playwright` stays optional, and `--recaptcha-token`
  accepts a supplied token. Playwright proxy credentials are split into
  server/username/password.
- `/graph/v1/device/graphql` is geofenced by egress IP (`Forbidden location`
  outside supported regions); use `--proxy` with an ID exit.
- Additional profile fields: `--first-name`, `--last-name`, `--date-of-birth`,
  `--gender`; `--marketing` (JSON array); `--legal-assertions`.
- `--device-id` / `--device-grant` reuse an existing device identity (skips
  `registerDevice`).
- `disneyregis.har` (320 MB) is gitignored; keep it locally.

### Live test status (2026-12-23)

- Verified through an Indonesian proxy: `registerDevice` (including
  `exchangeDeviceGrantForAccessToken`), `/authorize` -> `interaction_token`,
  `getUnauthenticatedAssignments`, `checkUserFlow` -> `REGISTRATION_FLOW`,
  and `anchor` reCAPTCHA mint for action `register` (~2.2k chars).
- `mutation register` is reached with the exact HAR payload/headers but IAM
  answers `AUTHORIZATION_CREDENTIALS` ("The credentials are not valid.") on
  multiple ID proxy exits. The same error appears when the registration form
  is submitted by a real headless Chromium through the same proxy, so the
  flow/body match the HAR and the rejection comes from the server-side risk
  layer (likely proxy IP / reCAPTCHA score), not from the Python driver.

### Batch mode (`disney_register.py`)

```bash
# emails.txt: one `email,password` per line (or bare email + --password)
# proxies.txt: one proxy URL per line, rotated round-robin per account
python3 disney_register.py --emails-file emails.txt --proxies-file proxies.txt \
  --region ID --out tokens.json --out-csv tokens.csv --delay 2
```

- `tokens.json` = list of per-account results (full tokens + session); `tokens.csv` =
  summary columns `email,status,identity_id,username,account_id,access_token,...,error,proxy_used`.
- DataImpulse proxy usernames receive a unique `__sessid-<hex>` per account so each
  registration sticks to one exit IP. Failures are recorded per row and the batch continues
  (exit code 2 if any account errored).
- `--device-id` / `--device-grant` reuse an existing device identity (useful for dry-runs
  and resuming without re-running `registerDevice`).
- `--recaptcha-token` is single-account only; batch mode mints one token per account.

### Subscription + payment card (`disney_subscribe.py`)

Rebuilds HAR entries 1939-2165: plans -> `screens/v1/subscription/preview` (offer/campaign
and price resolution: monthly `88784ccc-...` 119000 IDR, annual `4573b990-...` 799000 IDR,
campaign `d858a0f5-ca4d-3674-8667-600352531a07`) -> card tokenization
`POST waf-elb-default-prod-bamtech.eu-central-1.bamgrid.com/tokens/sps` ->
`PATCH /wallet/payment-cards/<paymentMethodId>` `{"isShared":false}` ->
reCAPTCHA Enterprise `6LfGd1gpAAAAAGZgjyiaFLVETq2301KcgBt85qlD` action `signupPayment`
(headless anchor->reload mint) -> `PUT /execution/v2/subscription/signup` ->
`activeSession` + `me.subscriber.subscriptions`.

```bash
# preview only (offer/campaign/price)
python3 disney_subscribe.py --tokens tokens.json --plan annual --dry-run

# full flow (card fields or DISNEY_CARD_* env vars; --payment-method-id reuses a saved card)
python3 disney_subscribe.py --tokens tokens.json --plan annual \
  --card-number 4616994898252988 --cvv 687 --exp-month 6 --exp-year 2030 \
  --card-holder 'Bagas Promono' --country ID \
  --proxy http://user:pass@host:port --out subscription.json
```

The HAR capture's two signup attempts both returned `success:false` /
`FLX-0200` (`formerror_notifyuser_payment`); the script prints the full response and exits
with code 3 when `success=false`.
