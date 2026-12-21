# chatgpt — ChatGPT signup / login over plain HTTP

`chatgpt_flow.py` rebuilds the 2026 chatgpt.com web signup from
`chatgptregis.har` (94 MB Chrome HAR, 754 entries, page `chatgpt.com/` →
`chatgpt.com/auth/login_with` → `auth.openai.com` → `chatgpt.com/api/auth/callback/openai`
→ `chatgpt.com`) and drives it with `curl_cffi` — no browser.

## Files

| Path | What |
|---|---|
| `chatgptregis.har` | source capture (signup of `stesney.bahmer27@solvedti.online`) |
| `chatgpt_flow.py` | HTTP driver: `register`, `login`, `session` |
| `config.json` | defaults (email, name, birthday, optional proxy) |
| `session.json` | saved cookies + account after a successful signup |

## Flow rebuilt from the HAR

```
GET  https://chatgpt.com/                                   -> cookies oai-did, __cf_bm, ...
GET  https://chatgpt.com/api/auth/csrf                     -> {"csrfToken": ...}
POST https://chatgpt.com/api/auth/signin/openai?prompt=login&screen_hint=signup
       &login_hint=<email>&auth_session_logging_id=<uuid>  (form: callbackUrl, csrfToken, json=true)
     -> {"url": "https://auth.openai.com/oauth/authorize?client_id=app_X8zY6vW2pQ9tR3dE7nK1jL5gH..."}
GET  <authorize URL>   (navigation headers!)               -> 302 /email-verification?auth_page=<P1>
GET  <continue_url>                                        (auth session cookies)
POST https://auth.openai.com/api/accounts/passwordless/send-otp
     headers: openai-auth-page: <P1>
     -> {"continue_url": ".../email-verification?auth_page=<P2>", "page": {"type": "email_otp_verification"}}
  (6-digit OTP emailed to <email>)
GET  <P2 continue_url>
POST https://auth.openai.com/api/accounts/email-otp/validate  {"code": "123456"}
     headers: openai-auth-page: <P2>
     -> {"continue_url": ".../about-you?auth_page=<P3>", "page": {"type": "about_you"}}
GET  <P3 continue_url>
POST https://auth.openai.com/api/accounts/create_account  {"name": "...", "birthdate": "YYYY-MM-DD"}
     headers: openai-auth-page: <P3>
     -> {"continue_url": "https://chatgpt.com/api/auth/callback/openai?code=ac.1....&state=..."}
GET  <callback URL>                                        -> 302 to https://chatgpt.com/ (session cookies)
GET  https://chatgpt.com/api/auth/session                  -> accessToken + account.id + user{email,name}
GET  https://chatgpt.com/backend-api/me   (Authorization: Bearer <accessToken>, chatgpt-account-id)
     -> user JSON {"id":"user-...","email":"...",...}  (without Bearer: anonymous ua-... stub)
```

### Notes from live probing

- The OAuth `authorize` GET must look like a **document navigation**
  (`sec-fetch-dest: document`, `sec-fetch-mode: navigate`, `sec-fetch-site: cross-site`);
  otherwise auth.openai.com returns a JSON `continue_url` body instead of a 302.
- The auth calls (`send-otp`, `email-otp/validate`, `create_account`) carry the
  HAR-shaped `OpenAI-Sentinel-Token: {"p","t","c","id","flow"}` header, where
  `c` is a fresh token from `POST sentinel.openai.com/backend-api/sentinel/req`
  (`{"p": <captured sdk payload>, "id": oai-did, "flow": "authorize_continue"}`),
  plus `openai-auth-page`. The server answers normally even without it
  (verified live), so it is sent to match the browser capture. A wrong OTP
  answers `401 {"code": "wrong_email_otp_code"}`.
- The OTP is delivered **by email**. `solvedti.online` does not resolve publicly,
  so the mail must be read by the user (or a catch-all mailbox you control).
  `--otp` passes the code non-interactively.
- `/backend-api/me` needs `Authorization: Bearer <accessToken>` (from
  `/api/auth/session`) + `chatgpt-account-id`; without it the API returns an
  anonymous `ua-...` stub with empty email/name.
- `create_account` before OTP validation answers
  `400 {"code": "invalid_auth_step"}`.
- `login` reuses the same passwordless email-OTP chain (`screen_hint=signup` is
  what the HAR showed); after OTP validation an existing account goes straight
  to the callback, while a new email continues to `/about-you`.

## Usage

```bash
cd /root/chatgpt

# interactive (default): prompts email -> sends OTP -> prompts OTP -> name -> birthday
python3 chatgpt_flow.py

# same for an existing account (email -> OTP -> session)
python3 chatgpt_flow.py login

# verify the saved session
python3 chatgpt_flow.py session
```

Flags (`--email`, `--otp`, `--name`, `--birthday`, `--proxy`, `--no-proxy`) are
optional for scripting; with no flags the script is fully interactive and
Enter keeps the defaults: name and birthday are **random 19+**, and a username
is derived from the name as lowercase a-z only (`normalize_username`,
`random_username`, `email_to_username`) (birthday within
19–35 years old, validated >= 19), or `config.json` values if set.

`config.json` supplies defaults for `email` / `proxy` (name and birthday are
random 19+ at prompt time unless `--name` / `--birthday` are passed)
(`--proxy`, `--no-proxy` override; `CHATGPT_PROXY` env is honoured). The
configured DataImpulse proxy is pinned per run (`__sessid-<hex>`) so the exit
IP stays constant.

## Registration disallowed

`create_account` can answer
`400 {"code": "registration_disallowed"}` ("Sorry, we cannot create your account
with the given information."). Live probing: the direct egress (country hint
`SG`) got it, while the HAR capture and the DataImpulse proxy exit show
`country_code_hint: "ID"` — the configured proxy restores the ID egress the
original signup used. `device_key_assertion` is optional in the `/about-you`
schema (the HAR's `create_account` body was only `{"name","birthdate"}`).
