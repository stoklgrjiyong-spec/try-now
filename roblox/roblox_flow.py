#!/usr/bin/env python3
"""
roblox_flow.py — Roblox account registration / login (pure HTTP, no browser)

Flow rebuilt from /roblox/www.roblox.com.har (Firefox/Chrome capture of the
2026 web signup on www.roblox.com -> auth.roblox.com / apis.roblox.com):

  GET  www.roblox.com/?nu=true                     (session cookies)
  POST apis.roblox.com/rotating-client-service/v1/register   (get XSRF token)
  POST auth.roblox.com/v1/validators/username       (username availability/suggest)
  POST auth.roblox.com/v2/passwords/validate        (password policy)
  GET  apis.roblox.com/user-agreements/v1/agreements-resolution-signup/web
  GET  apis.roblox.com/hba-service/v1/getServerNonce
  *    secureAuthenticationIntent (SAI): P-256 ECDSA over
         "{clientPublicKeySPKI}|{clientEpochTimestamp}|{serverNonce}"
  POST auth.roblox.com/v2/signup                    -> 403 + rblx-challenge-* (captchav2)
  *    challenge chain via apis.roblox.com/challenge/v1/continue:
         proofofwork  GET  /proof-of-work-service/v1/pow-puzzle?sessionID=...
                      solve y = A^(2^T) mod N (T sequential squarings)
                      POST /proof-of-work-service/v1/pow-puzzle {sessionID, solution}
                      -> {"answerCorrect": true, "redemptionToken": ...}
         captchav2    POST /v2/captcha {challenge_id} -> {"redemption_token": ...}
                      (PerimeterX/HUMAN-brokered — see below)
  POST auth.roblox.com/v2/signup  (rblx-challenge-id / -type / -metadata, x-retry-attempt: 1)
                                                    -> {"userId": ...}
  GET  users.roblox.com/v1/users/authenticated      (verify .ROBLOSECURITY session)

Login (POST /v2/login) uses the same challenge system; observed chain is
proofofwork -> captchav2.

reCAPTCHA is not involved. The signup challenge is Roblox "captchav2", which
brokers to PerimeterX/HUMAN. POST /v2/captcha returns a redemption token when
the request carries the PX sensor cookies (_pxvid/pxcts); without them it
answers with a HUMAN block payload (appId/blockScript/...).

By default the flow runs the PX sensor in jsdom (node px_sensor.js) to get
fresh _pxvid/pxcts cookies. Manual alternatives:

  --px3 COOKIE          reuse a _px3 cookie from a trusted browser session on
                        the same egress IP (cookies are IP-bound)
  --px-cookies "a=b; c=d"  inject extra cookies (e.g. _pxvid, pxcts)
  --redemption-token T  supply a redemption token obtained elsewhere
  --no-px-auto          do not run the jsdom sensor automatically

Modes:
  register (default)   create an account
  login                sign in with username/password
  session              show/verify the saved session
  import-har           seed config.json defaults from the HAR capture

Examples:
  python3 roblox_flow.py register
  python3 roblox_flow.py register --username kuruabc123 --password Kurukuru99_
  python3 roblox_flow.py register --px3 <_px3 cookie value>
  python3 roblox_flow.py login --username kuruphun2 --password Kurukuru99_
  python3 roblox_flow.py session
  python3 roblox_flow.py import-har --har /roblox/www.roblox.com.har
"""

import argparse
import base64
import getpass
import json
import os
import re
import secrets
import sys
import time
import uuid
from datetime import datetime, timezone

# --------------------------------------------------------------------------- constants

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")
SEC_CH_UA = '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'

BASE = "https://www.roblox.com"
AUTH = "https://auth.roblox.com"
APIS = "https://apis.roblox.com"
USERS = "https://users.roblox.com"
URL_LOCALE = "en_us"

SIGNUP_URL = AUTH + "/v2/signup?urlLocale=" + URL_LOCALE
LOGIN_URL = AUTH + "/v2/login?urlLocale=" + URL_LOCALE
CAPTCHA_URL = APIS + "/v2/captcha?urlLocale=" + URL_LOCALE
CHALLENGE_CONTINUE = APIS + "/challenge/v1/continue?urlLocale=" + URL_LOCALE
NONCE_URL = APIS + "/hba-service/v1/getServerNonce?urlLocale=" + URL_LOCALE
POW_PUZZLE = APIS + "/proof-of-work-service/v1/pow-puzzle"
AGREEMENTS_URL = APIS + "/user-agreements/v1/agreements-resolution-signup/web?urlLocale=" + URL_LOCALE
REGISTER_CLIENT = APIS + "/rotating-client-service/v1/register"
VALIDATE_USERNAME = AUTH + "/v1/validators/username?urlLocale=" + URL_LOCALE
VALIDATE_PASSWORD = AUTH + "/v2/passwords/validate?urlLocale=" + URL_LOCALE

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(SCRIPT_DIR, "config.json")
DEFAULT_SESSION = os.path.join(SCRIPT_DIR, "session.json")
DEFAULT_HAR = os.path.join(SCRIPT_DIR, "www.roblox.com.har")

# Signup audit-content payload captured in the HAR (labels shown in the UI).
AUDIT_CONTENT = {
    "capturedAuditContent": {
        "Authentication.SignUp.Label.Birthday": {
            "translationKey": "Label.Birthday",
            "translationNamespace": "Authentication.SignUp",
            "translatedSourceString": "Birthday"},
        "Authentication.SignUp.Label.Username": {
            "translationKey": "Label.Username",
            "translationNamespace": "Authentication.SignUp",
            "translatedSourceString": "Username"},
        "Authentication.SignUp.Label.Password": {
            "translationKey": "Label.Password",
            "translationNamespace": "Authentication.SignUp",
            "translatedSourceString": "Password"},
        "Authentication.SignUp.Label.OptionalGender": {
            "translationKey": "Label.OptionalGender",
            "translationNamespace": "Authentication.SignUp",
            "translatedSourceString": "Gender (optional)"},
        "Authentication.SignUp.Description.SignUpAgreement.FullCopy": {
            "translationKey": "Description.SignUpAgreement.FullCopy",
            "translationNamespace": "Authentication.SignUp",
            "translatedSourceString": (
                "By clicking Sign Up, you are agreeing to our {termsOfUseLink} "
                "(including arbitration) and acknowledge our {privacyPolicyLink}. "
                "If you are under 18, you agree that your parent/guardian permits "
                "you to create this account and agrees to our Terms of Use."),
            "parameters": {
                "termsOfUseLink": '<a target="_blank" href="https://www.roblox.com/info/terms">Terms of Use</a>',
                "privacyPolicyLink": '<a target="_blank" href="https://www.roblox.com/info/privacy">Privacy Policy</a>'}},
    },
    "additionalAuditContent": {},
}


class PXBlocked(RuntimeError):
    def __init__(self, block):
        self.block = block
        super().__init__(
            "PerimeterX/HUMAN challenge on POST /v2/captcha "
            "(appId=%s uuid=%s) — the PX sensor cookies are missing or stale. "
            "Re-run the sensor (node px_sensor.js) or pass --px3/--px-cookies, "
            "or supply --redemption-token." % (block.get("appId"), block.get("uuid")))


PX_SENSOR_JS = os.path.join(SCRIPT_DIR, "px_sensor.js")
PX_SENSOR_JS_BIN = os.path.join(SCRIPT_DIR, "px-main.min.js")


def _run_px_sensor_once(timeout=45, proxy=None, block=None):
    import subprocess
    env = dict(os.environ)
    if proxy:
        env["PX_PROXY"] = proxy
    else:
        env.pop("PX_PROXY", None)
    if block:
        if block.get("uuid"):
            env["PX_UUID"] = str(block["uuid"])
        if block.get("vid"):
            env["PX_VID"] = str(block["vid"])
        if block.get("hostUrl"):
            env["PX_HOST_URL"] = str(block["hostUrl"])
        if block.get("jsClientSrc"):
            env["PX_JS_CLIENT_SRC"] = str(block["jsClientSrc"])
    r = subprocess.run(["node", PX_SENSOR_JS, PX_SENSOR_JS_BIN],
                       capture_output=True, text=True, timeout=timeout, env=env)
    m = re.search(r'COOKIES_JSON=(".*")', r.stdout or "")
    if not m:
        raise RuntimeError("px sensor produced no cookies: %s" % (r.stderr or r.stdout)[-300:])
    try:
        spec = json.loads(m.group(1))
    except Exception:
        spec = m.group(1)
    return parse_px_cookies(spec)


def ensure_sticky_proxy(proxy):
    """DataImpulse rotating usernames: pin one exit IP per run (__sessid-<hex>)."""
    if not proxy:
        return proxy
    import urllib.parse
    p = urllib.parse.urlparse(proxy if "://" in proxy else "http://" + proxy)
    host = p.hostname or ""
    user = p.username or ""
    if "dataimpulse" not in host or "sessid" in user:
        return proxy
    user2 = "%s__sessid-%s" % (user, secrets.token_hex(4))
    auth = "%s:%s" % (user2, p.password) if p.password is not None else user2
    return "%s://%s@%s:%s" % (p.scheme, auth, host, p.port or 823)


def px_sensor_cookies(timeout=45, avoid_px3=True, attempts=4, proxy=None, block=None):
    """Run the HUMAN/PerimeterX sensor (main.min.js) in jsdom and return its cookies.

    The sensor always issues _pxvid + pxcts and sometimes also _px3. Observed
    live: a session carrying only _pxvid/pxcts got a captcha redemption_token,
    while a jsdom-issued _px3 got the block payload again. Retry until a set
    without _px3 is produced (or attempts run out), then strip _px3.

    `proxy` routes the sensor's own collector requests through the same egress
    IP as the HTTP client (PX cookies are IP-bound); `block` passes the
    uuid/vid/hostUrl returned by POST /v2/captcha into the sensor.
    Requires `node` and `jsdom` (see README).
    """
    if not os.path.exists(PX_SENSOR_JS):
        raise RuntimeError("px sensor helper not found: %s" % PX_SENSOR_JS)
    ck = {}
    for i in range(max(1, attempts)):
        ck = _run_px_sensor_once(timeout=timeout, proxy=proxy, block=block)
        if not avoid_px3 or "_px3" not in ck:
            break
    if avoid_px3:
        ck.pop("_px3", None)
    return ck


class RobloxClient:
    def __init__(self, impersonate="chrome154", proxy=None, timeout=40, px_cookies=None,
                 auto_px=True):
        from curl_cffi import requests as creq
        self._creq = creq
        self.timeout = timeout
        self.proxy = proxy
        self.s = creq.Session(impersonate=impersonate)
        self.csrf = None
        self.auto_px = auto_px
        if px_cookies:
            self.set_px_cookies(px_cookies)

    def set_px_cookies(self, cookies):
        """Inject PX cookies (e.g. _pxvid/pxcts from the sensor, or _px3 from a browser)."""
        for k, v in (cookies or {}).items():
            for dom in (".roblox.com", "www.roblox.com", "apis.roblox.com", "auth.roblox.com"):
                try:
                    self.s.cookies.set(k, v, domain=dom, path="/")
                except Exception:
                    pass

    def has_px_cookies(self):
        return any(c.name in ("_pxvid", "_pxcts", "_px3") for c in self.s.cookies.jar)

    def clear_px_cookies(self):
        """Drop previously-injected sensor cookies (keep Roblox ones like _pxhd)."""
        for c in list(self.s.cookies.jar):
            if c.name in ("_pxvid", "pxcts", "_px3"):
                try:
                    self.s.cookies.jar.clear(c.domain, c.path, c.name)
                except Exception:
                    try:
                        self.s.cookies.delete(c.name, domain=c.domain, path=c.path)
                    except Exception:
                        pass

    def refresh_px_sensor(self, block=None):
        """Obtain fresh PX sensor cookies via node/jsdom and load them into the session."""
        print("[px] running PX sensor (jsdom) for _pxvid/pxcts ...")
        ck = px_sensor_cookies(proxy=self.proxy, block=block)
        self.set_px_cookies(ck)
        print("[px] sensor cookies: %s%s" % (", ".join(sorted(ck)),
                                             " (via proxy)" if self.proxy else ""))
        return ck

    # -- request helpers -------------------------------------------------
    def _proxies(self, url):
        if not self.proxy:
            return None
        if re.match(r"^https?://(127\.|localhost|\[::1\])", url):
            return None
        return {"http": self.proxy, "https": self.proxy}

    def _headers(self, extra=None, json_body=False):
        trace = uuid.uuid4().hex
        h = {
            "User-Agent": UA,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.6",
            "sec-ch-ua": SEC_CH_UA,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Linux"',
            "sec-gpc": "1",
            "traceparent": "00-%s-%s-00" % (trace, uuid.uuid4().hex[:16]),
            "Origin": BASE,
            "Referer": BASE + "/",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site",
        }
        if json_body:
            h["Content-Type"] = "application/json;charset=UTF-8"
        if self.csrf:
            h["x-csrf-token"] = self.csrf
        h.update(extra or {})
        return h

    def request(self, method, url, headers=None, data=None, json_body=None, timeout=None,
                accept_redirects=False):
        last = None
        for attempt in range(3):
            try:
                r = self.s.request(method, url, headers=headers, data=data, json=json_body,
                                   timeout=timeout or self.timeout, proxies=self._proxies(url),
                                   allow_redirects=accept_redirects)
                tok = r.headers.get("x-csrf-token")
                if tok:
                    self.csrf = tok
                return r
            except Exception as ex:
                last = ex
                msg = str(ex)
                if attempt < 2 and ("CONNECT tunnel failed" in msg or "timed out" in msg
                                    or "closed abruptly" in msg):
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
        raise last

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post_json(self, url, payload, extra=None):
        return self.request("POST", url, headers=self._headers(extra, json_body=True),
                            json_body=payload)

    # -- flow steps ------------------------------------------------------
    def bootstrap(self):
        r = self.get(BASE + "/?nu=true", headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.6",
            "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none", "Upgrade-Insecure-Requests": "1",
        })
        return r.status_code

    def get_xsrf(self):
        """XSRF token via rotating-client-service (or any API 403 probe)."""
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        key = ec.generate_private_key(ec.SECP256R1())
        spki = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        r = self.request("POST", REGISTER_CLIENT,
                         headers=self._headers({"Content-Type": "application/json-patch+json",
                                                "x-csrf-token": ""}),
                         json_body={"identifier": str(uuid.uuid4()), "key": spki})
        tok = r.headers.get("x-csrf-token")
        if not tok:
            # fallback probe
            r2 = self.request("POST", APIS + "/account-security-service/v1/metrics/record",
                              headers=self._headers({"Content-Type": "application/json",
                                                     "x-csrf-token": ""}),
                              json_body={"name": "event_generic", "value": 1})
            tok = r2.headers.get("x-csrf-token")
        if tok:
            self.csrf = tok
        return tok

    def resolve_username(self, username, birthday):
        """Return a valid username, accepting server suggestions if taken."""
        candidate = username
        last = {}
        for _ in range(8):
            r = self.request("POST", VALIDATE_USERNAME,
                             headers=self._headers(json_body=True),
                             json_body={"Username": candidate, "Birthday": birthday})
            try:
                last = r.json()
            except Exception:
                last = {}
            if not last.get("didGenerateNewUsername"):
                return candidate, last
            sugg = last.get("suggestedUsernames") or []
            candidate = sugg[0] if sugg else (candidate + str(secrets.randbelow(90) + 10))
            time.sleep(0.4)
        return candidate, last

    def validate_password(self, username, password):
        r = self.request("POST", VALIDATE_PASSWORD, headers=self._headers(json_body=True),
                         json_body={"username": username, "password": password})
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, {"_raw": r.text[:200]}

    def get_agreements(self):
        r = self.get(AGREEMENTS_URL, headers=self._headers())
        return [a["id"] for a in r.json()]

    def get_nonce(self):
        r = self.get(NONCE_URL, headers=self._headers())
        return r.json()

    def build_sai(self, nonce):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        key = ec.generate_private_key(ec.SECP256R1())
        spki = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        ts = int(time.time())
        msg = ("%s|%d|%s" % (spki, ts, nonce)).encode()
        r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return {
            "clientPublicKey": spki,
            "clientEpochTimestamp": ts,
            "serverNonce": nonce,
            "saiSignature": base64.b64encode(raw).decode(),
        }

    def signup_payload(self, username, password, birthday, agreement_ids, sai):
        return {
            "username": username,
            "password": password,
            "birthday": birthday,
            "gender": 3,
            "isTosAgreementBoxChecked": True,
            "agreementIds": agreement_ids,
            "auditSystemContent": AUDIT_CONTENT,
            "secureAuthenticationIntent": sai,
        }

    @staticmethod
    def parse_challenge(resp):
        h = {k.lower(): v for k, v in resp.headers.items()}
        cid = h.get("rblx-challenge-id")
        ctype = h.get("rblx-challenge-type")
        meta_b64 = h.get("rblx-challenge-metadata")
        meta = None
        if meta_b64:
            try:
                meta = json.loads(base64.b64decode(meta_b64))
            except Exception:
                meta = None
        return cid, ctype, meta_b64, meta

    def _captcha_once(self, challenge_id):
        r = self.request("POST", CAPTCHA_URL,
                         headers=self._headers({"Accept": "application/json"}),
                         json_body={"challenge_id": challenge_id})
        text = r.text or ""
        try:
            data = r.json()
        except Exception:
            data = {}
        return r.status_code, data, text

    def captcha(self, challenge_id, max_px_attempts=4):
        """Return redemption token. If the PX block comes back and auto_px is on,
        run the sensor for fresh _pxvid/pxcts cookies and retry (PX also scores
        the egress IP, so a few fresh sensor runs may be needed)."""
        st, data, text = self._captcha_once(challenge_id)
        if isinstance(data, dict) and data.get("redemption_token"):
            return data["redemption_token"]
        blocked = isinstance(data, dict) and data.get("blockScript") and data.get("appId")
        last_block = data if blocked else None
        attempt = 0
        while blocked and self.auto_px and attempt < max(1, max_px_attempts):
            attempt += 1
            try:
                self.clear_px_cookies()
                self.refresh_px_sensor(block=data if isinstance(data, dict) else None)
            except Exception as ex:
                print("[px] sensor unavailable: %s" % ex)
                break
            # small pause so the collector round-trips settle before /v2/captcha
            time.sleep(0.8 + 0.4 * attempt)
            st, data, text = self._captcha_once(challenge_id)
            if isinstance(data, dict) and data.get("redemption_token"):
                print("[px] captcha accepted on attempt %d" % attempt)
                return data["redemption_token"]
            blocked = isinstance(data, dict) and data.get("blockScript") and data.get("appId")
            if blocked:
                last_block = data
        if blocked:
            raise PXBlocked(last_block)
        raise RuntimeError("captcha failed: HTTP %s %s" % (st, text[:300]))

    def continue_challenge(self, challenge_id, challenge_type, metadata):
        body = {
            "challengeId": challenge_id,
            "challengeType": challenge_type,
            "challengeMetadata": json.dumps(metadata, separators=(",", ":")),
        }
        r = self.request("POST", CHALLENGE_CONTINUE, headers=self._headers(json_body=True),
                         json_body=body)
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, {"_raw": r.text[:300]}

    def solve_pow(self, session_id):
        """Solve the time-lock puzzle: y = A^(2^T) mod N (sequence of T squarings)."""
        r = self.get(POW_PUZZLE + "?sessionID=" + session_id, headers=self._headers())
        if r.status_code != 200:
            raise RuntimeError("pow-puzzle failed: HTTP %s %s" % (r.status_code, r.text[:200]))
        pz = r.json()
        art = json.loads(pz.get("artifacts") or "{}")
        n, a, t = int(art["N"]), int(art["A"]), int(art["T"])
        print("[pow] puzzle: %d-bit modulus, T=%d squarings" % (n.bit_length(), t))
        t0 = time.time()
        y = pow(a, 1 << t, n)  # A^(2^T) mod N
        print("[pow] solved in %.2fs" % (time.time() - t0))
        r = self.post_json(POW_PUZZLE, {"sessionID": session_id, "solution": str(y)})
        if r.status_code != 200:
            raise RuntimeError("pow solution rejected: HTTP %s %s" % (r.status_code, r.text[:200]))
        res = r.json()
        if not res.get("answerCorrect"):
            raise RuntimeError("pow solution incorrect: %s" % json.dumps(res)[:200])
        print("[pow] answerCorrect=true redemptionToken=%s" % res.get("redemptionToken"))
        return res

    def complete_challenges(self, original_id, first_type, first_meta, redemption_token=None,
                            max_depth=3):
        """Run the challenge chain (proofofwork -> captchav2 -> ...) and return the final
        (challenge_type, metadata) to attach to the retried request.

        Protocol (from Challenge.js):
          - proofofwork: GET pow-puzzle?sessionID -> solve -> POST pow-puzzle
          - captchav2:   POST /v2/captcha {challenge_id} -> redemption_token (PerimeterX)
          - after each:  POST /challenge/v1/continue {challengeId, challengeType, metadata}
                         -> {"challengeType": next|"", "challengeMetadata": json}
        """
        ctype = first_type
        meta = first_meta or {}
        last_type = None
        last_meta = None
        for depth in range(max_depth + 1):
            if not ctype:
                break
            if ctype == "proofofwork":
                sid = meta.get("sessionId")
                if not sid:
                    raise RuntimeError("proofofwork challenge without sessionId")
                solved = self.solve_pow(sid)
                payload = {"redemptionToken": solved.get("redemptionToken", ""), "sessionId": sid}
            elif ctype == "captchav2":
                if redemption_token:
                    red = redemption_token
                    print("[challenge] using supplied --redemption-token")
                else:
                    print("[challenge] POST /v2/captcha (captchav2 / PerimeterX)")
                    red = self.captcha(original_id)
                payload = {"redemptionToken": red}
            else:
                raise RuntimeError("unsupported challenge type %r" % ctype)
            last_type, last_meta = ctype, payload
            print("[challenge] continue %s %s" % (ctype, json.dumps(payload)[:160]))
            st, j = self.continue_challenge(original_id, ctype, payload)
            print("[challenge]   -> HTTP %s %s" % (st, json.dumps(j)[:200]))
            if st != 200:
                raise RuntimeError("challenge continue failed: HTTP %s %s"
                                   % (st, json.dumps(j)[:300]))
            nxt = j.get("challengeType") or ""
            if not nxt:
                return last_type, last_meta
            ctype = nxt
            try:
                meta = json.loads(j.get("challengeMetadata") or "{}")
            except Exception:
                meta = {}
        return last_type, last_meta

    def signup(self, payload, challenge=None):
        extra = {}
        if challenge:
            cid, ctype, metadata = challenge
            extra = {
                "rblx-challenge-id": cid,
                "rblx-challenge-type": ctype or "captchav2",
                "rblx-challenge-metadata": metadata,
                "x-retry-attempt": "1",
            }
        r = self.request("POST", SIGNUP_URL, headers=self._headers(extra, json_body=True),
                         data=json.dumps(payload))
        return r

    def login(self, username, password, challenge=None):
        extra = {}
        if challenge:
            cid, ctype, metadata = challenge
            extra = {
                "rblx-challenge-id": cid,
                "rblx-challenge-type": ctype or "captchav2",
                "rblx-challenge-metadata": metadata,
                "x-retry-attempt": "1",
            }
        body = {"ctype": "Username", "cvalue": username, "password": password}
        for attempt in range(3):
            r = self.request("POST", LOGIN_URL, headers=self._headers(extra, json_body=True),
                             data=json.dumps(body))
            if r.status_code == 403 and "Token Validation Failed" in (r.text or ""):
                # stale XSRF token: the response carries a fresh x-csrf-token header
                if self.csrf:
                    continue
            return r
        return r

    def whoami(self):
        r = self.get(USERS + "/v1/users/authenticated", headers=self._headers())
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, {"_raw": r.text[:200]}

    def cookies(self):
        out = []
        for c in self.s.cookies.jar:
            out.append({"name": c.name, "value": c.value, "domain": c.domain,
                        "path": c.path or "/"})
        return out


# --------------------------------------------------------------------------- helpers


def b64_compact(obj):
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()


def load_config(path):
    cfg = {}
    for p in (path, DEFAULT_CONFIG):
        if p and os.path.exists(p):
            try:
                cfg = json.load(open(p, encoding="utf-8"))
                break
            except Exception:
                pass
    return cfg


def save_json(path, obj, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def save_session(path, client, account):
    save_json(path, {"account": account, "cookies": client.cookies(),
                     "saved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})


def load_session_cookies(path):
    if not os.path.exists(path):
        return None
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return None


def gen_username(cfg):
    if cfg.get("username"):
        return cfg["username"]
    return "kuru" + secrets.token_hex(3)


def prompt_username(default=""):
    """Ask for the Roblox username on stdin; Enter keeps the default."""
    if not sys.stdin.isatty():
        return default
    try:
        val = input("Roblox username%s: " % (" [%s]" % default if default else "")).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return val or default


def prompt_password(default=""):
    """Ask for the password (hidden input); Enter keeps the default."""
    if not sys.stdin.isatty():
        return default
    try:
        val = getpass.getpass("Roblox password%s: " % (" [keep config]" if default else "")).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return val or default


def parse_px_cookies(spec):
    out = {}
    if not spec:
        return out
    for part in spec.split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if k:
                out[k] = v
    return out


# --------------------------------------------------------------------------- modes


def fresh_session(cfg, args_like=None):
    """Build a fresh client. With a rotating proxy, rotate the sticky exit IP:
    PX/HUMAN scores per-IP, so a blocked IP stays blocked — a new IP starts clean."""
    proxy = ensure_sticky_proxy(cfg.get("proxy"))
    return RobloxClient(impersonate=cfg.get("impersonate") or "chrome154",
                        proxy=proxy, timeout=int(cfg.get("timeout") or 40),
                        auto_px=True)


def _exit_ip(client):
    try:
        return client.get("https://api.ipify.org?format=json", timeout=15).text.strip()
    except Exception:
        return "?"


def run_with_rotation(cfg, work, attempts=6, blockable=True):
    """Run `work(client)` retrying on PX blocks / 404 captcha sessions.

    Each retry drops the session entirely and (when a rotating proxy is set)
    moves to a fresh egress IP, since PX's verdict is IP-bound.
    Returns the first non-None result; raises the last exception otherwise.
    """
    last = None
    for i in range(max(1, attempts)):
        client = fresh_session(cfg)
        try:
            return work(client)
        except PXBlocked as ex:
            last = ex
            print("[retry] attempt %d/%d blocked by PerimeterX (exit IP %s)"
                  % (i + 1, attempts, _exit_ip(client) if client.proxy else "direct"))
        except RuntimeError as ex:
            msg = str(ex)
            last = ex
            if blockable and ("captcha failed: HTTP 404" in msg
                              or "challenge continue failed: HTTP 404" in msg):
                print("[retry] attempt %d/%d: captcha session gone (404): %s"
                      % (i + 1, attempts, msg[:120]))
            else:
                raise
    raise last


def do_register(client, cfg, username=None, password=None, birthday=None, redemption_token=None,
                as_json=False):
    username = username or gen_username(cfg)
    password = password or cfg.get("password") or "Kurukuru99_"
    birthday = birthday or cfg.get("birthday") or "1997-07-01T00:00:00.000Z"

    print("[register] bootstrap session")
    st = client.bootstrap()
    print("[register]   GET /?nu=true -> %s" % st)

    print("[register] XSRF token")
    tok = client.get_xsrf()
    print("[register]   x-csrf-token = %s" % (tok or "(none)"))
    if not tok:
        raise RuntimeError("could not obtain an XSRF token")

    print("[register] username %r" % username)
    username, v = client.resolve_username(username, birthday)
    print("[register]   validator: %s" % json.dumps(v)[:200])

    st, pv = client.validate_password(username, password)
    print("[register] password validate -> %s %s" % (st, json.dumps(pv)[:160]))
    if isinstance(pv, dict) and pv.get("code") not in (0, None):
        raise RuntimeError("password rejected: %s" % json.dumps(pv)[:200])

    agreements = client.get_agreements()
    print("[register] agreement ids: %s" % agreements)
    nonce = client.get_nonce()
    print("[register] HBA nonce: %s" % nonce)
    sai = client.build_sai(nonce)

    payload = client.signup_payload(username, password, birthday, agreements, sai)
    print("[register] POST /v2/signup (challenge probe)")
    r = client.signup(payload)
    print("[register]   -> %s %s" % (r.status_code, (r.text or "")[:160]))
    if r.status_code == 200:
        return _finish(client, r, username, password, as_json)

    cid, ctype, meta_b64, meta = client.parse_challenge(r)
    print("[register] challenge: id=%s type=%s mode=%s" % (
        cid, ctype, (meta or {}).get("mode")))
    if not cid:
        raise RuntimeError("signup did not return a challenge and was not accepted: %s"
                           % (r.text or "")[:300])

    try:
        final_type, final_meta = client.complete_challenges(
            cid, ctype, meta, redemption_token=redemption_token)
    except PXBlocked as ex:
        block = ex.block
        save_json(os.path.join(SCRIPT_DIR, "px-block.json"), block, mode=0o644)
        print("[register]   PerimeterX block: appId=%s uuid=%s vid=%s"
              % (block.get("appId"), block.get("uuid"), block.get("vid")))
        print("[register]   blockScript: %s" % (block.get("blockScript") or "")[:160])
        print("[register]   -> PX block saved to px-block.json")
        raise

    metadata = b64_compact(final_meta)
    print("[register] POST /v2/signup (with rblx-challenge headers, type=%s)" % final_type)
    r = client.signup(payload, challenge=(cid, final_type, metadata))
    print("[register]   -> %s %s" % (r.status_code, (r.text or "")[:200]))
    if r.status_code != 200:
        raise RuntimeError("signup failed after challenge: HTTP %s %s"
                           % (r.status_code, (r.text or "")[:300]))
    return _finish(client, r, username, password, as_json)


def _finish(client, resp, username, password, as_json):
    try:
        data = resp.json()
    except Exception:
        data = {}
    uid = data.get("userId")
    print("[register] account created: userId=%s username=%s" % (uid, username))
    if not as_json:
        print("[register] cookies: %s" % ", ".join(
            c["name"] for c in client.cookies() if c["name"] in
            (".ROBLOSECURITY", "RBXEventTrackerV2", "RBXSessionTracker")))
    st, who = client.whoami()
    print("[register] users/authenticated -> %s %s" % (st, json.dumps(who)[:200]))
    account = {"userId": uid, "username": username, "password": password, "whoami": who}
    save_session(DEFAULT_SESSION, client, account)
    print("[register] session saved: %s" % DEFAULT_SESSION)
    if as_json:
        print(json.dumps({"account": account, "cookies": client.cookies()}, indent=2))
    return account


def do_login(client, cfg, username, password, redemption_token=None, as_json=False):
    if not username or not password:
        raise RuntimeError("login needs --username and --password")
    print("[login] bootstrap session")
    client.bootstrap()
    tok = client.get_xsrf()
    print("[login] x-csrf-token = %s" % (tok or "(none)"))
    r = client.login(username, password)
    print("[login] POST /v2/login -> %s %s" % (r.status_code, (r.text or "")[:200]))
    if r.status_code == 200:
        try:
            data = r.json()
        except Exception:
            data = {}
        print("[login] user: %s" % json.dumps(data.get("user") or data)[:300])
        st, who = client.whoami()
        print("[login] users/authenticated -> %s %s" % (st, json.dumps(who)[:200]))
        account = {"userId": (data.get("user") or {}).get("id"), "username": username,
                   "password": password, "whoami": who}
        save_session(DEFAULT_SESSION, client, account)
        print("[login] session saved: %s" % DEFAULT_SESSION)
        return account

    cid, ctype, meta_b64, meta = client.parse_challenge(r)
    print("[login] challenge: id=%s type=%s mode=%s" % (cid, ctype, (meta or {}).get("mode")))
    if not cid:
        raise RuntimeError("login failed: HTTP %s %s" % (r.status_code, (r.text or "")[:300]))
    final_type, final_meta = client.complete_challenges(
        cid, ctype, meta, redemption_token=redemption_token)
    r = client.login(username, password,
                     challenge=(cid, final_type, b64_compact(final_meta)))
    print("[login] retry -> %s %s" % (r.status_code, (r.text or "")[:200]))
    if r.status_code != 200:
        raise RuntimeError("login failed after challenge")
    data = r.json()
    st, who = client.whoami()
    account = {"userId": (data.get("user") or {}).get("id"), "username": username,
               "password": password, "whoami": who}
    save_session(DEFAULT_SESSION, client, account)
    print("[login] session saved: %s" % DEFAULT_SESSION)
    return account


def do_session():
    sess = load_session_cookies(DEFAULT_SESSION)
    if not sess:
        print("no session file at %s" % DEFAULT_SESSION)
        return 1
    client = RobloxClient()
    for c in sess.get("cookies") or []:
        try:
            client.s.cookies.set(c["name"], c["value"], domain=c.get("domain") or ".roblox.com",
                                 path=c.get("path") or "/")
        except Exception:
            pass
    st, who = client.whoami()
    print(json.dumps({"saved_at": sess.get("saved_at"), "account": sess.get("account"),
                      "whoami_http": st, "whoami": who}, indent=2))
    return 0


def do_import_har(har_path):
    print("[import] reading %s" % har_path)
    d = json.load(open(har_path, encoding="utf-8", errors="replace"))
    body = None
    redemption = None
    entry_user = None
    for e in d["log"]["entries"]:
        r = e["request"]
        pd = (r.get("postData") or {}).get("text") or ""
        if r["url"].startswith(AUTH + "/v2/signup") and pd.startswith("{"):
            try:
                body = json.loads(pd)
            except Exception:
                pass
        if r["url"].startswith(APIS + "/v2/captcha"):
            try:
                redemption = json.loads(e["response"]["content"]["text"]).get("redemption_token")
            except Exception:
                pass
    if not body:
        raise RuntimeError("no signup body found in HAR")
    cfg = load_config(DEFAULT_CONFIG)
    cfg.update({
        "username": body.get("username"),
        "password": body.get("password"),
        "birthday": body.get("birthday"),
        "url_locale": URL_LOCALE,
        "impersonate": cfg.get("impersonate") or "chrome154",
    })
    save_json(DEFAULT_CONFIG, cfg)
    print("[import] config -> %s (username=%s)" % (DEFAULT_CONFIG, cfg["username"]))
    print("[import] HAR signup: username=%s password=%s birthday=%s"
          % (body.get("username"), body.get("password"), body.get("birthday")))
    print("[import] challenge redemption_token from HAR: %s (challenge-bound, expired)"
          % (redemption or "(none)"))
    return cfg


# --------------------------------------------------------------------------- main


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Roblox registration/login over plain HTTP (no browser)",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("mode", nargs="?", default="register",
                    choices=["register", "login", "session", "import-har"])
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--har", default=DEFAULT_HAR)
    ap.add_argument("--username")
    ap.add_argument("--password")
    ap.add_argument("--birthday")
    ap.add_argument("--proxy", help="http://user:pass@host:port (optional)")
    ap.add_argument("--no-proxy", action="store_true")
    ap.add_argument("--impersonate", help="curl_cffi impersonation profile (default chrome154)")
    ap.add_argument("--timeout", type=int)
    ap.add_argument("--px3", help="_px3 cookie value from a trusted browser session (same IP)")
    ap.add_argument("--px-cookies", help="extra cookies, e.g. '_pxvid=...; pxcts=...'")
    ap.add_argument("--no-px-auto", action="store_true",
                    help="do not run the jsdom PX sensor automatically (default: run it)")
    ap.add_argument("--redemption-token", help="captchav2 redemption token to reuse")
    ap.add_argument("--json", action="store_true", help="machine-readable result")
    args = ap.parse_args(argv)

    if args.mode == "import-har":
        try:
            do_import_har(args.har)
            return 0
        except Exception as ex:
            print("[error] %s" % ex, file=sys.stderr)
            return 1
    if args.mode == "session":
        return do_session()

    cfg = load_config(args.config)
    for k in ("username", "password", "birthday", "impersonate", "proxy", "timeout"):
        v = getattr(args, k, None)
        if v:
            cfg[k] = v
    if args.no_proxy:
        cfg["proxy"] = None
    if args.impersonate:
        cfg["impersonate"] = args.impersonate
    if args.timeout:
        cfg["timeout"] = args.timeout

    px = parse_px_cookies(args.px_cookies)
    if args.px3:
        px["_px3"] = args.px3

    try:
        if args.mode == "register":
            uname = args.username or cfg.get("username")
            pw = args.password or cfg.get("password")
            if not args.json:
                uname = prompt_username(uname or "")
                pw = prompt_password(pw or "")

            def work(client):
                if px:
                    client.set_px_cookies(px)
                elif not args.no_px_auto:
                    try:
                        client.refresh_px_sensor()
                    except Exception as ex:
                        print("[px] sensor unavailable (%s); continuing without it" % ex)
                return do_register(client, cfg, username=uname,
                                   password=pw,
                                   birthday=args.birthday or cfg.get("birthday"),
                                   redemption_token=args.redemption_token, as_json=args.json)

            if px or args.no_px_auto:
                # manual cookies / sensor disabled: single session, no rotation
                return run_with_rotation(cfg, work, attempts=1) or 0
            return run_with_rotation(cfg, work) or 0
        elif args.mode == "login":
            uname = args.username or cfg.get("username")
            pw = args.password or cfg.get("password")
            if not args.json:
                uname = prompt_username(uname or "")
                pw = prompt_password(pw or "")

            def work(client):
                if px:
                    client.set_px_cookies(px)
                elif not args.no_px_auto:
                    try:
                        client.refresh_px_sensor()
                    except Exception as ex:
                        print("[px] sensor unavailable (%s); continuing without it" % ex)
                return do_login(client, cfg, uname, pw,
                                redemption_token=args.redemption_token, as_json=args.json)

            if px or args.no_px_auto:
                return run_with_rotation(cfg, work, attempts=1) or 0
            return run_with_rotation(cfg, work) or 0
    except PXBlocked:
        print("[blocked] PerimeterX/HUMAN challenge blocked /v2/captcha after all retries.",
              file=sys.stderr)
        print("          Try: --no-proxy (direct IP passes more often), rotate the proxy,",
              file=sys.stderr)
        print("          or supply --px3 / --px-cookies / --redemption-token.", file=sys.stderr)
        return 3
    except Exception as ex:
        print("[error] %s" % ex, file=sys.stderr)
        return 1
    except PXBlocked:
        print("[blocked] PerimeterX/HUMAN challenge blocked /v2/captcha (sensor cookies missing or stale).",
              file=sys.stderr)
        print("          Re-run: node px_sensor.js (or pass --px3 / --px-cookies),",
              file=sys.stderr)
        print("          or supply --redemption-token.", file=sys.stderr)
        return 3
    except Exception as ex:
        print("[error] %s" % ex, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
