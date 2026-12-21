#!/usr/bin/env python3
"""
disney_flow.py — Disney+ login + device-management driver (from disneyplus.har)

Flow rebuilt from /root/disney/disneyplus.har (Firefox capture of the full login +
identity flow on login.disney.com / disney.api.edge.bamgrid.com):

  authorize (PKCE) -> interaction page
    -> device registration (bamgrid registerDevice)
    -> checkUserFlow / getDeliveryMethods / requestUnauthenticatedOtp (recaptcha "otp_send")
    -> login (password + recaptcha "login")
       └─ if LOGIN_OTP_VERIFICATION_REQUIRED (Conan BotBehaviorDetected):
            redeemUnauthenticatedOtp (code from email) -> idToken
    -> POST /migrate-token (interaction_token + id_token + device_grant)
    -> POST /finish-authorize (flow_data + sso_id_token + interaction_token) -> code (JWE)
    -> POST /token (authorization_code + pkce code_verifier) -> access/refresh/id_token
    -> POST disney.api.edge.bamgrid.com/v1/public/graphql activeSession / listAccountDevices
       (device management)

Modes:
  login          full password login (recaptcha via CapSolver, OTP fallback)
  refresh        refresh access token from saved refresh_token
  devices        device management: listAccountDevices
  remove         remove a device (actionGrant + logoutAccountDeviceWithActionGrant)
  session        show the saved session summary
  import-har     seed config.json (account) + session.json (tokens) from the HAR
  all            default: ensure a session (login or refresh), then list devices

Credentials: read from config.json next to this script (email/password) or --email/--password.
Proxy: --proxy > DISNEY_PROXY env > config.json "proxy" (DataImpulse sticky per run).
reCAPTCHA: CapSolver key from config "capsolver_api_key" or env CAPSOLVER_API_KEY
(or /root/prime/.env CAPSOLVER_API_KEY). Use --recaptcha-provider none to skip.

Examples:
  python3 disney_flow.py                 # login (or reuse session) -> device management
  python3 disney_flow.py login           # full login flow
  python3 disney_flow.py login --otp-code 123456
  python3 disney_flow.py refresh
  python3 disney_flow.py devices --json
  python3 disney_flow.py remove --device-id 61b870e4-5150-4eac-92a1-46d12a26262e
  python3 disney_flow.py import-har --har /root/disney/disneyplus.har
"""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

# --------------------------------------------------------------------------- constants

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0"
CLIENT_ID = "DTCI-DISNEYPLUS.WEB"
CLIENT_ID_PROD = "DTCI-DISNEYPLUS.WEB-PROD"
REDIRECT_URI = "https://www.disneyplus.com/identity/login/passkey"
DS_API_KEY = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
RECAPTCHA_SITE_KEY = "6Lcx8hUtAAAAAA3X3cEnP2NXw35jJutlVQ_Fb1Ln"

LOGIN_BASE = "https://login.disney.com"
GRAPHQL = LOGIN_BASE + "/api/graphql"
BAM_BASE = "https://disney.api.edge.bamgrid.com"
BAM_DEVICE_GQL = BAM_BASE + "/graph/v1/device/graphql"
BAM_PUBLIC_GQL = BAM_BASE + "/v1/public/graphql"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(SCRIPT_DIR, "config.json")
DEFAULT_SESSION = os.path.join(SCRIPT_DIR, "session.json")
DEFAULT_HAR = "/root/disney/disneyplus.har"

# --------------------------------------------------------------------------- queries

Q_REGISTER_DEVICE = (
    "mutation registerDevice($input: RegisterDeviceInput!)"
    "{registerDevice(registerDevice:$input){grant{grantType assertion}}}"
)
Q_UNAUTH_ASSIGNMENTS = """
  query getUnauthenticatedAssignments($input: GetAssignmentsInput!) {
    getUnauthenticatedAssignments(input: $input) {
      experimentAssignments { experimentId featureId featureVersion variantId type }
      flagAssignments { flagValue { featureId flagValueName payload } }
    }
  }
"""
Q_CHECK_USER_FLOW = """
query checkUserFlow($input: CheckUserFlowInput!) {
  checkUserFlow(input: $input) {
    userFlow
    details {
      __typename
      ... on LoginFlowDetails {
        firstInteractionWithBrand
        passwordReset
        authenticationMethods
        authenticationMethodReasons
        mobilePhoneNumberStatus { collectionOptedOut exists verified }
      }
    }
  }
}
"""
Q_DELIVERY_METHODS = """
  query getDeliveryMethods($input: GetDeliveryMethodsInput!) {
    getDeliveryMethods(input: $input) {
      maskedDeliveryMethods {
        __typename
        ... on MaskedEmailDeliveryMethod { type maskedValue verified }
        ... on MaskedMobileNumberDeliveryMethod { type maskedValue }
      }
    }
  }
"""
M_REQUEST_OTP = """
  mutation requestUnauthenticatedOtp($input: RequestUnauthenticatedOtpInput!) {
    requestUnauthenticatedOtp(input: $input) {
      accepted
      challenge {
        signature
        details {
          challengeId
          requestContextHash
          expirationDate
          proofOfWork { algorithm difficulty challenge }
        }
      }
    }
  }
"""
M_REDEEM_OTP = """
  mutation redeemUnauthenticatedOtp($input: RedeemUnauthenticatedOtpInput!) {
    redeemUnauthenticatedOtp(input: $input) {
      idToken
      expiresIn
    }
  }
"""
M_LOGIN = """mutation login($input: LoginInput!) {
  login(input: $input) {
    user {
      keys { identityId swid }
      identity { id swid email username }
      oneIDGuest {
        profile { swid username countryCodeDetected region ageBand emailVerified firstName }
        displayName { namespace displayName proposedDisplayName proposedStatus moderationStatusDate }
        marketing { code subscribed textID }
      }
    }
    tokens { idToken }
    oneIDToken {
      access_token refresh_token swid ttl refresh_ttl scope sso id_token authenticator
      loginValue high_trust_expires_in initial_grant_in_chain_time client_id
      sessionTransferKey exp iat refresh_exp high_trust_exp
    }
  }
}"""
Q_ACTIVE_SESSION = """
query activeSession {
  activeSession {
    sessionId
    isSubscriber
    entitlements
    inSupportedLocation
    account { id }
    profile { id }
    device { id platform }
    location { type countryCode regionName zipCode asn connectionType }
    homeLocation { countryCode }
  }
}
"""
Q_LIST_ACCOUNT_DEVICES = """
query listAccountDevices {
  listAccountDevices{
    devices {
      accountDevice {
          deviceId
          deviceFamily
          applicationRuntime
          deviceProfile
          friendlyDeviceName
          formFactor
      }
      locationV2 {
          physical {
            timeZone { utcOffset utcOffsetWithDst inDst }
            countryCode
            cityName
            stateName
          }
      }
      sessionDetails {
        profileId
        profileInfo {
          profileName
          profileAvatar { id url text { content } }
        }
        generatedOn
        expiresOn
      }
    }
  }
}
"""
M_EXCHANGE_ACTION_GRANT = """
  mutation exchangeAccessTokenForActionGrant($input: ExchangeAccessTokenForActionGrantInput!) {
    exchangeAccessTokenForActionGrant(input: $input) {
      actionGrant
    }
  }
"""
M_LOGOUT_DEVICE_ACTION_GRANT = """
mutation logoutAccountDeviceWithActionGrant($input: LogoutAccountDeviceWithActionGrantInput!) {
  logoutAccountDeviceWithActionGrant(logoutAccountDevice: $input) {
    accepted
  }
}
"""

# --------------------------------------------------------------------------- helpers


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def jwt_payload(token):
    try:
        return json.loads(b64u_dec(token.split(".")[1]))
    except Exception:
        return {}


def jwt_exp(token):
    return jwt_payload(token).get("exp")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_capsolver_key(cfg):
    if cfg.get("capsolver_api_key"):
        return cfg["capsolver_api_key"].strip()
    if os.environ.get("CAPSOLVER_API_KEY"):
        return os.environ["CAPSOLVER_API_KEY"].strip()
    for p in ("/root/prime/.env", os.path.join(SCRIPT_DIR, ".env")):
        try:
            for line in open(p, encoding="utf-8", errors="ignore"):
                if line.startswith("CAPSOLVER_API_KEY="):
                    return line.split("=", 1)[1].strip()
        except OSError:
            pass
    return ""


def load_config(path):
    cfg = {}
    for p in (path, DEFAULT_CONFIG):
        if p and os.path.exists(p):
            try:
                cfg = json.load(open(p, encoding="utf-8"))
                break
            except Exception as ex:
                print("[config] failed to read %s: %s" % (p, ex), file=sys.stderr)
    return cfg


def save_config(path, cfg):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")


def load_session(path):
    if not os.path.exists(path):
        return None
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception as ex:
        print("[session] unreadable: %s" % ex, file=sys.stderr)
        return None


def save_session(path, sess):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sess, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# --------------------------------------------------------------------------- proxy


def ensure_sticky_proxy(proxy):
    """DataImpulse rotating usernames: pin one exit IP per run (__sessid-<hex>)."""
    if not proxy:
        return proxy
    p = urllib.parse.urlparse(proxy if "://" in proxy else "http://" + proxy)
    host = p.hostname or ""
    user = p.username or ""
    if "dataimpulse" not in host or "sessid" in user:
        return proxy
    user2 = "%s__sessid-%s" % (user, secrets.token_hex(4))
    auth = "%s:%s" % (user2, p.password) if p.password is not None else user2
    return "%s://%s@%s:%s" % (p.scheme, auth, host, p.port or 823)


# --------------------------------------------------------------------------- HTTP client


class DisneyClient:
    def __init__(self, proxy=None, impersonate="firefox160", timeout=40, capsolver_key=""):
        self.proxy = proxy
        self.impersonate = impersonate
        self.timeout = timeout
        self.capsolver_key = capsolver_key
        self._cffi = None
        try:
            from curl_cffi import requests as creq
            self._creq = creq
            self._cffi = creq.Session(impersonate=impersonate) if impersonate else creq.Session()
        except Exception as ex:
            raise RuntimeError("curl_cffi is required for this flow: %s" % ex)

    # -- raw request --
    def request(self, method, url, headers=None, data=None, json_body=None, allow_redirects=False, timeout=None):
        h = dict(headers or {})
        proxies = None
        if self.proxy and not re.match(r"^https?://(127\.|localhost|\[::1\])", url):
            proxies = {"http": self.proxy, "https": self.proxy}
        last_ex = None
        for attempt in range(3):
            try:
                r = self._cffi.request(
                    method, url, headers=h, data=data, json=json_body,
                    timeout=timeout or self.timeout, proxies=proxies, allow_redirects=allow_redirects,
                )
                return r
            except Exception as ex:
                last_ex = ex
                msg = str(ex)
                if attempt < 2 and ("CONNECT tunnel failed" in msg or "Connection" in msg or "timed out" in msg):
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
        raise last_ex

    def get(self, url, headers=None, allow_redirects=False, timeout=None):
        return self.request("GET", url, headers=headers, allow_redirects=allow_redirects, timeout=timeout)

    def post_form(self, url, fields, headers=None, allow_redirects=False, timeout=None):
        body = urllib.parse.urlencode(fields)
        h = dict(headers or {})
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return self.request("POST", url, headers=h, data=body, allow_redirects=allow_redirects, timeout=timeout)

    def post_json(self, url, payload, headers=None, timeout=None):
        h = dict(headers or {})
        h.setdefault("Content-Type", "application/json")
        return self.request("POST", url, headers=h, json_body=payload, timeout=timeout)

    # -- CapSolver reCAPTCHA v3 Enterprise bound to the same proxy exit IP --
    def mint_recaptcha(self, action="login", page_url="https://login.disney.com/", attempts=45):
        if not self.capsolver_key:
            raise RuntimeError("CAPSOLVER_API_KEY not configured")
        task = {
            "type": "ReCaptchaV3EnterpriseTask",
            "websiteURL": page_url,
            "websiteKey": RECAPTCHA_SITE_KEY,
            "pageAction": action,
            "userAgent": UA,
        }
        if self.proxy:
            pu = urllib.parse.urlparse(self.proxy)
            task.update({
                "proxyType": pu.scheme or "http",
                "proxyAddress": pu.hostname,
                "proxyPort": pu.port,
                "proxyLogin": urllib.parse.unquote(pu.username or ""),
                "proxyPassword": urllib.parse.unquote(pu.password or ""),
            })
        r = self._cap_post("createTask", {"clientKey": self.capsolver_key, "task": task})
        tid = r.get("taskId")
        if not tid:
            raise RuntimeError("capsolver createTask failed: %s" % json.dumps(r)[:300])
        for _ in range(attempts):
            time.sleep(2)
            rr = self._cap_post("getTaskResult", {"clientKey": self.capsolver_key, "taskId": tid})
            if rr.get("status") == "ready":
                tok = (rr.get("solution") or {}).get("gRecaptchaResponse") or ""
                if len(tok) < 100:
                    raise RuntimeError("capsolver returned a short token (%d)" % len(tok))
                return tok
            if rr.get("status") == "failed" or rr.get("errorId"):
                raise RuntimeError("capsolver failed: %s" % json.dumps(rr)[:300])
        raise RuntimeError("capsolver timeout after %ds" % (attempts * 2))

    @staticmethod
    def _cap_post(path, payload):
        req = urllib.request.Request(
            "https://api.capsolver.com/" + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        return json.loads(urllib.request.urlopen(req, timeout=30).read().decode())


# --------------------------------------------------------------------------- flow steps


def register_device(client):
    """bamgrid registerDevice -> (deviceId, deviceGrant assertion)."""
    h = {
        "User-Agent": UA,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "authorization": DS_API_KEY,
        "x-bamsdk-client-id": "disney-svod-3d9324fc",
        "x-bamsdk-platform": "javascript/windows/firefox",
        "x-bamsdk-version": "36.0.8",
        "x-bamsdk-platform-id": "browser",
        "Origin": "https://www.disneyplus.com",
        "Referer": "https://www.disneyplus.com/",
    }
    inp = {
        "deviceFamily": "microsoft",
        "applicationRuntime": "firefox",
        "deviceProfile": "windows",
        "attributes": {"operatingSystem": "Windows", "operatingSystemVersion": "10.0"},
    }
    r = client.post_json(BAM_DEVICE_GQL, {"query": Q_REGISTER_DEVICE, "variables": {"input": inp}}, headers=h)
    try:
        data = r.json()
    except Exception:
        raise RuntimeError("registerDevice: HTTP %s %s" % (r.status_code, r.text[:200]))
    if not data.get("data"):
        raise RuntimeError("registerDevice failed: %s" % json.dumps(data)[:400])
    grant = data["data"]["registerDevice"]["grant"]["assertion"]
    dev_id = jwt_payload(grant).get("sub")
    if not dev_id:
        raise RuntimeError("registerDevice: no device id in grant")
    return dev_id, grant


def authorize_start(client, dev_id, grant, locale="en-UK", region="en-ID"):
    """GET /authorize with PKCE + twdc_auth_options -> (interaction_token, code_verifier, location)."""
    verifier = secrets.token_hex(48)
    challenge = b64u(hashlib.sha256(verifier.encode()).digest())
    conversation_id = str(uuid.uuid4())
    sdk_install_id = str(uuid.uuid4())
    activity_id = str(uuid.uuid4())
    sdk_swid = str(uuid.uuid4())
    ts = int(time.time() * 1000)
    opts = {
        "conversationId": conversation_id, "sdkInstallId": sdk_install_id, "deviceId": dev_id,
        "ts": ts, "autoRedirect": False, "identityOptions": {}, "deviceGrantAssertion": grant,
        "activity_id": activity_id, "sdkSwid": sdk_swid, "platform": "web", "sdkVersion": "5.2.8",
    }
    state_meta = {
        "conversationId": conversation_id, "sdkInstallId": sdk_install_id, "deviceId": dev_id,
        "ts": ts, "autoRedirect": False, "returnTo": "https://www.disneyplus.com/%s" % region,
    }
    state = secrets.token_hex(16) + ";" + urllib.parse.quote(
        json.dumps(state_meta, separators=(",", ":")), safe="")
    q = urllib.parse.urlencode({
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": "openid api:identity:user.write streaming",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "response_mode": "query",
        "ui_locales": locale,
        "twdc_auth_options": json.dumps(opts, separators=(",", ":")),
    })
    h = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.disneyplus.com/",
        "Upgrade-Insecure-Requests": "1",
    }
    r = client.get(LOGIN_BASE + "/authorize?" + q, headers=h)
    loc = r.headers.get("location") or ""
    if r.status_code != 302 or "interaction_token=" not in loc:
        raise RuntimeError("authorize failed: HTTP %s %s" % (r.status_code, loc[:200]))
    it = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("interaction_token", [""])[0]
    # Fetch the interaction page like the browser does (establishes page context).
    try:
        client.get(loc, headers=h)
    except Exception:
        pass
    return it, verifier, loc


def login_gql_headers(dev_id, grant, locale="en-UK"):
    return {
        "User-Agent": UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/json",
        "x-bamtech-partner": "disney",
        "X-Disney-Identity-Client-Id": CLIENT_ID_PROD,
        "X-Disney-Identity-Passwordless-Support": "true",
        "X-Disney-Identity-Email-Validation-Support": "true",
        "x-dss-client-api-key": DS_API_KEY,
        "Device-ID": dev_id,
        "X-Disney-Identity-Device-Token": grant,
        "X-Disney-Identity-Language-Preference": locale,
        "Origin": LOGIN_BASE,
        "Referer": "%s/en-UK/ID/%s/interaction/id-flow" % (LOGIN_BASE, CLIENT_ID),
    }


def gql_call(client, base_headers, name, query, variables, extra=None):
    h = dict(base_headers)
    h.update(extra or {})
    r = client.post_json(GRAPHQL, {"query": query, "variables": variables}, headers=h)
    try:
        j = r.json()
    except Exception:
        j = {"_raw": r.text[:400]}
    return r.status_code, j


def _pb_varint(field, value):
    out = bytearray([(field << 3) | 0])
    v = int(value)
    if v < 0:
        v += 1 << 64
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_bytes(field, value):
    if isinstance(value, str):
        value = value.encode()
    out = bytearray([(field << 3) | 2])
    n = len(value)
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    out += value
    return bytes(out)


def _recaptcha_ver(client, site_key):
    """Read the recaptcha__en.js release version from enterprise.js."""
    try:
        r = client.get("https://www.google.com/recaptcha/enterprise.js?render=" + site_key,
                       headers={"User-Agent": UA, "Accept": "*/*",
                                "Referer": "https://login.disney.com/",
                                "Accept-Language": "en-US,en;q=0.9"}, timeout=30)
        m = re.search(r"releases/([^/]+)/recaptcha__en\.js", r.text or "")
        if m:
            return m.group(1)
    except Exception:
        pass
    return "HzvUlBBhftrPtgXS-eyBM8Au"


def anchor_mint(client, action="login", origin="https://login.disney.com",
                site_key=RECAPTCHA_SITE_KEY):
    """Headless reCAPTCHA Enterprise mint via anchor -> reload (no CapSolver).

    anchor GET  -> recaptcha-token input + _GRECAPTCHA cookie
    reload POST -> protobuf {f1:ver, f2:anchor_token, f5:rand, f6:"q", f8:action,
                             f14:site_key, f28:20000, f29:30000}
    returns the rresp token (same string the browser puts in g-recaptcha-token).
    """
    ver = _recaptcha_ver(client, site_key)
    pu = urllib.parse.urlparse(origin)
    origin_port = "%s://%s:%s" % (pu.scheme, pu.hostname, pu.port or (443 if pu.scheme == "https" else 80))
    co = base64.b64encode(origin_port.encode()).decode().replace("=", ".")
    cb = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(12))
    anchor_url = (
        "https://www.google.com/recaptcha/enterprise/anchor"
        "?ar=1&k=%s&co=%s&hl=en&v=%s&size=invisible&anchor-ms=20000&execute-ms=30000"
        "&ovv=CADq00gF&cb=%s" % (site_key, co, ver, cb)
    )
    h = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Storage-Access": "none",
        "Sec-GPC": "1",
        "Referer": origin.rstrip("/") + "/",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "iframe",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "cross-site",
        "Priority": "u=4",
    }
    r = client.get(anchor_url, headers=h, timeout=30)
    if r.status_code != 200:
        raise RuntimeError("recaptcha anchor failed: HTTP %s" % r.status_code)
    m = re.search(r'id="recaptcha-token" value="([^"]+)"', r.text or "")
    if not m:
        raise RuntimeError("recaptcha anchor: recaptcha-token input not found")
    anchor_tok = m.group(1)
    body = (
        _pb_bytes(1, ver)
        + _pb_bytes(2, anchor_tok)
        + _pb_bytes(5, str(secrets.randbelow(2 ** 31) - 2 ** 30))
        + _pb_bytes(6, "q")
        + _pb_bytes(8, action)
        + _pb_bytes(14, site_key)
        + _pb_varint(28, 20000)
        + _pb_varint(29, 30000)
    )
    rh = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/x-protobuffer",
        "Origin": "https://www.google.com",
        "Referer": anchor_url,
        "Sec-GPC": "1",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
    }
    r = client.request("POST", "https://www.google.com/recaptcha/enterprise/reload?k=" + site_key,
                       headers=rh, data=body, timeout=30)
    if r.status_code != 200:
        raise RuntimeError("recaptcha reload failed: HTTP %s" % r.status_code)
    text = r.text or ""
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[1] if "\n" in text else text[4:]
    try:
        arr = json.loads(text)
    except Exception:
        raise RuntimeError("recaptcha reload: bad JSON %s" % text[:160])
    if not isinstance(arr, list) or len(arr) < 2 or arr[0] != "rresp" or not isinstance(arr[1], str):
        raise RuntimeError("recaptcha reload: unexpected response %s" % str(arr)[:200])
    if len(arr[1]) < 100:
        raise RuntimeError("recaptcha reload: short token (%d)" % len(arr[1]))
    return arr[1]


def recaptcha_token(client, provider, action):
    if provider == "none":
        return None
    if provider == "capsolver":
        return client.mint_recaptcha(action)
    if provider == "anchor":
        return anchor_mint(client, action)
    raise RuntimeError("unknown recaptcha provider: %s" % provider)


def oauth_token_exchange(client, code, verifier):
    h = {
        "User-Agent": UA,
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.disneyplus.com/",
        "x-dss-client-api-key": DS_API_KEY,
        "X-BAMSDK-Platform-Id": "browser",
        "X-BAMSDK-Platform": "javascript/windows/firefox",
        "X-BAMSDK-Version": "36.0.8",
        "X-Application-Version": "1.1.2",
        "Origin": "https://www.disneyplus.com",
    }
    fields = {
        "grant_type": "authorization_code",
        "redirect_uri": REDIRECT_URI,
        "code": code,
        "code_verifier": verifier,
        "client_id": CLIENT_ID,
    }
    r = client.post_form(LOGIN_BASE + "/token", fields, headers=h)
    if r.status_code != 200:
        raise RuntimeError("token exchange failed: HTTP %s %s" % (r.status_code, r.text[:300]))
    return r.json()


def refresh_tokens(client, refresh_token, access_token=None):
    h = {
        "User-Agent": UA,
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.disneyplus.com/",
        "x-dss-client-api-key": DS_API_KEY,
        "X-BAMSDK-Platform-Id": "browser",
        "X-BAMSDK-Platform": "javascript/windows/firefox",
        "X-BAMSDK-Version": "36.0.11",
        "X-Application-Version": "ac7bd3f8_bap",
        "X-Disney-Identity-Operation": "refreshToken",
        "Origin": "https://www.disneyplus.com",
    }
    if access_token:
        h["authorization"] = "Bearer " + access_token
    fields = {
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": refresh_token,
    }
    r = client.post_form(LOGIN_BASE + "/token", fields, headers=h)
    if r.status_code != 200 and access_token:
        # Retry without the bearer header (expired access token case).
        h.pop("authorization", None)
        r = client.post_form(LOGIN_BASE + "/token", fields, headers=h)
    if r.status_code != 200:
        raise RuntimeError("refresh failed: HTTP %s %s" % (r.status_code, r.text[:300]))
    return r.json()


# --------------------------------------------------------------------------- login flow


def do_login(client, cfg, session_path, provider="capsolver", otp_code=None, locale="en-UK",
             interactive=True):
    email = cfg.get("email")
    password = cfg.get("password")
    if not email or not password:
        raise RuntimeError("missing email/password (config.json or --email/--password)")
    print("[login] account: %s" % email)
    print("[login] 1/7 register device (bamgrid)")
    dev_id, grant = register_device(client)
    print("[login]     deviceId=%s" % dev_id)

    print("[login] 2/7 authorize (PKCE) -> interaction token")
    interaction_token, verifier, loc = authorize_start(client, dev_id, grant, locale=locale)
    print("[login]     interaction_token len=%d" % len(interaction_token))

    h = login_gql_headers(dev_id, grant, locale=locale)

    print("[login] 3/7 checkUserFlow")
    _, j = gql_call(client, h, "checkUserFlow", Q_CHECK_USER_FLOW, {"input": {"alias": {"email": email}}})
    details = ((j.get("data") or {}).get("checkUserFlow") or {}).get("details") or {}
    print("[login]     userFlow=%s methods=%s" % (
        ((j.get("data") or {}).get("checkUserFlow") or {}).get("userFlow"),
        details.get("authenticationMethods")))

    print("[login] 4/7 getDeliveryMethods")
    _, j = gql_call(client, h, "getDeliveryMethods", Q_DELIVERY_METHODS, {"input": {"alias": {"email": email}}})
    methods = ((j.get("data") or {}).get("getDeliveryMethods") or {}).get("maskedDeliveryMethods") or []
    for m in methods:
        print("[login]     %-4s %s verified=%s" % (m.get("type"), m.get("maskedValue"), m.get("verified")))

    otp_token = recaptcha_token(client, provider, "otp_send")
    print("[login] 5/7 requestUnauthenticatedOtp (action otp_send, token=%s)" % (
        len(otp_token) if otp_token else "none"))
    extra = {"g-recaptcha-token": otp_token} if otp_token else {}
    _, j = gql_call(client, h, "requestUnauthenticatedOtp", M_REQUEST_OTP,
                    {"input": {"alias": {"email": email}, "deliveryMethod": "EMAIL", "reason": "LOGIN"}},
                    extra=extra)
    otp_info = ((j.get("data") or {}).get("requestUnauthenticatedOtp") or {})
    print("[login]     accepted=%s challenge=%s" % (otp_info.get("accepted"), bool(otp_info.get("challenge"))))
    if not otp_info.get("accepted") and j.get("errors"):
        e0 = j["errors"][0]
        print("[login]     otp request error: %s (%s)" % (
            (e0.get("message") or "")[:120], (e0.get("extensions") or {}).get("code")))

    print("[login] 6/7 login (action login)")
    login_token = recaptcha_token(client, provider, "login")
    print("[login]     recaptcha token=%s" % (len(login_token) if login_token else "none"))
    extra = {"g-recaptcha-token": login_token} if login_token else {}
    _, j = gql_call(client, h, "login", M_LOGIN,
                    {"input": {"loginValue": email, "password": password}}, extra=extra)
    data = j.get("data") or {}
    id_token = None
    if data.get("login"):
        login = data["login"]
        id_token = ((login.get("tokens") or {}).get("idToken"))
        ident = (login.get("user") or {}).get("identity") or {}
        print("[login]     password login OK: identity=%s" % ident.get("id"))

    if not id_token:
        err = (j.get("errors") or [{}])[0]
        code = (err.get("extensions") or {}).get("code") or ""
        msg = err.get("message") or ""
        print("[login]     login error: %s (%s)" % (msg[:120], code))
        if code == "LOGIN_OTP_VERIFICATION_REQUIRED" or "OTP" in (msg or "").upper():
            print("[login]     Conan requires OTP verification for this device/IP.")
            if not otp_code and interactive and sys.stdin.isatty():
                try:
                    otp_code = input("[login]     Enter OTP code sent to the account email: ").strip()
                except EOFError:
                    otp_code = ""
            if not otp_code:
                raise RuntimeError(
                    "LOGIN_OTP_VERIFICATION_REQUIRED: an OTP was sent to the account email. "
                    "Re-run with --otp-code <code> (or pass it at the prompt).")
            print("[login]     redeemUnauthenticatedOtp")
            _, rj = gql_call(client, h, "redeemUnauthenticatedOtp", M_REDEEM_OTP, {
                "input": {"alias": {"email": email}, "passcode": otp_code,
                          "deliveryMethod": "EMAIL", "reason": "LOGIN"},
            })
            rr = ((rj.get("data") or {}).get("redeemUnauthenticatedOtp") or {})
            id_token = rr.get("idToken")
            if not id_token:
                raise RuntimeError("OTP redeem failed: %s" % json.dumps(rj)[:400])
            print("[login]     OTP redeemed: idToken len=%d" % len(id_token))
        else:
            raise RuntimeError("login failed: %s" % json.dumps(j)[:400])

    print("[login] 7/7 migrate-token -> finish-authorize -> /token")
    mh = {
        "User-Agent": UA,
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "Device-ID": dev_id,
        "X-Disney-Identity-Device-Token": grant,
        "Origin": LOGIN_BASE,
        "Referer": "%s/en-UK/ID/%s/interaction/id-flow" % (LOGIN_BASE, CLIENT_ID),
    }
    r = client.post_form(LOGIN_BASE + "/migrate-token",
                         {"interaction_token": interaction_token, "id_token": id_token,
                          "device_grant": grant}, headers=mh)
    if r.status_code != 200:
        raise RuntimeError("migrate-token failed: HTTP %s %s" % (r.status_code, r.text[:300]))
    mig = r.json()
    sso_id_token = mig.get("id_token") or id_token
    it2 = mig.get("interaction_token") or interaction_token
    print("[login]     migrate-token OK (id_token len=%d, interaction_token len=%d)" % (
        len(sso_id_token), len(it2)))

    r = client.post_form(LOGIN_BASE + "/finish-authorize", {
        "flow_data": json.dumps({"aC": 0, "fI": 0}, separators=(",", ":")),
        "sso_id_token": sso_id_token,
        "interaction_token": it2,
    }, headers={
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": LOGIN_BASE,
        "Referer": "%s/en-UK/ID/%s/interaction/id-flow" % (LOGIN_BASE, CLIENT_ID),
        "Upgrade-Insecure-Requests": "1",
    })
    loc = r.headers.get("location") or ""
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("code", [""])[0]
    if not code:
        raise RuntimeError("finish-authorize failed: HTTP %s loc=%s" % (r.status_code, loc[:200]))
    print("[login]     finish-authorize OK (code len=%d)" % len(code))

    tok = oauth_token_exchange(client, code, verifier)
    sess = {
        "tokens": tok,
        "device": {"id": dev_id, "grant": grant},
        "interaction_token": it2,
        "updated_at": now_iso(),
    }
    save_session(session_path, sess)
    s = tok.get("session") or {}
    print("[login] DONE — session saved: %s" % session_path)
    print("[login]     account=%s subscriber=%s profile=%s expires_in=%s" % (
        (s.get("account") or {}).get("id"), s.get("isSubscriber"),
        (s.get("profile") or {}).get("id"), tok.get("expires_in")))
    return sess


# --------------------------------------------------------------------------- session management


def token_valid(access_token, skew=60):
    exp = jwt_exp(access_token or "")
    return bool(exp) and exp > time.time() + skew


def ensure_access_token(client, cfg, session_path, allow_login=True):
    """Return (session dict, access_token). Uses saved session; refreshes; else logs in."""
    sess = load_session(session_path)
    if sess:
        toks = sess.get("tokens") or {}
        at = toks.get("access_token")
        if at and token_valid(at):
            return sess, at
        rt = toks.get("refresh_token")
        if rt:
            print("[session] access token expired — refreshing via refresh_token")
            try:
                new = refresh_tokens(client, rt, at)
                sess["tokens"] = new
                sess["updated_at"] = now_iso()
                save_session(session_path, sess)
                print("[session] refreshed OK (expires_in=%s)" % new.get("expires_in"))
                return sess, new.get("access_token")
            except Exception as ex:
                print("[session] refresh failed: %s" % ex)
        else:
            print("[session] no refresh_token stored")
    if not allow_login:
        raise RuntimeError("no usable session (run: disney_flow.py login)")
    print("[session] no usable session — doing full login")
    sess = do_login(client, cfg, session_path,
                    provider=cfg.get("recaptcha_provider", "capsolver"),
                    otp_code=cfg.get("otp_code"),
                    locale=cfg.get("locale", "en-UK"))
    return sess, sess["tokens"].get("access_token")


# --------------------------------------------------------------------------- bamgrid public GraphQL


def bam_headers(access_token, personality="bap"):
    h = {
        "User-Agent": UA,
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.disneyplus.com/",
        "x-bamsdk-platform": "javascript/windows/firefox",
        "x-bamsdk-client-id": "disney-svod-3d9324fc",
        "x-application-version": "1.1.2",
        "x-request-yp-id": "624b805dafc5c73635b1a216",
        "x-dss-edge-accept": "vnd.dss.edge+json; version=2",
        "x-bamsdk-version": "36.0.8",
        "x-bamsdk-platform-id": "browser",
        "x-request-id": str(uuid.uuid4()),
        "authorization": "Bearer " + access_token,
        "content-type": "application/json",
        "Origin": "https://www.disneyplus.com",
    }
    if personality == "bap":
        h.update({"x-application-version": "ac7bd3f8_bap", "x-bamsdk-version": "36.0.11"})
    return h


def bam_gql(client, access_token, operation, query, variables=None, personality="bap"):
    url = "%s?operationName=%s" % (BAM_PUBLIC_GQL, operation)
    r = client.post_json(url, {"operationName": operation, "query": query,
                               "variables": variables or {}},
                         headers=bam_headers(access_token, personality))
    try:
        j = r.json()
    except Exception:
        j = {"_raw": r.text[:400]}
    return r.status_code, j


def get_active_session(client, access_token):
    st, j = bam_gql(client, access_token, "activeSession", Q_ACTIVE_SESSION)
    if st != 200 or not (j.get("data") or {}).get("activeSession"):
        raise RuntimeError("activeSession failed: HTTP %s %s" % (st, json.dumps(j)[:400]))
    return j["data"]["activeSession"]


def list_devices(client, access_token):
    st, j = bam_gql(client, access_token, "listAccountDevices", Q_LIST_ACCOUNT_DEVICES)
    if st != 200 or not (j.get("data") or {}).get("listAccountDevices"):
        raise RuntimeError("listAccountDevices failed: HTTP %s %s" % (st, json.dumps(j)[:400]))
    return j["data"]["listAccountDevices"]["devices"]


def remove_device(client, access_token, device_id):
    st, j = bam_gql(client, access_token, "exchangeAccessTokenForActionGrant",
                    M_EXCHANGE_ACTION_GRANT, {"input": {"accessToken": access_token}})
    grant = (((j.get("data") or {}).get("exchangeAccessTokenForActionGrant")) or {}).get("actionGrant")
    if not grant:
        err = ((j.get("errors") or [{}])[0].get("extensions") or {}).get("code") or ""
        if err == "idp.error.auth.auth-time-expired":
            raise RuntimeError(
                "device removal needs a fresh authentication (auth_time expired). "
                "Run a fresh login first (mode login / reauth), then remove.")
        raise RuntimeError("exchangeAccessTokenForActionGrant failed: HTTP %s %s" % (st, json.dumps(j)[:400]))
    st, j = bam_gql(client, access_token, "logoutAccountDeviceWithActionGrant",
                    M_LOGOUT_DEVICE_ACTION_GRANT,
                    {"input": {"actionGrant": grant, "deviceId": device_id}})
    acc = (((j.get("data") or {}).get("logoutAccountDeviceWithActionGrant")) or {}).get("accepted")
    if not acc:
        raise RuntimeError("logoutAccountDeviceWithActionGrant failed: HTTP %s %s" % (st, json.dumps(j)[:400]))
    return True


# --------------------------------------------------------------------------- HAR import


def import_har(har_path, config_path, session_path):
    """Extract account (email/password) + latest token response + device from the HAR."""
    print("[har] reading %s" % har_path)
    d = json.load(open(har_path, encoding="utf-8", errors="replace"))
    E = d["log"]["entries"]
    email = password = None
    latest_tokens = None
    device = None
    interaction_token = None

    for e in E:
        r = e["request"]
        pd = (r.get("postData") or {}).get("text") or ""
        # token responses
        if "/token" in r["url"] and r["method"] == "POST":
            txt = (e.get("response") or {}).get("content", {}).get("text") or ""
            try:
                j = json.loads(txt)
                if "refresh_token" in j:
                    latest_tokens = j
            except Exception:
                pass
        # login mutation -> credentials
        if r["url"] == GRAPHQL and r["method"] == "POST" and pd.startswith("{"):
            try:
                j = json.loads(pd)
                q = j.get("query") or ""
                inp = (j.get("variables") or {}).get("input") or {}
                if "login(input:" in q.replace(" ", "") and inp.get("password"):
                    email = inp.get("loginValue") or inp.get("email") or email
                    password = inp.get("password")
            except Exception:
                pass
        # device token header
        for h in r.get("headers", []):
            if h["name"].lower() == "x-disney-identity-device-token" and device is None:
                tok = h["value"]
                sub = jwt_payload(tok).get("sub")
                if sub:
                    device = {"id": sub, "grant": tok}
        # authorize interaction token
        if r["url"].startswith(LOGIN_BASE + "/authorize") and interaction_token is None:
            loc = ""
            for h in (e.get("response") or {}).get("headers", []):
                if h["name"].lower() == "location":
                    loc = h["value"]
            if "interaction_token=" in loc:
                interaction_token = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get(
                    "interaction_token", [None])[0]

    if not email or not password:
        raise RuntimeError("could not find account credentials in HAR")

    cfg = load_config(config_path)
    cfg["email"] = email
    cfg["password"] = password
    cfg.setdefault("locale", "en-UK")
    cfg.setdefault("impersonate", "firefox160")
    cfg.setdefault("timeout", 40)
    save_config(config_path, cfg)
    print("[har] account: %s / %s -> %s" % (email, "*" * len(password), config_path))

    if latest_tokens:
        sess = {
            "tokens": latest_tokens,
            "device": device or {},
            "interaction_token": interaction_token,
            "updated_at": now_iso(),
            "source": "har:%s" % os.path.basename(har_path),
        }
        save_session(session_path, sess)
        s = latest_tokens.get("session") or {}
        print("[har] tokens: account=%s subscriber=%s expires_in=%s -> %s" % (
            (s.get("account") or {}).get("id"), s.get("isSubscriber"),
            latest_tokens.get("expires_in"), session_path))
    else:
        print("[har] no token response found")
    return cfg


# --------------------------------------------------------------------------- output


def fmt_device_table(devices, current_device_id=None):
    lines = []
    lines.append("%-3s %-38s %-40s %-24s %-10s" % ("#", "deviceId", "device", "location", "session"))
    lines.append("-" * 122)
    for i, dev in enumerate(devices, 1):
        ad = dev.get("accountDevice") or {}
        loc = (((dev.get("locationV2") or {}).get("physical")) or {})
        sd = dev.get("sessionDetails") or {}
        cur = "*" if current_device_id and ad.get("deviceId") == current_device_id else " "
        desc = "%s/%s (%s/%s)" % (ad.get("applicationRuntime"), ad.get("deviceProfile"),
                                  ad.get("deviceFamily"), ad.get("formFactor"))
        locs = ", ".join(x for x in [loc.get("cityName"), loc.get("stateName"), loc.get("countryCode")] if x)
        ses = "active" if sd.get("profileId") else "expired"
        lines.append("%-3s %-38s %-40s %-24s %-10s" % (
            "%d%s" % (i, cur), ad.get("deviceId"), desc[:40], locs[:24], ses))
        lines.append("     name   : %s" % ad.get("friendlyDeviceName"))
        pi = sd.get("profileInfo") or {}
        if pi:
            lines.append("     profile: %s (%s)" % (
                pi.get("profileName"), ((pi.get("profileAvatar") or {}).get("text") or {}).get("content")))
        lines.append("     session: %s -> %s" % (sd.get("generatedOn"), sd.get("expiresOn")))
    return "\n".join(lines)


# --------------------------------------------------------------------------- commands


def cmd_devices(client, cfg, session_path, as_json=False, allow_login=True):
    sess, at = ensure_access_token(client, cfg, session_path, allow_login=allow_login)
    active = get_active_session(client, at)
    devices = list_devices(client, at)
    cur_dev = ((active.get("device") or {}).get("id"))
    acct = (active.get("account") or {}).get("id")
    if as_json:
        print(json.dumps({"activeSession": active, "devices": devices}, indent=2))
        return devices
    print()
    print("Device management — account %s (%s)" % (cfg.get("email") or acct, acct))
    print("subscriber=%s  profile=%s  entitlements=%s" % (
        active.get("isSubscriber"), (active.get("profile") or {}).get("id"),
        ",".join(active.get("entitlements") or [])))
    print("this session device: %s" % cur_dev)
    print(fmt_device_table(devices, current_device_id=cur_dev))
    print("\n(%d devices; * = device of the current session)" % len(devices))
    print("manage-devices page: https://www.disneyplus.com/identity/manage-devices")
    return devices


def cmd_remove(client, cfg, session_path, device_id):
    sess, at = ensure_access_token(client, cfg, session_path)
    devices = list_devices(client, at)
    if not any((d.get("accountDevice") or {}).get("deviceId") == device_id for d in devices):
        raise RuntimeError("device %s not present in listAccountDevices" % device_id)
    remove_device(client, at, device_id)
    print("[remove] device %s removed (logoutAccountDeviceWithActionGrant accepted)" % device_id)
    remaining = list_devices(client, at)
    print(fmt_device_table(remaining))


def cmd_session(session_path):
    sess = load_session(session_path)
    if not sess:
        print("no session file at %s" % session_path)
        return
    toks = sess.get("tokens") or {}
    at = toks.get("access_token") or ""
    rt = toks.get("refresh_token") or ""
    s = toks.get("session") or {}
    print(json.dumps({
        "session_file": session_path,
        "updated_at": sess.get("updated_at"),
        "device": (sess.get("device") or {}).get("id"),
        "account_id": (s.get("account") or {}).get("id"),
        "profile_id": (s.get("profile") or {}).get("id"),
        "isSubscriber": s.get("isSubscriber"),
        "access_token_exp": jwt_exp(at),
        "access_token_valid": token_valid(at),
        "access_token_exp_iso": datetime.fromtimestamp(jwt_exp(at), timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ") if jwt_exp(at) else None,
        "refresh_token_len": len(rt),
        "scope": toks.get("scope"),
    }, indent=2))


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Disney+ login + device management (built from disneyplus.har)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    ap.add_argument("mode", nargs="?", default="all",
                    choices=["all", "login", "refresh", "devices", "remove", "session", "import-har"])
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--session-file", default=DEFAULT_SESSION)
    ap.add_argument("--har", default=DEFAULT_HAR)
    ap.add_argument("--email")
    ap.add_argument("--password")
    ap.add_argument("--proxy")
    ap.add_argument("--no-proxy", action="store_true")
    ap.add_argument("--impersonate")
    ap.add_argument("--locale")
    ap.add_argument("--timeout", type=int)
    ap.add_argument("--recaptcha-provider", choices=["capsolver", "anchor", "none"],
                    help="reCAPTCHA v3 Enterprise provider: anchor (headless anchor->reload), capsolver, none (default: config or capsolver)")
    ap.add_argument("--otp-code", help="OTP code for LOGIN_OTP_VERIFICATION_REQUIRED")
    ap.add_argument("--device-id", help="device to remove (mode remove)")
    ap.add_argument("--json", action="store_true", help="raw JSON output (mode devices)")
    ap.add_argument("--no-login", action="store_true",
                    help="never start a full login; only use/refresh saved session")
    args = ap.parse_args(argv)

    if args.mode == "import-har":
        import_har(args.har, args.config, args.session_file)
        return 0

    if args.mode == "session":
        cmd_session(args.session_file)
        return 0

    cfg = load_config(args.config)
    if args.email:
        cfg["email"] = args.email
    if args.password:
        cfg["password"] = args.password
    if args.locale:
        cfg["locale"] = args.locale
    if args.otp_code:
        cfg["otp_code"] = args.otp_code
    if args.recaptcha_provider:
        cfg["recaptcha_provider"] = args.recaptcha_provider
    impersonate = args.impersonate or cfg.get("impersonate") or "firefox160"
    timeout = args.timeout or int(cfg.get("timeout") or 40)

    proxy = None
    if not args.no_proxy:
        proxy = args.proxy or os.environ.get("DISNEY_PROXY") or cfg.get("proxy")
        proxy = ensure_sticky_proxy(proxy)
        if proxy:
            p = urllib.parse.urlparse(proxy)
            print("[config] proxy -> %s:%s (sticky %s)" % (
                p.hostname, p.port, "yes" if "sessid" in (p.username or "") else "no"))
    else:
        print("[config] proxy disabled (--no-proxy)")

    client = DisneyClient(proxy=proxy, impersonate=impersonate, timeout=timeout,
                          capsolver_key=read_capsolver_key(cfg))

    try:
        if args.mode == "login":
            sess = do_login(client, cfg, args.session_file,
                            provider=cfg.get("recaptcha_provider", "capsolver"),
                            otp_code=cfg.get("otp_code"),
                            locale=cfg.get("locale", "en-UK"))
            if sess:
                cmd_devices(client, cfg, args.session_file, as_json=args.json, allow_login=False)
        elif args.mode == "refresh":
            sess = load_session(args.session_file)
            if not sess or not (sess.get("tokens") or {}).get("refresh_token"):
                raise RuntimeError("no refresh_token in %s" % args.session_file)
            toks = sess["tokens"]
            new = refresh_tokens(client, toks["refresh_token"], toks.get("access_token"))
            sess["tokens"] = new
            sess["updated_at"] = now_iso()
            save_session(args.session_file, sess)
            print("[refresh] OK expires_in=%s session_id=%s" % (new.get("expires_in"), new.get("session_id")))
            cmd_devices(client, cfg, args.session_file, as_json=args.json, allow_login=False)
        elif args.mode == "devices":
            cmd_devices(client, cfg, args.session_file, as_json=args.json,
                        allow_login=not args.no_login)
        elif args.mode == "remove":
            if not args.device_id:
                raise RuntimeError("--device-id is required for remove")
            cmd_remove(client, cfg, args.session_file, args.device_id)
        elif args.mode == "all":
            cmd_devices(client, cfg, args.session_file, as_json=args.json,
                        allow_login=not args.no_login)
        return 0
    except Exception as ex:
        print("[error] %s" % ex, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
