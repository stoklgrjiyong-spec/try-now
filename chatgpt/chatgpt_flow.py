#!/usr/bin/env python3
"""
chatgpt_flow.py — ChatGPT (chatgpt.com) account signup / login over plain HTTP

Flow rebuilt from /root/chatgpt/chatgptregis.har (Chrome HAR of the 2026 web
signup, page chatgpt.com -> chatgpt.com/auth/login_with -> auth.openai.com ->
chatgpt.com/api/auth/callback/openai -> chatgpt.com):

  GET  https://chatgpt.com/                                  (cookies oai-did, __cf_bm, ...)
  GET  https://chatgpt.com/api/auth/csrf                    -> {"csrfToken": ...}
  POST https://chatgpt.com/api/auth/signin/openai?...       (form: callbackUrl, csrfToken, json=true)
       -> {"url": "https://auth.openai.com/oauth/authorize?..."}
  GET  <oauth/authorize URL>                                -> 302 Location: /email-verification?auth_page=...
  GET  <continue_url>                                       (sets auth session cookies)
  POST https://auth.openai.com/api/accounts/passwordless/send-otp
       headers: openai-auth-page: <auth_page>
       -> {"continue_url": ".../email-verification?auth_page=...", "page": {...}}
  (6-digit OTP is sent to the email address)
  GET  <continue_url>
  POST https://auth.openai.com/api/accounts/email-otp/validate  {"code": "123456"}
       -> {"continue_url": ".../about-you?auth_page=...", "page": {"type": "about_you"}}
  GET  <about-you continue_url>
  POST https://auth.openai.com/api/accounts/create_account  {"name": "...", "birthdate": "YYYY-MM-DD"}
       -> {"continue_url": "https://chatgpt.com/api/auth/callback/openai?code=...&state=..."}
  GET  <callback URL>                                        -> 302 to https://chatgpt.com/ (sets session)
  GET  https://chatgpt.com/backend-api/me                    -> user JSON (verifies session)

Interactive by default: running the script with no arguments asks for the
email (Enter keeps config.json), sends the OTP, asks for the 6-digit code,
then asks for full name and birthday (Enter keeps the defaults), and creates
the account. `login` runs the same passwordless-email-OTP chain for an
existing account (no create_account step is needed: after OTP validation the
callback logs you in).

Optional flags remain for scripting; nothing is required.

Modes:
  register (default)   sign up: email -> OTP -> name/birthday -> account
  login                sign in to an existing account (email -> OTP -> session)
  session              show/verify the saved session (/backend-api/me)
"""

import argparse
import getpass
import json
import os
import secrets
import random
import re
import sys
import time
import uuid
from datetime import date, timedelta

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_HAR = os.path.join(SCRIPT_DIR, "chatgptregis.har")
DEFAULT_SESSION = os.path.join(SCRIPT_DIR, "session.json")
DEFAULT_CONFIG = os.path.join(SCRIPT_DIR, "config.json")

CHATGPT = "https://chatgpt.com"
AUTH = "https://auth.openai.com"
SENTINEL = "https://sentinel.openai.com"

SENTINEL_FLOW = "authorize_continue"
SENTINEL_FRAME = SENTINEL + "/backend-api/sentinel/frame.html?sv=20261031bd56"

# Sentinel "p" payload captured in the HAR for flow=authorize_continue. The
# sentinel endpoint accepts it and returns a fresh token; the same value goes
# into the OpenAI-Sentinel-Token header (JSON {"p","t","c","id","flow"}),
# matching the shape the web client sends (see HAR #418/#450/#485).
SENTINEL_P = (
    "gAAAAACWzI3MzAsIk1vbiBEZWMgMjEgMjAyNiAxNDo1MzoyNSBHTVQrMDcwMCAoV2VzdGVybiBJbmRvbmVzaWEg"
    "VGltZSkiLDQzOTU2MzA1OTIsMjMsIk1vemlsbGEvNS4wIChYMTE7IExpbnV4IHg4Nl82NCkgQXBwbGVXZWJL"
    "aXQvNTM3LjM2IChLSFRNTCwgbGlrZSBHZWNrbykgQ2hyb21lLzE1OS4wLjAuMCBTYWZhcmkvNTM3LjM2IiwiaHR0"
    "cHM6Ly9zZW50aW5lbC5vcGVuYWkuY29tL3NlbnRpbmVsLzIwMjYxMDMxYmQ1Ni9zZGsuanMiLG51bGwsImVuLVVT"
    "IiwiZW4tVVMiLDUsImNsaXBib2FyZOKIkltvYmplY3QgQ2xpcGJvYXJkXSIsImxvY2F0aW9uIiwic3RhdHVzIiwx"
    "OTI5LCI0NDI5OTY1ZS1iZDRkLTQyYTgtODI5Zi1mNzdiM2RiZjVlNjEiLCJhdXRoX3BhZ2UiLDE2LDE3OTc4Mzk2"
    "MDM2MDMuNywwLDAsMCwwLDAsMCwwXQ==~S"
)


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


class AuthError(RuntimeError):
    pass


class ChatGPTClient:
    def __init__(self, impersonate="chrome154", proxy=None, timeout=40):
        from curl_cffi import requests as creq
        self._creq = creq
        self.timeout = timeout
        self.proxy = proxy
        self.s = creq.Session(impersonate=impersonate)
        self.csrf = None
        self.oai_did = None

    # -- helpers ----------------------------------------------------------
    def _proxies(self, url):
        if not self.proxy:
            return None
        if url.startswith("http://127.") or url.startswith("http://localhost"):
            return None
        return {"http": self.proxy, "https": self.proxy}

    def _headers(self, extra=None, referer=None, origin=None, content_type=None):
        h = {
            "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                           "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"),
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.6",
            "sec-ch-ua": '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Linux"',
            "sec-gpc": "1",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site",
        }
        if origin:
            h["Origin"] = origin
        if referer:
            h["Referer"] = referer
        if content_type:
            h["Content-Type"] = content_type
        if self.csrf:
            h["x-csrf-token"] = self.csrf
        h.update(extra or {})
        return h

    def request(self, method, url, headers=None, data=None, json_body=None, timeout=None,
                allow_redirects=False):
        last = None
        for attempt in range(3):
            try:
                return self.s.request(method, url, headers=headers, data=data, json=json_body,
                                      timeout=timeout or self.timeout, proxies=self._proxies(url),
                                      allow_redirects=allow_redirects)
            except Exception as ex:
                last = ex
                msg = str(ex)
                if attempt < 2 and ("CONNECT tunnel failed" in msg or "timed out" in msg
                                    or "closed abruptly" in msg or "Connection reset" in msg):
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
        raise last

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    # -- flow steps -------------------------------------------------------
    def bootstrap(self):
        r = self.get(CHATGPT + "/", headers=self._headers({"Accept": "text/html"}))
        self.oai_did = None
        for c in self.s.cookies.jar:
            if c.name == "oai-did" and c.value:
                self.oai_did = c.value
        print("[boot] GET chatgpt.com/ -> %s | oai-did=%s" % (r.status_code, self.oai_did))
        return r

    def get_csrf(self):
        r = self.get(CHATGPT + "/api/auth/csrf", headers=self._headers(referer=CHATGPT + "/"))
        if r.status_code != 200:
            raise AuthError("csrf failed: %s %s" % (r.status_code, r.text[:200]))
        self.csrf = r.json().get("csrfToken")
        print("[auth] csrf token: %s..." % (self.csrf or "")[:16])
        return self.csrf

    def signin(self, email):
        import urllib.parse
        q = urllib.parse.urlencode({"prompt": "login", "screen_hint": "signup",
                                    "login_hint": email,
                                    "auth_session_logging_id": str(uuid.uuid4())})
        url = CHATGPT + "/api/auth/signin/openai?" + q
        data = urllib.parse.urlencode({"callbackUrl": CHATGPT + "/", "csrfToken": self.csrf, "json": "true"})
        r = self.post(url, headers=self._headers({"Content-Type": "application/x-www-form-urlencoded"},
                                                 origin=CHATGPT, referer=CHATGPT + "/"), data=data)
        if r.status_code != 200:
            raise AuthError("signin failed: %s %s" % (r.status_code, r.text[:200]))
        auth_url = r.json().get("url")
        print("[auth] signin -> authorize URL (%d chars)" % len(auth_url or ""))
        return auth_url

    def authorize(self, auth_url):
        nav = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8",
            "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
            "sec-fetch-site": "cross-site", "upgrade-insecure-requests": "1",
            "Referer": CHATGPT + "/",
        }
        r = self.get(auth_url, headers=nav, allow_redirects=False)
        loc = r.headers.get("location")
        if not loc:
            raise AuthError("authorize did not redirect: %s %s" % (r.status_code, r.text[:200]))
        print("[auth] authorize -> %s" % loc[:120])
        return loc

    @staticmethod
    def _auth_page(url):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(url).query)
        return (q.get("auth_page") or [""])[0]

    def open_page(self, url):
        nav = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
               "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
               "sec-fetch-site": "same-origin", "upgrade-insecure-requests": "1",
               "Referer": AUTH + "/"}
        r = self.get(url, headers=nav)
        print("[auth] GET %s -> %s (%dB)" % (url.split("?")[0], r.status_code, len(r.text or "")))
        return r

    def sentinel_token(self, flow=SENTINEL_FLOW):
        """POST sentinel/req (p, id=oai-did, flow) -> token string (HAR #415)."""
        body = {"p": SENTINEL_P, "id": self.oai_did or str(uuid.uuid4()), "flow": flow}
        r = self.post(SENTINEL + "/backend-api/sentinel/req", headers=self._headers(
            {"Content-Type": "text/plain;charset=UTF-8"}, origin=SENTINEL, referer=SENTINEL_FRAME),
            data=json.dumps(body))
        try:
            tok = r.json().get("token")
        except Exception:
            tok = None
        if not tok:
            raise AuthError("sentinel token failed: %s %s" % (r.status_code, r.text[:200]))
        print("[sentinel] token ok (%d chars)" % len(tok))
        return tok

    def _sentinel_headers(self, auth_page, flow=SENTINEL_FLOW):
        """HAR-shaped OpenAI-Sentinel-Token header + openai-auth-page."""
        tok = self.sentinel_token(flow)
        hdr = {"p": SENTINEL_P, "t": "", "c": tok, "id": self.oai_did or "", "flow": flow}
        return {"openai-auth-page": auth_page, "OpenAI-Sentinel-Token": json.dumps(hdr)}

    def send_otp(self, auth_page):
        hdr = self._headers(self._sentinel_headers(auth_page), origin=AUTH, referer=AUTH + "/")
        r = self.post(AUTH + "/api/accounts/passwordless/send-otp", headers=hdr, json_body={})
        if r.status_code != 200:
            raise AuthError("send-otp failed: %s %s" % (r.status_code, r.text[:300]))
        j = r.json()
        print("[otp] send-otp -> 200, continue_url=%s" % (j.get("continue_url") or "")[:100])
        return j

    def validate_otp(self, code, auth_page):
        hdr = self._headers(self._sentinel_headers(auth_page), origin=AUTH, referer=AUTH + "/",
                            content_type="application/json")
        r = self.post(AUTH + "/api/accounts/email-otp/validate", headers=hdr, json_body={"code": code})
        if r.status_code != 200:
            raise AuthError("validate failed: %s %s" % (r.status_code, r.text[:300]))
        j = r.json()
        print("[otp] validate -> 200, continue_url=%s" % (j.get("continue_url") or "")[:100])
        return j

    def create_account(self, name, birthdate, auth_page):
        hdr = self._headers(self._sentinel_headers(auth_page), origin=AUTH, referer=AUTH + "/",
                            content_type="application/json")
        r = self.post(AUTH + "/api/accounts/create_account", headers=hdr,
                      json_body={"name": name, "birthdate": birthdate})
        if r.status_code != 200:
            raise AuthError("create_account failed: %s %s" % (r.status_code, r.text[:300]))
        j = r.json()
        print("[account] create_account -> 200")
        return j

    def follow_callback(self, continue_url):
        r = self.get(continue_url, headers=self._headers(referer=CHATGPT + "/"))
        print("[session] callback -> %s (%dB)" % (r.status_code, len(r.text or "")))
        return r

    def auth_session(self):
        """/api/auth/session -> {accessToken, account:{id,...}, user:{...}}."""
        r = self.get(CHATGPT + "/api/auth/session", headers=self._headers(referer=CHATGPT + "/"))
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, {}

    def me(self, access_token=None, account_id=None):
        """GET /backend-api/me. Needs Authorization: Bearer <accessToken> from
        /api/auth/session (without it the server answers an anonymous ua-... stub)."""
        h = {"oai-device-id": self.oai_did or "", "oai-language": "en"}
        if account_id:
            h["chatgpt-account-id"] = account_id
        if access_token:
            h["Authorization"] = "Bearer " + access_token
        r = self.get(CHATGPT + "/backend-api/me", headers=self._headers(h, referer=CHATGPT + "/"))
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, {"_raw": (r.text or "")[:200]}

    def cookies(self):
        out = []
        seen = set()
        for c in self.s.cookies.jar:
            key = (c.name, c.domain)
            if key in seen:
                continue
            seen.add(key)
            out.append({"name": c.name, "value": c.value, "domain": c.domain, "path": c.path or "/"})
        return out


# --------------------------------------------------------------------------- prompts


def _ask(prompt, default=None, secret=False):
    """Interactive prompt: Enter keeps default; non-tty returns the default."""
    label = prompt + (" [%s]" % default if default else "") + ": "
    if not sys.stdin.isatty():
        return default
    try:
        if secret:
            v = getpass.getpass(label).strip()
        else:
            v = input(label).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return v or default


def _prompt_otp():
    return _ask("Email OTP code (6 digits)")


def _prompt_birthday(default):
    while True:
        v = _ask("Birthday (YYYY-MM-DD)", default)
        if v and re.match(r"^\d{4}-\d{2}-\d{2}$", v):
            return v
        if not sys.stdin.isatty():
            return default
        print("  format must be YYYY-MM-DD")


# --- random 19+ identity (name + birthday) ---------------------------------

FIRST_NAMES = [
    "Aiden", "Lucas", "Ethan", "Noah", "Liam", "Mason", "Logan", "Caleb", "Owen", "Wyatt",
    "Hannah", "Chloe", "Emma", "Olivia", "Avery", "Mia", "Ella", "Grace", "Lily", "Zoe",
    "Daniel", "Marcus", "Nathan", "Ryan", "Tyler", "Brandon", "Kevin", "Jason", "Eric", "Adam",
    "Sarah", "Emily", "Megan", "Rachel", "Lauren", "Ashley", "Natalie", "Brooke", "Claire", "Paige",
    "Ethan", "Dylan", "Cole", "Blake", "Grant", "Spencer", "Trevor", "Derek", "Shane", "Cody",
]
LAST_NAMES = [
    "Carter", "Hayes", "Brooks", "Reed", "Foster", "Sullivan", "Parker", "Bennett", "Collins", "Murphy",
    "Rivera", "Morales", "Nguyen", "Patel", "Kim", "Chen", "Walsh", "Brennan", "Doyle", "Fischer",
    "Lambert", "Holloway", "Sanders", "Watson", "Pierce", "Douglas", "Graham", "Hawkins", "Porter", "Vaughn",
    "Bishop", "Mercer", "Callahan", "Donovan", "Kessler", "McKenzie", "Reyes", "Santos", "Tran", "Vargas",
]


def normalize_username(s):
    """lowercase, strip everything that is not a-z (spaces, digits, dots, etc.)."""
    return re.sub(r"[^a-z]", "", (s or "").lower())


def random_name():
    """Random full name (first + last), e.g. 'Emily Collins'."""
    return "%s %s" % (random.choice(FIRST_NAMES), random.choice(LAST_NAMES))


def random_username():
    """Random lowercase username (a-z only), e.g. 'emilycollins'."""
    return normalize_username(random_name())


def email_to_username(email):
    """Derive a username from an email local part: 'a.b23@x' -> 'ab'."""
    return normalize_username((email or "").split("@")[0])


def random_birthday(min_age=19, max_age=35):
    """Random birthday (YYYY-MM-DD) for an adult >= min_age (default 19+)."""
    today = date.today()
    latest = today.replace(year=today.year - min_age)          # newest allowed (just turned min_age)
    earliest = today.replace(year=today.year - max_age)        # oldest allowed
    span = (latest - earliest).days
    d = earliest + timedelta(days=random.randint(0, max(0, span)))
    return d.strftime("%Y-%m-%d")


def age_of(birthday, today=None):
    """Age in full years for a YYYY-MM-DD birthday."""
    b = date.fromisoformat(birthday)
    today = today or date.today()
    return today.year - b.year - ((today.month, today.day) < (b.month, b.day))


def save_session(path, client, account):
    obj = {"saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "account": account, "cookies": client.cookies()}
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)
    os.chmod(path, 0o600)
    print("[session] saved %s" % path)


# --------------------------------------------------------------------------- modes


def _auth_chain(client, email, name=None, birthday=None, otp=None, create=True):
    """Run email -> OTP -> (create_account) -> callback -> /me."""
    if not email:
        email = _ask("ChatGPT email")
    if not email:
        raise AuthError("email is required")

    client.bootstrap()
    client.get_csrf()
    auth_url = client.signin(email)
    loc = client.authorize(auth_url)
    auth_page = client._auth_page(loc)
    client.open_page(loc)

    sent = client.send_otp(auth_page)
    cont = sent.get("continue_url") or loc
    ap2 = client._auth_page(cont)
    client.open_page(cont)
    print("[otp] OTP sent to %s" % email)

    if not otp:
        otp = _prompt_otp()
    if not otp:
        raise AuthError("OTP code is required")
    val = client.validate_otp(otp, ap2)
    cont2 = val.get("continue_url") or ""
    ap3 = client._auth_page(cont2)

    if create:
        if not name:
            name = _ask("Full name", random_name())
            name = name.strip() or random_name()
        uname = normalize_username(name)
        if uname:
            print("[account] username: %s" % uname)
        if not birthday:
            birthday = _prompt_birthday(random_birthday(19, 35))
        # enforce 19+ even if a birthday came from config/flags
        while birthday and age_of(birthday) < 19:
            print("[age] birthday %s is under 19; generating a random 19+ birthday" % birthday)
            birthday = random_birthday(19, 35)
            if not sys.stdin.isatty():
                break
        client.open_page(cont2)
        created = client.create_account(name, birthday, ap3)
        cont3 = created.get("continue_url") or ""
        client.follow_callback(cont3)
    else:
        client.open_page(cont2)
        # for an existing account the validated OTP continues straight to the
        # callback (or to a consent page); follow whatever URL came back
        if cont2:
            client.follow_callback(cont2)

    sst, sess = client.auth_session()
    acc = (sess.get("account") or {}) if isinstance(sess, dict) else {}
    usr = (sess.get("user") or {}) if isinstance(sess, dict) else {}
    st, who = client.me(access_token=sess.get("accessToken") if isinstance(sess, dict) else None,
                        account_id=acc.get("id"))
    print("[session] /api/auth/session -> %s | user=%s account=%s" % (sst, usr.get("email"), acc.get("id")))
    print("[session] /backend-api/me -> %s %s" % (st, json.dumps(who)[:200]))
    account = {"email": email, "name": name, "birthday": birthday,
               "user": who if isinstance(who, dict) else {},
               "account_id": acc.get("id"), "user_id": usr.get("id")}
    save_session(DEFAULT_SESSION, client, account)
    return account


def do_register(client, email=None, name=None, birthday=None, otp=None):
    return _auth_chain(client, email, name=name, birthday=birthday, otp=otp, create=True)


def do_login(client, email=None, otp=None):
    return _auth_chain(client, email, otp=otp, create=False)


def do_session():
    if not os.path.exists(DEFAULT_SESSION):
        print("no session file at %s" % DEFAULT_SESSION)
        return 1
    sess = json.load(open(DEFAULT_SESSION))
    client = ChatGPTClient()
    for c in sess.get("cookies") or []:
        try:
            client.s.cookies.set(c["name"], c["value"], domain=c.get("domain") or ".chatgpt.com",
                                 path=c.get("path") or "/")
        except Exception:
            pass
    client.oai_did = next((c["value"] for c in sess.get("cookies") or [] if c["name"] == "oai-did"), None)
    sst, j = client.auth_session()
    acc = (j.get("account") or {}) if isinstance(j, dict) else {}
    st, who = client.me(access_token=j.get("accessToken") if isinstance(j, dict) else None,
                        account_id=acc.get("id"))
    print(json.dumps({"saved_at": sess.get("saved_at"), "account": sess.get("account"),
                      "session_http": sst, "user": (j.get("user") if isinstance(j, dict) else None),
                      "account_id": acc.get("id"), "me_http": st, "me": who}, indent=2))
    return 0 if (st == 200 and (who.get("email") if isinstance(who, dict) else None)) else 1


# --------------------------------------------------------------------------- main


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="ChatGPT account signup/login over plain HTTP (interactive by default)",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("mode", nargs="?", default="register", choices=["register", "login", "session"])
    ap.add_argument("--email")
    ap.add_argument("--name")
    ap.add_argument("--birthday", help="YYYY-MM-DD")
    ap.add_argument("--otp", help="email OTP code (skips the prompt)")
    ap.add_argument("--proxy", help="http://user:pass@host:port")
    ap.add_argument("--no-proxy", action="store_true")
    ap.add_argument("--impersonate", default="chrome154")
    ap.add_argument("--timeout", type=int, default=40)
    args = ap.parse_args(argv)

    if args.mode == "session":
        return do_session()

    cfg = {}
    if os.path.exists(DEFAULT_CONFIG):
        try:
            cfg = json.load(open(DEFAULT_CONFIG))
        except Exception:
            cfg = {}
    proxy = None if args.no_proxy else ensure_sticky_proxy(args.proxy or os.environ.get("CHATGPT_PROXY") or cfg.get("proxy"))
    client = ChatGPTClient(impersonate=args.impersonate, proxy=proxy, timeout=args.timeout)
    try:
        if args.mode == "register":
            do_register(client, email=args.email or cfg.get("email"),
                        name=args.name,
                        birthday=args.birthday,
                        otp=args.otp)
        else:
            do_login(client, email=args.email or cfg.get("email"), otp=args.otp)
        return 0
    except AuthError as ex:
        print("[error] %s" % ex, file=sys.stderr)
        return 1
    except Exception as ex:
        print("[error] %s: %s" % (type(ex).__name__, ex), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
