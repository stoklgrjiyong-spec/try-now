#!/usr/bin/env python3
"""Netflix signup flow driver built from the captured HAR.

The HAR records a GraphQL 'CLCS' state-machine flow:
  MembershipStatus -> CLCSWebInitSignup -> CLCSScreenUpdate* (with
  AleProvision / CLCSPreloadScreens / CLCSSendFeedback / AleProvisionMopEncryption).

Each CLCS screen response carries:
  * screen.serverState                       -> `serverState` of the next call
  * <button>.requestScreenUpdate_...         -> `serverScreenUpdate` of the next call
  * <button>.requestScreenUpdate_preload     -> preload state for later screens
  * effect.pollForScreenUpdate_serverScreenUpdate -> continuation after an effect

Modes:
  run    INTERACTIVE screen-driven flow (default): prompts only for
         email, password and (when the card screen appears) card details
  plan   print the flow + dependency graph (no network)
  dry    build every HTTP request from the HAR (no network)
  live   replay the HAR step sequence against the live endpoint:
           - fresh cookie bootstrap (GET / -> /id-en/)
           - live serverState / serverScreenUpdate / preload chaining
           - fresh RSA-OAEP keypair + AleProvision unwrap (CLCS and MOP)
           - JWE dir/A128GCM encryption for email/password fields
           - KGB card encryption (RSA-OAEP-SHA1 to the key in the screen)
           - reCAPTCHA Enterprise tokens from --recaptcha-tokens / --recaptcha

reCAPTCHA tokens are single-use and short-lived (~2 min). Mint them in the
browser with ale-hook/recaptcha-mint.js, then run `live` immediately.

Usage:
  python3 netflix_flow.py                      # interactive (no HAR needed)
  python3 netflix_flow.py HAR                  # same, HAR used as templates if given
  python3 netflix_flow.py plan
  python3 netflix_flow.py HAR plan
  python3 netflix_flow.py HAR dry [--max-body 600]
  python3 netflix_flow.py HAR live --email a@b.c --password 'Secret123!'
       --recaptcha-tokens recaptcha-tokens.json
       [--name NAME] [--plan-choice 3108]
       [--card-number 4111... --card-exp-month 12 --card-exp-year 29
        --card-cvv 123 --card-zip 12345]
       [--delay 1.0] [--timeout 20] [--out captures] [--save-cookies cookies.json]
       [--stop-at-op NAME] [--base-url https://www.netflix.com]
"""

import json
import sys
import os
import time
import gzip
import zlib
import ssl
import socket
import random
import re
import getpass
import secrets
import uuid
import argparse
import hashlib
import base64
import http.client
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse, quote

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False

HOP_HEADERS = {
    "host", "content-length", "cookie", "accept-encoding", "connection",
    "te", "transfer-encoding", "upgrade", "keep-alive", "proxy-connection",
}

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) "
      "Gecko/20100101 Firefox/162.0")


# ------------------------------------------------------------ built-in ------
# Everything below was extracted from the HAR so `run` works with no HAR file.

DEFAULT_LOCALE = "en-ID"
DEFAULT_INIT_SITE_KEY = "6LdqW_EqAAAAAO87Fb_kcZfNzs0IqJRcKiJDYpUv"
PERSISTED_IDS = {
    "MembershipStatus": "3f50f3b3-fff8-48c0-bbd3-5fa2cb04b3c1",
    "CLCSWebInitSignup": "5f611645-1471-447b-a001-93568a41cdf4",
    "CLCSScreenUpdate": "f3662c17-588f-42e0-b6eb-f5b06b224492",
    "CLCSPreloadScreens": "ac0974c0-5dd0-42c3-9813-f1b13834c902",
    "AleProvision": "40fdbbd2-af28-4962-bb30-e0025648e2de",
    "CLCSSendFeedback": "079b2271-196b-4edd-b65c-e9439b22e305",
    "AleProvisionMopEncryption": "f2c1afe3-a6b7-450a-96da-da9ad248ce59",
    "CLCSHookV2": "97d2459f-0679-485f-a06d-30d8f00ca006",
    "CLCSInterstitialProfileGate": "78ab1ca9-4088-4f90-84d9-55688239909e",
}


def default_headers(clcs_bucket=True):
    h = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "content-type": "application/json",
        "x-netflix.context.ui-flavor": "akira",
        "x-netflix.context.hawkins-version": "6.2.0",
        "x-netflix.context.app-version": "vf16ba85d",
        "x-netflix.context.locales": "en-id",
        "x-netflix.request.attempt": "1",
        "Sec-GPC": "1",
        "Connection": "keep-alive",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
    }
    if clcs_bucket:
        h["x-netflix.request.clcs.bucket"] = "high"
    return h


def default_templates():
    return {
        "MembershipStatus": {
            "operation": "MembershipStatus",
            "persisted_id": PERSISTED_IDS["MembershipStatus"],
            "variables": {},
            "headers": default_headers(False),
        },
        "CLCSWebInitSignup": {
            "operation": "CLCSWebInitSignup",
            "persisted_id": PERSISTED_IDS["CLCSWebInitSignup"],
            "variables": {
                "inputNode": "WELCOME",
                "locale": DEFAULT_LOCALE,
                "inputFields": [
                    {"name": "flwssn", "value": {}},
                    {"name": "email", "value": {}},
                    {"name": "recaptchaError", "value": {}},
                    {"name": "recaptchaResponseTime", "value": {}},
                    {"name": "recaptchaSiteKey", "value": {"stringValue": DEFAULT_INIT_SITE_KEY}},
                    {"name": "recaptchaToken", "value": {}},
                ],
            },
            "headers": default_headers(),
        },
        "CLCSScreenUpdate": {
            "operation": "CLCSScreenUpdate",
            "persisted_id": PERSISTED_IDS["CLCSScreenUpdate"],
            "variables": {},
            "headers": default_headers(),
        },
        "CLCSPreloadScreens": {
            "operation": "CLCSPreloadScreens",
            "persisted_id": PERSISTED_IDS["CLCSPreloadScreens"],
            "variables": {"serverStates": []},
            "headers": default_headers(),
        },
        "AleProvision": {
            "operation": "AleProvision",
            "persisted_id": PERSISTED_IDS["AleProvision"],
            "variables": {
                "keyProvisionReq": {
                    "ver": 1, "scheme": "A128GCM", "type": "CLCS",
                    "keyx": {"scheme": "RSA-OAEP-256", "data": {"pubkey": ""}},
                }
            },
            "headers": default_headers(False),
        },
        "CLCSSendFeedback": {
            "operation": "CLCSSendFeedback",
            "persisted_id": PERSISTED_IDS["CLCSSendFeedback"],
            "variables": {"inputFields": [], "serverFeedback": "", "serverState": ""},
            "headers": default_headers(),
        },
        "CLCSHookV2": {
            "operation": "CLCSHookV2",
            "persisted_id": PERSISTED_IDS["CLCSHookV2"],
            "variables": {
                "locale": DEFAULT_LOCALE,
                "flowName": "loginWeb",
                "parameters": [
                    {"name": "growthAction", "value": {"stringValue": "INITIATE_USER_JOURNEY"}},
                    {"name": "fromTv", "value": {"booleanValue": False}},
                    {"name": "flwssn", "value": {"stringValue": ""}},
                ],
            },
            "headers": default_headers(),
        },
        "CLCSInterstitialProfileGate": {
            "operation": "CLCSInterstitialProfileGate",
            "persisted_id": PERSISTED_IDS["CLCSInterstitialProfileGate"],
            "variables": {"format": "HTML", "resolutionMode": "WEB_2X"},
            "headers": default_headers(False),
        },
    }


def load_har(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)["log"]


def is_graphql(e):
    return "/graphql" in e.get("request", {}).get("url", "") and e["request"].get("method") == "POST"


def req_json(e):
    try:
        return json.loads(e["request"]["postData"]["text"])
    except Exception:
        return None


def resp_json(e):
    try:
        return json.loads(e["response"]["content"].get("text") or "")
    except Exception:
        return None


def find_paths(obj, needle, path=""):
    """Return JSON paths where string == needle."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and v == needle:
                out.append(f"{path}.{k}" if path else k)
            elif isinstance(v, (dict, list)):
                out.extend(find_paths(v, needle, f"{path}.{k}" if path else k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, str) and v == needle:
                out.append(f"{path}[{i}]")
            elif isinstance(v, (dict, list)):
                out.extend(find_paths(v, needle, f"{path}[{i}]"))
    return out


def get_path(obj, path):
    """Resolve a dotted JSON path like 'data.result.screen.serverState'."""
    cur = obj
    for part in path.replace("[", ".[").split("."):
        if not part:
            continue
        if part.startswith("[") and part.endswith("]"):
            cur = cur[int(part[1:-1])]
        else:
            cur = cur[part]
    return cur


def walk_trigger_nodes(obj, path=""):
    """Yield (path, node) for every CLCSRequestScreenUpdate-like dict."""
    if isinstance(obj, dict):
        if "requestScreenUpdate_serverScreenUpdate" in obj:
            yield path, obj
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from walk_trigger_nodes(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                yield from walk_trigger_nodes(v, f"{path}[{i}]")


def walk_effect_nodes(obj, path=""):
    if isinstance(obj, dict):
        if "pollForScreenUpdate_serverScreenUpdate" in obj:
            yield path, obj
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from walk_effect_nodes(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                yield from walk_effect_nodes(v, f"{path}[{i}]")


def node_command(har_resp_json, path):
    try:
        node = get_path(har_resp_json, path)
    except Exception:
        return None, None
    cmd = None
    if isinstance(node, dict):
        cmd = node.get("loggingCommand") or node.get("effectType")
    return cmd, None


def extract_step_info(idx, e, all_entries):
    body = req_json(e)
    if not body:
        return None
    op = body.get("operationName")
    variables = body.get("variables") or {}
    resp_j = resp_json(e)
    info = {
        "idx": idx,
        "operation": op,
        "persisted_id": ((body.get("extensions") or {}).get("persistedQuery") or {}).get("id"),
        "variables": variables,
        "input_fields": [f.get("name") for f in (variables.get("inputFields") or [])],
        "dep": {},
        "resp_size": len(e["response"]["content"].get("text") or ""),
        "status": e["response"].get("status"),
        "note": None,
        "headers": {h["name"]: h["value"] for h in e["request"].get("headers", [])},
    }
    if resp_j is None:
        return info

    for var_name in ("serverState", "serverScreenUpdate"):
        val = variables.get(var_name)
        if not val:
            continue
        for j in range(idx - 1, -1, -1):
            pj = resp_json(all_entries[j])
            if pj is None:
                continue
            paths = find_paths(pj, val)
            if paths:
                cmd, _ = node_command(pj, paths[0]) if var_name == "serverScreenUpdate" else (None, None)
                info["dep"][var_name] = {"from": j, "path": paths[0], "command": cmd}
                break
    if "serverStates" in variables and variables["serverStates"]:
        val = variables["serverStates"][0]
        for j in range(idx - 1, -1, -1):
            pj = resp_json(all_entries[j])
            if pj is None:
                continue
            paths = find_paths(pj, val)
            if paths:
                info["dep"]["serverStates"] = {"from": j, "path": paths[0]}
                break

    enc = []
    for f in (variables.get("inputFields") or []):
        v = f.get("value") or {}
        if "encryptedStringValue" in v:
            enc.append(f.get("name"))
    if enc:
        info["note"] = "encrypted fields tied to AleProvision key: " + ",".join(enc)
    if "encryptedCard" in info["input_fields"]:
        info["note"] = (info["note"] + "; " if info["note"] else "") + "card data (JWE) in encryptedCard"
    return info


def build_flow(log):
    entries = log.get("entries", [])
    steps = []
    for i, e in enumerate(entries):
        if is_graphql(e):
            info = extract_step_info(i, e, entries)
            if info:
                steps.append(info)
    return steps, entries


# -------------------------------------------------------------- crypto -------

def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def gen_ale_keypair():
    """Fresh RSA-OAEP-2048 keypair, SPKI DER base64url (matches ALE pubkey wire)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, b64u_enc(spki)


def unwrap_wrappedkey(priv, wrappedkey_b64u):
    ct = b64u_dec(wrappedkey_b64u)
    return priv.decrypt(
        ct,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def jwe_encrypt_dir(plaintext, key16, kid):
    """Compact JWE: alg=dir, enc=A128GCM, AAD = b64url(header) (Netflix ALE)."""
    header = json.dumps({"alg": "dir", "enc": "A128GCM", "kid": kid},
                        separators=(",", ":")).encode()
    hb = b64u_enc(header)
    iv = os.urandom(12)
    ct = AESGCM(key16).encrypt(iv, plaintext.encode(), hb.encode())
    return f"{hb}..{b64u_enc(iv)}.{b64u_enc(ct[:-16])}.{b64u_enc(ct[-16:])}"


def build_encrypted_card(card, pubkey):
    """KGB card encryption: RSA-OAEP-SHA1(JSON {cc:{...}}) -> {VERSION:1, PAYLOAD}."""
    cc = {}
    for k in ("num", "expMon", "expYr", "cvv", "zip", "customer_provided_id"):
        if card.get(k) not in (None, ""):
            cc[k] = str(card[k])
    yr = cc.get("expYr")
    if yr:
        try:
            y = int(yr, 10)
            if 0 < y < 100:
                cc["expYr"] = str(y + 2000)
        except ValueError:
            pass
    plaintext = json.dumps({"cc": cc}, separators=(",", ":")).encode()
    n = int(pubkey["modulus"], 16)
    e = int(pubkey["exponent"], 16)
    pub = rsa.RSAPublicNumbers(e, n).public_key()
    ct = pub.encrypt(plaintext, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))
    edata = base64.b64encode(ct).decode()
    inner = '{"EDATA":"' + edata + '","AID":' + str(pubkey["aid"]) + ',"KID":' + str(pubkey["kid"]) + '}'
    payload = base64.b64encode(inner.encode()).decode()
    return '{ "VERSION": 1, "PAYLOAD":"' + payload + '"}'


def find_encrypt_card_pubkey(obj):
    def walk(o):
        if isinstance(o, dict):
            if all(k in o for k in ("modulus", "exponent", "kid", "aid")) \
                    and isinstance(o.get("modulus"), str) and isinstance(o.get("exponent"), str):
                return o
            for v in o.values():
                r = walk(v)
                if r:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = walk(v)
                if r:
                    return r
        return None
    return walk(obj)


def find_recaptcha_sitekey(obj):
    """First siteKey from a ReCaptchaConfiguration in a screen response."""
    found = []
    def walk(o):
        if isinstance(o, dict):
            if isinstance(o.get("siteKey"), str) and len(o["siteKey"]) > 20 and (
                    "timeoutMs" in o or "action" in o):
                found.append(o["siteKey"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return found[0] if found else None


def find_alerts(obj):
    out = []
    def walk(o):
        if isinstance(o, dict):
            eh = o.get("errorHandling")
            if isinstance(eh, dict) and isinstance(eh.get("alert"), dict):
                msg = (eh["alert"].get("message") or {}).get("value")
                if msg:
                    out.append(msg)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return out


def find_active_alerts(rj):
    """Only alerts from an active error effect (not static errorHandling templates
    embedded in every screen's component tree)."""
    out = []
    if not isinstance(rj, dict):
        return out
    data = rj.get("data") or {}
    res = data.get("result")
    if isinstance(res, dict):
        is_effect = (res.get("screenUpdateType") == "CLCSScreenUpdateEffect") or (
            "effect" in res and not res.get("screen"))
        if is_effect:
            out.extend(find_alerts(res.get("effect") or res))
    return sorted(set(out))


# -------------------------------------------------------------- proxy --------

def parse_proxy(proxy):
    """Parse http://user:pass@host:port -> dict for CONNECT tunnelling."""
    if not proxy:
        return None
    if isinstance(proxy, dict):
        return proxy
    p = urlparse(proxy if "://" in proxy else "http://" + proxy)
    if not p.hostname:
        return None
    auth = None
    if p.username is not None:
        raw = f"{p.username}:{p.password or ''}".encode()
        auth = "Basic " + base64.b64encode(raw).decode()
    return {"host": p.hostname, "port": p.port or 8080, "auth": auth}


def ensure_sticky_proxy(proxy):
    """DataImpulse: append __sessid-<rand> to a rotating username so all
    requests of one run exit through the same Indonesian IP."""
    if not proxy:
        return proxy
    p = urlparse(proxy if "://" in proxy else "http://" + proxy)
    host = p.hostname or ""
    user = p.username or ""
    if "dataimpulse" not in host or "sessid" in user:
        return proxy
    user2 = f"{user}__sessid-{secrets.token_hex(4)}"
    auth = f"{user2}:{p.password}" if p.password is not None else user2
    return f"{p.scheme}://{auth}@{host}:{p.port or 823}"


def open_tunnel(parsed, proxy, timeout):
    """Return an HTTPS/HTTP connection to parsed URL, tunnelled via proxy if set."""
    if proxy:
        conn = http.client.HTTPSConnection(proxy["host"], proxy["port"], timeout=timeout,
                                           context=ssl.create_default_context())
        tunnel_headers = {"Proxy-Authorization": proxy["auth"]} if proxy.get("auth") else None
        conn.set_tunnel(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80),
                        headers=tunnel_headers)
        return conn
    if parsed.scheme == "https":
        return http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                           timeout=timeout, context=ssl.create_default_context())
    return http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout)


# -------------------------------------------------------------- session ------

class Session:
    def __init__(self, base_url="https://www.netflix.com", proxy=None, impersonate=None):
        self.base_url = base_url.rstrip("/")
        self.cookies = {}
        self.toplevel_uuid = str(uuid.uuid4())
        self.last_server_state = None
        self.proxy_url = proxy
        self.proxy = parse_proxy(proxy)
        self.impersonate = impersonate
        self._cffi = None
        if impersonate:
            try:
                from curl_cffi import requests as creq
                self._cffi = creq.Session(impersonate=impersonate)
            except Exception:
                self._cffi = None

    def _cookie_header(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items() if v is not None)

    def _absorb_cookies(self, headers):
        for name, val in headers:
            if name.lower() != "set-cookie":
                continue
            first = val.split(";", 1)[0]
            if "=" in first:
                k, v = first.split("=", 1)
                self.cookies[k.strip()] = v.strip()

    def request_raw(self, method, url, headers=None, body=None, timeout=20):
        parsed = urlparse(url)
        hdrs = dict(headers or {})
        if self.cookies:
            hdrs["Cookie"] = self._cookie_header()
        use_proxy = self.proxy if parsed.hostname not in ("127.0.0.1", "localhost", "::1") else None
        if self.impersonate:
            return self._request_curl_cffi(method, url, hdrs, body, timeout, use_proxy)
        if use_proxy:
            conn = open_tunnel(urlparse("https://" + parsed.hostname + (":" + str(parsed.port) if parsed.port else "")), use_proxy, timeout)
            # request over tunnel uses origin-form path on the target
        else:
            conn = open_tunnel(parsed, None, timeout)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = resp.getheaders()
        status = resp.status
        conn.close()
        enc = dict((k.lower(), v) for k, v in resp_headers).get("content-encoding", "")
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)
        self._absorb_cookies(resp_headers)
        return status, resp_headers, raw

    def _request_curl_cffi(self, method, url, hdrs, body, timeout, use_proxy):
        try:
            from curl_cffi import requests as creq
        except Exception as ex:
            raise RuntimeError(f"curl_cffi not available: {ex}")
        h = dict(hdrs)
        # let curl_cffi manage framing headers
        for k in ("content-length", "host", "accept-encoding", "connection", "te"):
            for kk in [x for x in h if x.lower() == k]:
                h.pop(kk, None)
        proxies = None
        if use_proxy and self.proxy_url:
            proxies = {"http": self.proxy_url, "https": self.proxy_url}
        sess = self._cffi or creq.Session(impersonate=self.impersonate)
        try:
            sess.cookies.clear()  # we manage cookies ourselves via the Cookie header
        except Exception:
            pass
        r = sess.request(method, url, headers=h, data=body, timeout=timeout,
                         proxies=proxies, allow_redirects=False)
        status = r.status_code
        raw = r.content
        resp_headers = list(r.headers.multi_items()) if hasattr(r.headers, "multi_items") else list(r.headers.items())
        # curl decompresses gzip automatically -> only decompress if still compressed
        if raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.decompress(raw)
            except Exception:
                pass
        try:
            for ck in r.cookies.jar:
                if ck.name:
                    self.cookies[ck.name] = ck.value
        except Exception:
            pass
        return status, resp_headers, raw

    def bootstrap(self):
        """Fresh session: GET / (sets flwssn, nfvdid, NetflixId) then /id-en/ (gsid)."""
        base_headers = {
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
        out = []
        for path in ("/", "/id-en/"):
            url = self.base_url + path
            try:
                st, hdrs, raw = self.request_raw("GET", url, headers=base_headers, timeout=20)
            except Exception as ex:
                print(f"  [bootstrap] {url} failed: {type(ex).__name__}: {ex}")
                return False
            out.append((url, st, len(raw)))
            loc = dict((k.lower(), v) for k, v in hdrs).get("location")
            if loc and st in (301, 302, 303, 307):
                nxt = loc if loc.startswith("http") else self.base_url + loc
                try:
                    st2, hdrs2, raw2 = self.request_raw("GET", nxt, headers=base_headers, timeout=20)
                    out.append((nxt, st2, len(raw2)))
                except Exception:
                    pass
        for u, st, n in out:
            print(f"  [bootstrap] GET {u} -> {st} ({n}B)")
        print(f"  [bootstrap] cookies: {sorted(self.cookies.keys())}")
        return True

    def seed_cookies_from_har(self, entries):
        for e in entries:
            u = e["request"].get("url", "")
            if "www.netflix.com" in u and e["request"].get("cookies"):
                for c in e["request"]["cookies"]:
                    self.cookies.setdefault(c.get("name"), c.get("value"))
        return self.cookies

    def graphql(self, op, body_obj, headers_template, referer_url, ale_token=None, timeout=20):
        parsed = urlparse(self.base_url)
        body = json.dumps(body_obj, separators=(",", ":")).encode()
        tmpl = {}
        for k, v in (headers_template or {}).items():
            if k.lower() in HOP_HEADERS:
                continue
            tmpl[k.lower()] = v
        merged = {
            "user-agent": tmpl.get("user-agent", UA),
            "accept": tmpl.get("accept", "*/*"),
            "accept-language": tmpl.get("accept-language", "en-US,en;q=0.9"),
            "accept-encoding": "gzip, deflate, br, zstd" if self.impersonate else "gzip, deflate",
            "referer": referer_url,
            "x-netflix.request.id": uuid.uuid4().hex,
            "content-type": "application/json",
            "x-netflix.context.ale.token": ale_token,
            "x-netflix.context.app-version": tmpl.get("x-netflix.context.app-version", "vf16ba85d"),
            "x-netflix.context.hawkins-version": tmpl.get("x-netflix.context.hawkins-version", "6.2.0"),
            "x-netflix.context.locales": tmpl.get("x-netflix.context.locales", "en-id"),
            "x-netflix.context.operation-name": op,
            "x-netflix.context.ui-flavor": tmpl.get("x-netflix.context.ui-flavor", "akira"),
            "x-netflix.request.clcs.bucket": tmpl.get("x-netflix.request.clcs.bucket", "high"),
            "x-netflix.request.originating.url": referer_url,
            "x-netflix.request.toplevel.uuid": self.toplevel_uuid,
            "x-netflix.request.attempt": "1",
            "x-netflix.request.client.context": tmpl.get("x-netflix.request.client.context", json.dumps({"appstate": "foreground"})),
            "content-length": str(len(body)),
            "origin": f"{parsed.scheme}://{parsed.netloc}",
            "sec-gpc": "1",
            "connection": "keep-alive",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
            "te": "trailers",
        }
        headers = {k: v for k, v in merged.items() if v is not None}
        url = self.base_url + "/graphql"
        return self.request_raw("POST", url, headers=headers, body=body, timeout=timeout)


# ---------------------------------------------------------- recaptcha --------

def _pb_varint(n):
    out = bytearray()
    n &= (1 << 64) - 1
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_bytes(field, val):
    b = val.encode() if isinstance(val, str) else val
    return _pb_varint((field << 3) | 2) + _pb_varint(len(b)) + b


def _pb_int(field, val):
    return _pb_varint((field << 3) | 0) + _pb_varint(val)


class RecaptchaMinter:
    """Headless reCAPTCHA Enterprise token mint (anchor -> reload).

    GET  .../recaptcha/enterprise/anchor?ar=1&k=<key>&co=<b64 origin>&hl=en&v=<ver>&size=invisible
      -> HTML has <input id="recaptcha-token" value="03AIVhkD..."> and sets _GRECAPTCHA cookie
    POST .../recaptcha/enterprise/reload?k=<key>
      protobuf: f1=version, f2=anchor_token, f5=random int32 str, f6="q",
                f14=siteKey, f28=20000, f29=30000
      -> )]}' ["rresp","<0cAIVhkD... token>",...]
    """

    def __init__(self, origin="https://www.netflix.com", timeout=20, proxy=None):
        self.origin = origin.rstrip("/")
        self.timeout = timeout
        self._ver_cache = {}
        self.proxy = parse_proxy(proxy)

    def _request(self, method, url, headers, body=None):
        parsed = urlparse(url)
        conn = open_tunnel(parsed, self.proxy, self.timeout)
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        hs = resp.getheaders()
        st = resp.status
        conn.close()
        enc = dict((k.lower(), v) for k, v in hs).get("content-encoding", "")
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)
        return st, hs, raw

    def _base_headers(self):
        return {
            "User-Agent": UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Sec-GPC": "1",
        }

    def version(self, site_key):
        if site_key in self._ver_cache:
            return self._ver_cache[site_key]
        h = self._base_headers()
        h.update({"Accept": "*/*", "Referer": self.origin + "/"})
        st, _, raw = self._request(
            "GET", f"https://www.google.com/recaptcha/enterprise.js?render={site_key}", h)
        m = re.search(r"releases/([^/]+)/recaptcha__en\.js", raw.decode("utf-8", "replace"))
        ver = m.group(1) if m else "HzvUlBBhftrPtgXS-eyBM8Au"
        self._ver_cache[site_key] = ver
        return ver

    def _origin_with_port(self):
        p = urlparse(self.origin)
        if p.port:
            return f"{p.scheme}://{p.hostname}:{p.port}"
        return f"{p.scheme}://{p.hostname}" + (":443" if p.scheme == "https" else ":80")

    @staticmethod
    def _parse_anchor_token(html):
        m = re.search(r'<input[^>]*id=["\']recaptcha-token["\'][^>]*>', html)
        if m:
            v = re.search(r'value=["\']([^"\']+)["\']', m.group(0))
            if v:
                return v.group(1)
        m = re.search(r'id=["\']recaptcha-token["\'][^>]*value=["\']([^"\']+)["\']', html)
        return m.group(1) if m else None

    def mint(self, site_key):
        last = None
        for attempt in range(3):
            try:
                return self._mint_once(site_key)
            except Exception as ex:
                last = ex
                time.sleep(0.5 * (attempt + 1))
        raise last

    def _mint_once(self, site_key):
        ver = self.version(site_key)
        co = base64.b64encode(self._origin_with_port().encode()).decode()
        anchor_url = (
            "https://www.google.com/recaptcha/enterprise/anchor"
            f"?ar=1&k={site_key}&co={quote(co, safe='')}&hl=en&v={ver}"
            "&size=invisible&anchor-ms=20000"
        )
        h = self._base_headers()
        h.update({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": anchor_url,
            "Upgrade-Insecure-Requests": "1",
        })
        st, hs, raw = self._request("GET", anchor_url, h)
        if st != 200:
            raise RuntimeError(f"anchor GET failed: HTTP {st}")
        html = raw.decode("utf-8", "replace")
        anchor_tok = self._parse_anchor_token(html)
        if not anchor_tok:
            raise RuntimeError("anchor token input not found in HTML")
        cookie = ""
        for k, v in hs:
            if k.lower() == "set-cookie":
                first = v.split(";", 1)[0]
                if first.startswith("_GRECAPTCHA="):
                    cookie = first
        body = (
            _pb_bytes(1, ver)
            + _pb_bytes(2, anchor_tok)
            + _pb_bytes(5, str(random.randint(-2**31, 2**31 - 1)))
            + _pb_bytes(6, "q")
            + _pb_bytes(14, site_key)
            + _pb_int(28, 20000)
            + _pb_int(29, 30000)
        )
        rel_url = f"https://www.google.com/recaptcha/enterprise/reload?k={site_key}"
        rh = self._base_headers()
        rh.update({
            "Accept": "*/*",
            "Content-Type": "application/x-protobuffer",
            "Content-Length": str(len(body)),
            "Origin": "https://www.google.com",
            "Referer": anchor_url,
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
        })
        if cookie:
            rh["Cookie"] = cookie
        st2, _, raw2 = self._request("POST", rel_url, rh, body=body)
        if st2 != 200:
            raise RuntimeError(f"reload POST failed: HTTP {st2}")
        text = raw2.decode("utf-8", "replace")
        if text.startswith(")]}'"):
            text = text.split("\n", 1)[1] if "\n" in text else text[4:]
        arr = json.loads(text)
        if not isinstance(arr, list) or len(arr) < 2 or arr[0] != "rresp" or not isinstance(arr[1], str):
            raise RuntimeError(f"unexpected reload response: {str(arr)[:200]}")
        return arr[1]


class CapsolverMinter:
    """reCAPTCHA Enterprise token via CapSolver (env CAPSOLVER_API_KEY)."""

    def __init__(self, page_url, timeout=120, api_key=None):
        self.page_url = page_url
        self.timeout = timeout
        self.api_key = api_key or os.environ.get("CAPSOLVER_API_KEY")

    def _post(self, path, payload):
        import urllib.request
        req = urllib.request.Request(
            "https://api.capsolver.com/" + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    def mint(self, site_key):
        if not self.api_key:
            raise RuntimeError("CAPSOLVER_API_KEY env not set")
        r = self._post("createTask", {"clientKey": self.api_key, "task": {
            "type": "ReCaptchaV3EnterpriseTaskProxyLess",
            "websiteURL": self.page_url,
            "websiteKey": site_key,
        }})
        if r.get("errorId"):
            raise RuntimeError(f"capsolver createTask failed: {r.get('errorCode')} {r.get('errorDescription')}")
        tid = r.get("taskId")
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            time.sleep(2)
            rr = self._post("getTaskResult", {"clientKey": self.api_key, "taskId": tid})
            if rr.get("status") == "ready":
                tok = (rr.get("solution") or {}).get("gRecaptchaResponse")
                if tok:
                    return tok
            if rr.get("status") == "failed" or rr.get("errorId"):
                raise RuntimeError(f"capsolver failed: {rr.get('errorCode')} {rr.get('errorDescription')}")
        raise RuntimeError("capsolver timeout")


class RecaptchaPool:
    """Token pool keyed by siteKey (FIFO list) or by HAR step index."""

    def __init__(self, path=None, inline=None):
        self.by_site = defaultdict(list)
        self.by_step = {}
        if path:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            for k, v in data.items():
                if str(k).isdigit():
                    self.by_step[int(k)] = v[0] if isinstance(v, list) else v
                elif isinstance(v, list):
                    self.by_site[k].extend(v)
                elif isinstance(v, str):
                    self.by_site[k].append(v)
        for item in (inline or []):
            if "=" in item:
                k, v = item.split("=", 1)
                if k.isdigit():
                    self.by_step[int(k)] = v
                else:
                    self.by_site[k].append(v)

    def has_any(self):
        return bool(self.by_step) or any(self.by_site.values())

    def try_take(self, step_idx, site_key):
        if step_idx in self.by_step:
            return self.by_step.pop(step_idx)
        lst = self.by_site.get(site_key)
        if lst:
            return lst.pop(0)
        return None

    def take(self, step_idx, site_key):
        tok = self.try_take(step_idx, site_key)
        if tok is None:
            raise RuntimeError(
                f"no reCAPTCHA token for step #{step_idx} siteKey={site_key}. "
                f"Mint with ale-hook/recaptcha-mint.js and pass --recaptcha-tokens recaptcha-tokens.json")
        return tok


# ---------------------------------------------------------- field helpers ----

def set_field(fields, name, kind, value):
    for f in fields:
        if f.get("name") == name:
            f["value"] = {kind: value}
            return True
    return False


def get_field(fields, name):
    for f in fields:
        if f.get("name") == name:
            return (f.get("value") or {})
    return None


def find_vars_response(resp_obj, prev_idx_list, live_responses):
    """Search most recent live responses for a recaptcha siteKey."""
    for idx in reversed(prev_idx_list):
        rj = live_responses.get(idx)
        if not rj:
            continue
        sk = find_recaptcha_sitekey(rj)
        if sk:
            return sk
    return None


# ------------------------------------------------------------- plan/dry ------

def cmd_plan(log, args):
    steps, entries = build_flow(log)
    print(f"{len(steps)} GraphQL steps in HAR")
    print(f"{'IDX':>4}  {'OPERATION':26} {'STATUS':>6}  DETAILS")
    for s in steps:
        bits = []
        if s["input_fields"]:
            bits.append("fields=" + ",".join(f for f in s["input_fields"] if f))
        for var, d in s["dep"].items():
            cmd = f" [{d['command']}]" if d.get("command") else ""
            bits.append(f"{var}<-#{d['from']}{cmd}")
        if s["persisted_id"]:
            bits.append("pq=" + s["persisted_id"][:8])
        if s["note"]:
            bits.append("note=" + s["note"])
        print(f"{s['idx']:4}  {s['operation']:26} {str(s['status']):>6}  " + " | ".join(bits))
    print("\nChain summary:")
    for s in steps:
        deps = ", ".join(f"{k} from #{v['from']} ({v['path']})" for k, v in s["dep"].items())
        print(f"  #{s['idx']:3} {s['operation']:26} <- {deps or '-'}")
    return 0


def cmd_dry(log, args):
    steps, entries = build_flow(log)
    print(f"DRY RUN — {len(steps)} requests, no network")
    for s in steps:
        print(f"\n--- #{s['idx']} {s['operation']} ---")
        body = req_json(entries[s["idx"]])
        vars_ = body.get("variables") or {}
        summary = {}
        for k, v in vars_.items():
            if isinstance(v, str) and len(v) > 80:
                summary[k] = v[:60] + f"...({len(v)} chars)"
            elif isinstance(v, list):
                summary[k] = f"[{len(v)} items]"
            elif isinstance(v, dict):
                summary[k] = f"{{{', '.join(list(v.keys())[:6])}}}"
            else:
                summary[k] = v
        print("  variables:", json.dumps(summary, indent=2).replace("\n", "\n  "))
        if s["input_fields"]:
            print("  inputFields:", ", ".join(s["input_fields"]))
        for var, d in s["dep"].items():
            print(f"  {var} <- response #{d['from']} path={d['path']}")
        if s["note"]:
            print("  NOTE:", s["note"])
    return 0


# ------------------------------------------------------------- live ----------

def choose_trigger_path(live_resp, har_dep):
    if not har_dep:
        return None, None
    path = har_dep.get("path")
    if path:
        try:
            v = get_path(live_resp, path)
            if isinstance(v, str) and v:
                return v, path
        except Exception:
            pass
    cmd = har_dep.get("command")
    if cmd:
        for p, node in walk_trigger_nodes(live_resp):
            if node.get("loggingCommand") == cmd:
                return node.get("requestScreenUpdate_serverScreenUpdate"), p
    for p, node in walk_effect_nodes(live_resp):
        if node.get("pollForScreenUpdate_serverScreenUpdate"):
            return node["pollForScreenUpdate_serverScreenUpdate"], p
    for p, node in walk_trigger_nodes(live_resp):
        return node.get("requestScreenUpdate_serverScreenUpdate"), p
    return None, None


def extract_live_state(resp_json_obj, dep):
    path = (dep or {}).get("path")
    if not path:
        return None
    try:
        v = get_path(resp_json_obj, path)
        if isinstance(v, str):
            return v
    except Exception:
        pass
    return None


def cmd_live(log, args):
    if not HAVE_CRYPTO:
        print("cryptography package is required for live mode", file=sys.stderr)
        return 2
    steps, entries = build_flow(log)
    base = args.base_url.rstrip("/")
    session = Session(base_url=base, proxy=args.proxy, impersonate=getattr(args, "impersonate", None))

    if args.seed_har_cookies or args.no_bootstrap:
        session.seed_cookies_from_har(entries)
        print(f"[session] seeded cookies from HAR: {sorted(session.cookies.keys())}")
    else:
        if not session.bootstrap():
            return 2

    rpool = RecaptchaPool(path=args.recaptcha_tokens, inline=args.recaptcha)
    if rpool.has_any():
        print(f"[recaptcha] tokens loaded: by_step={sorted(rpool.by_step)} "
              f"by_site={ {k: len(v) for k, v in rpool.by_site.items()} }")
    minter = None if args.no_recaptcha_auto else RecaptchaMinter(origin=base, timeout=args.timeout, proxy=args.proxy)
    if minter:
        print("[recaptcha] auto-mint enabled (anchor -> reload)")
    elif not rpool.has_any():
        print("[recaptcha] WARNING: no tokens supplied; steps needing reCAPTCHA will fail")
    have_recap = rpool.has_any() or minter is not None

    def get_token(step_idx, site_key):
        tok = rpool.try_take(step_idx, site_key)
        if tok:
            return tok
        if not site_key:
            raise RuntimeError(f"step #{step_idx}: no reCAPTCHA siteKey known")
        if minter:
            print(f"  [recaptcha] minting token for {site_key[:12]}… (step #{step_idx})")
            tok = minter.mint(site_key)
            print(f"  [recaptcha] minted len={len(tok)} prefix={tok[:12]}…")
            return tok
        raise RuntimeError(
            f"no reCAPTCHA token for step #{step_idx} siteKey={site_key} and auto-mint disabled")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    live_responses = {}
    prev_idx_list = []
    ale = None   # {kid, key, token, priv}
    mop = None   # {kid, key, token, priv}
    alerts = []

    card = {
        "num": args.card_number,
        "expMon": args.card_exp_month,
        "expYr": args.card_exp_year,
        "cvv": args.card_cvv,
        "zip": args.card_zip,
        "customer_provided_id": args.card_customer_id,
    }

    print(f"LIVE — {len(steps)} steps, base={base}, delay={args.delay}s")

    for n, s in enumerate(steps):
        idx = s["idx"]
        op = s["operation"]
        if args.stop_at_op and op == args.stop_at_op:
            print(f"[stop] reached operation {args.stop_at_op} at step #{idx}")
            break

        body = req_json(entries[idx])
        vars_ = json.loads(json.dumps(body.get("variables") or {}))
        referer_base = None

        # ---- resolve dynamic state from live responses ----
        for var, dep in s["dep"].items():
            src = live_responses.get(dep["from"])
            if src is None:
                continue
            val = None
            if var == "serverScreenUpdate":
                val, _ = choose_trigger_path(src, dep)
            elif var == "serverStates":
                val = extract_live_state(src, dep)
                if isinstance(val, str):
                    val = [val]
            else:
                val = extract_live_state(src, dep)
            if val is None:
                print(f"  [warn] #{idx} {var}: live source #{dep['from']} path miss, using HAR value")
            else:
                vars_[var] = val

        # ---- operation-specific request shaping ----
        fields = vars_.get("inputFields") or []

        if op == "AleProvision":
            if not args.reuse_har_secrets:
                priv, pub_b64 = gen_ale_keypair()
                req = (vars_.get("keyProvisionReq") or {})
                req.setdefault("ver", 1)
                req.setdefault("scheme", "A128GCM")
                req.setdefault("type", "CLCS")
                req.setdefault("keyx", {}).setdefault("scheme", "RSA-OAEP-256")
                req["keyx"].setdefault("data", {})["pubkey"] = pub_b64
                vars_["keyProvisionReq"] = req
                s["_ale_priv"] = priv
            if not session.last_server_state:
                referer_base = f"{base}/id-en/"

        elif op == "AleProvisionMopEncryption":
            if not args.reuse_har_secrets:
                priv, pub_b64 = gen_ale_keypair()
                inp = vars_.get("input") or {}
                try:
                    inner = json.loads(inp.get("request") or "{}")
                except Exception:
                    inner = {"ver": 1, "scheme": "A128GCM", "type": "MOP"}
                inner.setdefault("ver", 1)
                inner.setdefault("scheme", "A128GCM")
                inner["type"] = "MOP"
                inner.setdefault("keyx", {}).setdefault("scheme", "RSA-OAEP-256")
                inner["keyx"].setdefault("data", {})["pubkey"] = pub_b64
                inp["request"] = json.dumps(inner, separators=(",", ":"))
                vars_["input"] = inp
                s["_mop_priv"] = priv
            if session.last_server_state:
                referer_base = f"{base}/signup?serverState={quote(session.last_server_state, safe='')}"

        elif op == "CLCSWebInitSignup":
            # flwssn comes from the live cookie; email + recaptcha from config
            fl = get_field(fields, "flwssn")
            if fl is not None and session.cookies.get("flwssn"):
                set_field(fields, "flwssn", "stringValue", session.cookies["flwssn"])
            if args.email:
                set_field(fields, "email", "stringValue", args.email)
            site_key_field = get_field(fields, "recaptchaSiteKey")
            site_key = (site_key_field or {}).get("stringValue") or ""
            if have_recap and not args.reuse_har_secrets:
                tok = get_token(idx, site_key)
                set_field(fields, "recaptchaToken", "stringValue", tok)
                set_field(fields, "recaptchaResponseTime", "stringValue", str(random.randint(120, 260)))
                set_field(fields, "recaptchaError", "stringValue", "")
            referer_base = f"{base}/id-en/"

        elif op == "CLCSCreate" or op == "CLCSSendFeedback":
            if session.last_server_state:
                referer_base = f"{base}/signup?serverState={quote(session.last_server_state, safe='')}"

        elif op == "CLCSScreenUpdate" or op == "CLCSPreloadScreens":
            names = {f.get("name") for f in fields}
            # plan choice
            if "planChoice" in names and args.plan_choice:
                set_field(fields, "planChoice", "stringValue", str(args.plan_choice))
            # email/password registration step (encrypted with live ALE key)
            if "encryptedStringValue-present":
                pass
            if "email" in names and "password" in names and not args.reuse_har_secrets:
                if not args.email or not args.password:
                    print(f"[error] step #{idx} needs --email and --password")
                    return 2
                if not ale:
                    print(f"[error] step #{idx} needs ALE key but no AleProvision happened")
                    return 2
                set_field(fields, "email", "encryptedStringValue",
                          jwe_encrypt_dir(args.email, ale["key"], ale["kid"]))
                set_field(fields, "password", "encryptedStringValue",
                          jwe_encrypt_dir(args.password, ale["key"], ale["kid"]))
                if have_recap:
                    sk = find_vars_response(None, prev_idx_list, live_responses) or ""
                    tok = get_token(idx, sk)
                    set_field(fields, "recaptchaResponseToken", "stringValue", tok)
                    set_field(fields, "recaptchaResponseTime", "intValue", random.randint(100, 260))
            elif "email" in names and args.email:
                set_field(fields, "email", "stringValue", args.email)
                if "recaptchaResponseToken" in names and have_recap and not args.reuse_har_secrets:
                    sk = find_vars_response(None, prev_idx_list, live_responses) or ""
                    tok = get_token(idx, sk)
                    set_field(fields, "recaptchaResponseToken", "stringValue", tok)
                    set_field(fields, "recaptchaResponseTime", "intValue", random.randint(100, 260))

            # card submission step
            if "encryptedCard" in names:
                if args.name:
                    set_field(fields, "name", "stringValue", args.name)
                if args.device_data:
                    dd = Path(args.device_data).read_text(encoding="utf-8")
                    try:
                        dd = json.dumps(json.loads(dd), separators=(",", ":"))
                    except Exception:
                        pass
                    set_field(fields, "deviceDataCollectionFallback", "stringValue", dd)
                if have_recap and not args.reuse_har_secrets:
                    sk = find_vars_response(None, prev_idx_list, live_responses) or ""
                    tok = get_token(idx, sk)
                    set_field(fields, "recaptchaResponseToken", "stringValue", tok)
                    set_field(fields, "recaptchaResponseTime", "intValue", random.randint(100, 260))
                if args.reuse_har_card or args.reuse_har_secrets:
                    pass  # keep HAR encryptedCard
                else:
                    if not (args.card_number and args.card_exp_month and args.card_exp_year and args.card_cvv):
                        print(f"[error] step #{idx} needs card flags (--card-number/--card-exp-month/"
                              f"--card-exp-year/--card-cvv) or --reuse-har-card")
                        return 2
                    pubkey = None
                    for pidx in reversed(prev_idx_list):
                        rj = live_responses.get(pidx)
                        if rj:
                            pubkey = find_encrypt_card_pubkey(rj)
                            if pubkey:
                                break
                    if not pubkey:
                        print(f"[error] step #{idx}: no encryptCard_publicKey found in live responses")
                        return 2
                    enc_card = build_encrypted_card(card, pubkey)
                    set_field(fields, "encryptedCard", "stringValue", enc_card)
                    print(f"  [card] encrypted with AID={pubkey['aid']} KID={pubkey['kid']}")

            if fields:
                vars_["inputFields"] = fields
            ss = vars_.get("serverState")
            if isinstance(ss, str) and ss:
                session.last_server_state = ss
                referer_base = f"{base}/signup?serverState={quote(ss, safe='')}"

        if referer_base is None:
            referer_base = (f"{base}/signup?serverState={quote(session.last_server_state, safe='')}"
                            if session.last_server_state else f"{base}/id-en/")

        uses_ale_header = any(h.lower() == "x-netflix.context.ale.token" for h in s["headers"])
        ale_token = ale["token"] if (uses_ale_header and ale) else None

        body["variables"] = vars_
        body["operationName"] = op
        t0 = time.time()
        try:
            status, headers, raw = session.graphql(op, body, s["headers"], referer_base,
                                                  ale_token=ale_token, timeout=args.timeout)
        except (socket.timeout, OSError, http.client.HTTPException) as ex:
            print(f"[#{idx}] {op:26} ERROR {type(ex).__name__}: {ex}")
            return 2
        elapsed = time.time() - t0
        text = raw.decode("utf-8", "replace")
        try:
            pj = json.loads(text)
        except Exception:
            pj = None
        live_responses[idx] = pj
        prev_idx_list.append(idx)
        (out_dir / f"{idx:04d}_{op}.json").write_text(text, encoding="utf-8")

        summary = ""
        if isinstance(pj, dict):
            errs = pj.get("errors")
            if errs:
                summary += " ERRORS=" + json.dumps(errs)[:200]
            data = pj.get("data") or {}
            summary += " data=" + ",".join(data.keys())
            al = find_active_alerts(pj)
            if al:
                alerts.extend(al)
                summary += " ALERT=" + " | ".join(al)[:160]
        print(f"[#{idx}] {op:26} -> {status} {len(raw):>6}B {elapsed*1000:6.0f}ms{summary}")

        # ---- post-response: capture provision keys & screen state ----
        if op == "AleProvision" and isinstance(pj, dict) and not args.reuse_har_secrets:
            try:
                kp = (pj.get("data") or {}).get("keyProvision") or {}
                kid = kp.get("kid") or ((kp.get("keyx") or {}).get("kid"))
                wrapped = (((kp.get("keyx") or {}).get("data") or {}).get("wrappedkey"))
                token = kp.get("token")
                key = unwrap_wrappedkey(s["_ale_priv"], wrapped)
                ale = {"kid": kid, "key": key, "token": token, "priv": s["_ale_priv"]}
                print(f"  [ale] kid={kid} session key={key.hex()} token={'yes' if token else 'no'}")
            except Exception as ex:
                print(f"  [ale] provision parse failed: {type(ex).__name__}: {ex}")
                return 2

        if op == "AleProvisionMopEncryption" and isinstance(pj, dict) and not args.reuse_har_secrets:
            try:
                payload = (((pj.get("data") or {}).get("growthProvisionMopEncryption") or {}).get("response"))
                if isinstance(payload, str):
                    payload = json.loads(payload)
                kid = payload.get("keyx", {}).get("kid")
                wrapped = payload.get("keyx", {}).get("data", {}).get("wrappedkey")
                token = payload.get("token")
                key = unwrap_wrappedkey(s["_mop_priv"], wrapped)
                mop = {"kid": kid, "key": key, "token": token, "priv": s["_mop_priv"]}
                print(f"  [mop] kid={kid} session key={key.hex()} token={'yes' if token else 'no'}")
            except Exception as ex:
                print(f"  [mop] provision parse failed: {type(ex).__name__}: {ex}")

        # track current screen serverState for referer
        if isinstance(pj, dict):
            d = pj.get("data") or {}
            scr = (d.get("result") or {}).get("screen") if isinstance(d.get("result"), dict) else None
            if isinstance(scr, dict) and isinstance(scr.get("serverState"), str):
                session.last_server_state = scr["serverState"]

        if args.verbose:
            print("    req vars:", {k: (v[:60] + '...' if isinstance(v, str) and len(v) > 60 else v)
                                    for k, v in vars_.items()})

        if alerts and not args.continue_on_error:
            print(f"[stop] flow alert: {alerts[-1]}")
            break
        if n + 1 < len(steps) and args.delay > 0:
            time.sleep(args.delay)

    if args.save_cookies:
        Path(args.save_cookies).write_text(json.dumps(session.cookies, indent=2), encoding="utf-8")
        print(f"cookies saved -> {args.save_cookies}")
    if ale:
        print(f"[ale] final kid={ale['kid']} key={ale['key'].hex()}")
    if mop:
        print(f"[mop] final kid={mop['kid']} key={mop['key'].hex()}")
    return 0


# ---------------------------------------------------- screen-driven engine ----

def _screen_from_response(rj):
    if not isinstance(rj, dict):
        return None, None
    data = rj.get("data") or {}
    hook = data.get("clcsHookV2")
    if isinstance(hook, dict):
        r = hook.get("result") if isinstance(hook.get("result"), dict) else hook
        if isinstance(r.get("screen"), dict) and r.get("screen"):
            return r["screen"], None
        if isinstance(r.get("effect"), dict):
            return None, r["effect"]
    w = data.get("clcsWebInitSignup")
    if isinstance(w, dict) and isinstance(w.get("screen"), dict):
        return w["screen"], None
    r = data.get("result")
    if isinstance(r, dict):
        if isinstance(r.get("screen"), dict) and r.get("screen"):
            return r["screen"], None
        if isinstance(r.get("effect"), dict):
            return None, r["effect"]
    ps = data.get("clcsPreloadScreens")
    if isinstance(ps, list) and ps and isinstance(ps[0], dict):
        return ps[0], None
    return None, None


def _field_initial(fdef):
    v = fdef.get("stringField_initialSensitiveValue")
    if isinstance(v, dict):
        return v.get("value")
    if "booleanField_initialValue" in fdef:
        return fdef.get("booleanField_initialValue")
    if "integerField_initialValue" in fdef:
        return fdef.get("integerField_initialValue")
    return None


def _walk_dicts_with_key(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            yield obj
        for v in obj.values():
            yield from _walk_dicts_with_key(v, key)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_dicts_with_key(v, key)


def _extract_requirements(trigger):
    reqs = trigger.get("requestScreenUpdate_inputFieldRequirements")
    if not isinstance(reqs, list):
        return None
    out = []
    for r in reqs:
        f = r.get("field") or {}
        out.append({
            "id": f.get("id"),
            "field_type": f.get("fieldType") or "CLCSStringField",
            "should_encrypt": bool(f.get("stringField_shouldEncrypt")),
            "required": bool(r.get("required")),
            "initial": _field_initial(f),
        })
    return out


def _screen_triggers(scr):
    nodes = ((scr.get("componentTree") or {}).get("nodes") or [])
    out = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        for t in _walk_dicts_with_key(node, "requestScreenUpdate_serverScreenUpdate"):
            ssu = t.get("requestScreenUpdate_serverScreenUpdate")
            if not isinstance(ssu, str) or not ssu:
                continue
            out.append({
                "testId": node.get("testId"),
                "node_type": node.get("__typename"),
                "command": t.get("loggingCommand"),
                "ssu": ssu,
                "requirements": _extract_requirements(t),
            })
    return out


def _find_preload_state(scr):
    for d in _walk_dicts_with_key(scr, "requestScreenUpdate_preload"):
        pre = d.get("requestScreenUpdate_preload")
        if isinstance(pre, dict) and isinstance(pre.get("serverState"), str) and pre["serverState"]:
            return pre["serverState"]
    return None


def _first_plan_choice(scr):
    for d in _walk_dicts_with_key(scr, "planSelection_plans"):
        plans = d.get("planSelection_plans")
        if isinstance(plans, list):
            for pl in plans:
                if isinstance(pl, dict) and pl.get("value"):
                    return str(pl["value"])
    return None


def _pick_trigger(scr):
    view = (scr.get("loggingViewName") or "").lower()
    trigs = _screen_triggers(scr)
    if not trigs:
        return None

    def first(cmd=None, pred=None):
        for t in trigs:
            if cmd is not None and t.get("command") != cmd:
                continue
            if pred and not pred(t):
                continue
            return t
        return None

    if view == "collectotp":
        return (first(None, lambda t: (t.get("testId") or "") == "usePasswordInsteadHelpMenuItem")
                or first(None, lambda t: "password" in (t.get("testId") or "").lower())
                or trigs[0])
    if view == "passwordlogin":
        return (first(None, lambda t: "password" in [r["id"] for r in (t.get("requirements") or [])])
                or first(None, lambda t: (t.get("testId") or "") == "sign-in-button")
                or first("SubmitCommand") or trigs[0])
    if view == "identification":
        return (first(None, lambda t: "userLoginId" in [r["id"] for r in (t.get("requirements") or [])])
                or first("SubmitCommand") or trigs[0])
    if view == "payment_picker":
        return (first("SelectPaymentCommand", lambda t: "CREDIT" in (t.get("testId") or "").upper())
                or first("SelectPaymentCommand") or trigs[0])
    if view == "enter_card":
        return first("StartMembershipCommand") or first("SubmitCommand") or trigs[0]
    if view == "planselection":
        return first("SelectPlanCommand") or first("SubmitCommand") or trigs[0]
    if view == "emailregisterlinksent":
        return first("ForwardCommand") or first("SubmitCommand") or trigs[0]
    return (first("SubmitCommand", lambda t: bool(t.get("requirements")))
            or first("SubmitCommand") or first("ForwardCommand") or first("SelectPlanCommand")
            or first("StartMembershipCommand") or first("SelectPaymentCommand") or trigs[0])


CARD_OPTIONAL_IDS = {
    "emailConsent", "pipcConsent", "password",
    "allowLocalNetworkProcessing", "comboCardProcessingType", "allowCardChaining",
    "deviceDataCollectionFallback", "deviceDataCollectionWindowSize",
    "recaptchaResponseToken", "recaptchaResponseTime",
}


def _device_data_fallback(entries):
    for e in entries:
        b = req_json(e)
        if not isinstance(b, dict):
            continue
        for f in (b.get("variables") or {}).get("inputFields") or []:
            if f.get("name") == "deviceDataCollectionFallback":
                v = f.get("value") or {}
                if isinstance(v.get("stringValue"), str) and v["stringValue"]:
                    return v["stringValue"]
    return json.dumps({
        "BrowserHeader": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "IPAddress": "127.0.0.1",
        "BrowserJavaEnabled": False,
        "BrowserLanguage": "en-ID",
        "BrowserColorDepth": 24,
        "BrowserScreenHeight": 864,
        "BrowserScreenWidth": 1536,
        "BrowserTimeZone": -420,
        "UserAgent": UA,
        "DeviceChannel": "Browser",
        "BrowserJavascriptEnabled": True,
    }, separators=(",", ":"))


def _build_screen_fields(scr, trigger, profile, ale, minter, entries, send_recaptcha=False):
    reqs = trigger.get("requirements")
    if reqs is None:
        return [], None
    out = []
    tok = None
    tms = None
    if send_recaptcha and any(r["id"] in ("recaptchaResponseToken", "recaptchaToken") for r in reqs):
        sk = find_recaptcha_sitekey(scr)
        if sk and minter:
            print(f"  [recaptcha] minting for {sk[:12]}…")
            tok = minter.mint(sk)
            tms = random.randint(100, 260)

    view = (scr.get("loggingViewName") or "").lower()
    for r in reqs:
        fid = r["id"]
        ft = r["field_type"]
        enc = r["should_encrypt"]
        if fid == "recaptchaError":
            continue
        if fid.startswith("recaptcha") and not send_recaptcha:
            continue
        if fid == "password" and view == "identification":
            continue  # email-first sign-in: OTP screen decides, password comes later
        val = None
        if fid in ("email", "userLoginId"):
            val = profile.get("email")
        elif fid == "password":
            val = profile.get("password")
        elif fid == "name":
            val = profile.get("name")
        elif fid == "planChoice":
            val = r["initial"] if r["initial"] not in (None, "") else _first_plan_choice(scr)
        elif fid == "encryptedCard":
            pub = find_encrypt_card_pubkey(scr)
            if not pub:
                raise RuntimeError("encryptCard_publicKey not found in screen")
            card = profile.get("card")
            if not card:
                raise RuntimeError("card details not provided")
            val = build_encrypted_card(card, pub)
            print(f"  [card] encrypted with AID={pub['aid']} KID={pub['kid']}")
        elif fid == "postalCode":
            val = (profile.get("card") or {}).get("zip")
        elif fid == "deviceDataCollectionFallback":
            val = _device_data_fallback(entries)
        elif fid == "deviceDataCollectionWindowSize":
            val = "04"
        elif fid in ("allowLocalNetworkProcessing", "allowCardChaining", "iAgree"):
            val = True
        elif fid in ("emailConsent", "pipcConsent"):
            val = False
        elif fid == "comboCardProcessingType":
            val = r["initial"] or "CREDIT"
        elif fid == "recaptchaResponseToken":
            val = tok
        elif fid == "recaptchaResponseTime":
            val = tms
        else:
            val = r["initial"]

        if val is None:
            continue
        if not r["required"]:
            if fid == "postalCode":
                continue
            if fid not in CARD_OPTIONAL_IDS and r["initial"] in (None, ""):
                continue
        if enc:
            if not ale:
                raise RuntimeError(f"field {fid} requires encryption but no ALE session")
            out.append({"name": fid, "value": {"encryptedStringValue":
                        jwe_encrypt_dir(str(val), ale["key"], ale["kid"])}})
        elif ft == "CLCSBooleanField":
            out.append({"name": fid, "value": {"booleanValue": bool(val)}})
        elif ft == "CLCSIntegerField":
            out.append({"name": fid, "value": {"intValue": int(val)}})
        else:
            out.append({"name": fid, "value": {"stringValue": str(val)}})
    return out, tok


def _set_header(headers, name, value):
    for k in list(headers.keys()):
        if k.lower() == name.lower():
            headers[k] = value
            return
    headers[name] = value


def _ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(130)


def _ask_secret(prompt):
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(130)


def _prompt_card():
    print("\nCard details (interactive):")
    name = _ask("Name on card: ")
    num = _ask("Card number: ")
    exp_m = _ask("Exp month (MM): ")
    exp_y = _ask("Exp year (YY or YYYY): ")
    cvv = _ask_secret("CVV: ").strip()
    zipc = _ask("ZIP / postal code: ")
    return {"num": num, "expMon": exp_m, "expYr": exp_y, "cvv": cvv, "zip": zipc}, name


def _find_nav_target(effect):
    for d in _walk_dicts_with_key(effect, "inAppNavigation_location"):
        loc = d.get("inAppNavigation_location") or {}
        if isinstance(loc, dict):
            for k in ("universal", "web", "deeplink", "uri"):
                v = loc.get(k)
                if isinstance(v, str) and v.startswith("/"):
                    return v
    return None


def _find_feedback(effect):
    for d in _walk_dicts_with_key(effect, "sendFeedback_serverFeedback"):
        v = d.get("sendFeedback_serverFeedback")
        if isinstance(v, str) and v:
            return v
    return None


def _screen_texts(scr):
    out = set()
    def w(o):
        if isinstance(o, dict):
            if o.get("__typename") in ("GrowthLocalizedString", "GrowthLocalizedFormattedString") and isinstance(o.get("value"), str):
                out.add(o["value"])
            for v in o.values():
                w(v)
        elif isinstance(o, list):
            for v in o:
                w(v)
    w(scr)
    return out


def _screen_engine(session, minter, templates, profile, screen, effect, locale, args, out_dir, send, entries,
                   referer_path, tag="run"):
    sc_tmpl = templates.get("CLCSScreenUpdate")
    sc_headers = dict(sc_tmpl["headers"]) if sc_tmpl else {}
    pre_tmpl = templates.get("CLCSPreloadScreens")
    ale_tmpl = templates.get("AleProvision")
    fb_tmpl = templates.get("CLCSSendFeedback")
    base = args.base_url.rstrip("/")

    ale = None
    current_ss = None
    after_alert = False
    result = {"status": "incomplete"}

    def referer_for(ss):
        if isinstance(ss, str) and ss:
            return f"{base}{referer_path}{quote(ss, safe='')}"
        return f"{base}/id-en/"

    def ale_provision(cur_ss):
        priv, pub_b64 = gen_ale_keypair()
        v = json.loads(json.dumps(ale_tmpl["variables"]))
        req = v.get("keyProvisionReq") or {}
        req.setdefault("ver", 1)
        req.setdefault("scheme", "A128GCM")
        req.setdefault("type", "CLCS")
        req.setdefault("keyx", {}).setdefault("scheme", "RSA-OAEP-256")
        req["keyx"].setdefault("data", {})["pubkey"] = pub_b64
        v["keyProvisionReq"] = req
        st, pj = send("AleProvision", v, dict(ale_tmpl["headers"]), referer_for(cur_ss), label="aleprovision")
        kp = ((pj or {}).get("data") or {}).get("keyProvision") or {}
        kid = kp.get("kid") or (kp.get("keyx") or {}).get("kid")
        wrapped = (((kp.get("keyx") or {}).get("data") or {}).get("wrappedkey"))
        token = kp.get("token")
        key = unwrap_wrappedkey(priv, wrapped)
        ttl = float(kp.get("ttl") or 300)
        print(f"  [ale] provisioned kid={kid} key={key.hex()[:16]}… ttl={ttl:.0f}s")
        return {"kid": kid, "key": key, "token": token, "expires": time.time() + ttl - 5}

    def do_navigation(nav, fb, cur_ss):
        if fb and fb_tmpl:
            fv = {"inputFields": [], "serverFeedback": fb, "serverState": cur_ss}
            st, pj = send("CLCSSendFeedback", fv, dict(fb_tmpl["headers"]), referer_for(cur_ss), label="feedback")
            print(f"  [feedback] CLCSSendFeedback -> {st} {json.dumps(pj)[:80]}")
        url = nav if nav.startswith("http") else base + (nav if nav.startswith("/") else "/" + nav)
        parsed = urlparse(url)
        path = parsed.path or "/browse"
        gh = {
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
            "Referer": referer_for(cur_ss),
        }
        try:
            st, hs, raw = session.request_raw("GET", url, headers=gh, timeout=args.timeout)
        except Exception as ex:
            print(f"  [browse] GET {url} failed: {type(ex).__name__}: {ex}")
            result["status"] = "browse_error"
            return
        text = raw.decode("utf-8", "replace")
        (out_dir / "browse.html").write_text(text, encoding="utf-8")
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
        print(f"  [browse] GET {url} -> {st} ({len(raw)}B) title={title!r}")
        ok = (st == 200)
        pg = templates.get("CLCSInterstitialProfileGate")
        if pg:
            try:
                st2, pj2 = send("CLCSInterstitialProfileGate", pg.get("variables") or {
                    "format": "HTML", "resolutionMode": "WEB_2X"}, pg.get("headers") or default_headers(),
                    url, label="profilegate")
                print(f"  [browse] CLCSInterstitialProfileGate -> {st2} {json.dumps(pj2)[:140]}")
            except Exception as ex:
                print(f"  [browse] profile gate failed: {type(ex).__name__}: {ex}")
        result["status"] = "browse_ok" if ok else "browse_fail"
        result["browse_status"] = st
        result["browse_path"] = path
        result["title"] = title

    for it in range(args.max_steps):
        if screen is None:
            if effect is None:
                print(f"[{tag}] response has no screen/effect; stopping")
                break
            alerts = sorted(set(find_alerts(effect)))
            if alerts:
                print(f"[effect] ALERT: {' | '.join(alerts)}")
                after_alert = True
            nav = _find_nav_target(effect)
            if nav:
                print(f"  [effect] navigation -> {nav}")
                do_navigation(nav, _find_feedback(effect), current_ss)
                if result["status"] == "browse_ok":
                    print(f"[{tag}] SUCCESS — reached {nav}")
                break
            poll = None
            for d in _walk_dicts_with_key(effect, "pollForScreenUpdate_serverScreenUpdate"):
                poll = d.get("pollForScreenUpdate_serverScreenUpdate")
                break
            if poll and current_ss:
                print("  [effect] polling next screen…")
                v = {"format": "HTML", "imageFormat": "PNG", "locale": locale,
                     "serverState": current_ss, "inputFields": [], "serverScreenUpdate": poll}
                h = dict(sc_headers)
                _set_header(h, "x-netflix.request.client.context", json.dumps({"appstate": "foreground"}))
                st, pj = send("CLCSScreenUpdate", v, h, referer_for(current_ss), label=f"poll_{it}")
                screen, effect = _screen_from_response(pj)
                if screen:
                    current_ss = screen.get("serverState") or current_ss
                    if after_alert:
                        print(f"[{tag}] server returned an error alert; stopping at screen {screen.get('loggingViewName')}")
                        break
                    continue
            break

        current_ss = screen.get("serverState") or current_ss
        view = screen.get("loggingViewName") or screen.get("navigationMarker") or "?"
        print(f"[screen] {view} (state {str(current_ss)[:14]}…)")

        if view.lower() == "authenticationlinksent":
            print(f"[{tag}] email verification link was sent; cannot continue without clicking the link in the mailbox")
            result["status"] = "email_link_required"
            break

        pre = _find_preload_state(screen)
        if pre and pre_tmpl:
            print("  [preload] requesting preloaded screen…")
            pv = json.loads(json.dumps(pre_tmpl.get("variables") or {}))
            pv["serverStates"] = [pre]
            st, pj = send("CLCSPreloadScreens", pv, pre_tmpl.get("headers") or sc_headers,
                          referer_for(current_ss), label=f"preload_{it}")
            ns, ne = _screen_from_response(pj)
            if ns:
                screen, effect = ns, None
                current_ss = ns.get("serverState") or current_ss
                print(f"  [preload] -> screen={ns.get('loggingViewName')}")
                continue

        if screen.get("shouldProvisionAle") and ale_tmpl and (ale is None or time.time() > ale["expires"]):
            ale = ale_provision(current_ss)

        if view.lower() == "enter_card" and not profile.get("card"):
            card, name = _prompt_card()
            profile["card"] = card
            profile["name"] = profile.get("name") or name

        trig = _pick_trigger(screen)
        if not trig:
            print(f"[{tag}] no button trigger found on screen {view}; stopping")
            break
        try:
            fields, _tok = _build_screen_fields(screen, trig, profile, ale, minter, entries,
                                                send_recaptcha=getattr(args, "send_recaptcha", False))
        except RuntimeError as ex:
            print(f"[{tag}] field build failed: {ex}")
            break

        v = {"format": "HTML", "imageFormat": "PNG", "locale": locale,
             "serverState": current_ss, "inputFields": fields,
             "serverScreenUpdate": trig["ssu"]}
        h = dict(sc_headers)
        _set_header(h, "x-netflix.request.client.context",
                    json.dumps({"appView": screen.get("loggingViewName"),
                                "action": "Submitted", "appstate": "foreground"}))
        needs_enc = any("encryptedStringValue" in (f.get("value") or {}) for f in fields)
        ale_tok = ale["token"] if (ale and needs_enc) else None
        st, pj = send("CLCSScreenUpdate", v, h, referer_for(current_ss),
                      ale_token=ale_tok, label=f"update_{it}_{view}")
        ns, ne = _screen_from_response(pj)
        data = ((pj or {}).get("data") or {})
        dest = f"screen={ns.get('loggingViewName')}" if ns else ("effect" if ne else ",".join(data.keys()))
        print(f"[{it}] CLCSScreenUpdate({view}/{trig.get('command')}) -> {st} "
              f"fields={[f['name'] for f in fields]} -> {dest}")
        if isinstance(pj, dict) and pj.get("errors"):
            print("  errors:", json.dumps(pj["errors"])[:300])

        if ns is not None:
            same = (ns.get("loggingViewName") == screen.get("loggingViewName")
                    and ns.get("serverState") == screen.get("serverState"))
            if same:
                new_t = sorted(_screen_texts(ns) - _screen_texts(screen))
                print(f"[{tag}] no progress — server returned the same screen/state. "
                      f"new texts: {new_t[:6]}")
                result["status"] = "no_progress"
                result["error_texts"] = new_t[:10]
                break
        screen, effect = ns, ne
        if ns:
            current_ss = ns.get("serverState") or current_ss

    if args.save_cookies:
        Path(args.save_cookies).write_text(json.dumps(session.cookies, indent=2), encoding="utf-8")
        print(f"cookies saved -> {args.save_cookies}")
    print(f"[{tag}] done status={result['status']}")
    return result


def _make_send(session, templates, out_dir, args):
    counter = {"n": 0}

    def send(op, variables, headers, referer, ale_token=None, label=None):
        body = {"operationName": op, "variables": variables}
        tmpl = templates.get(op)
        if tmpl and tmpl.get("persisted_id"):
            body["extensions"] = {"persistedQuery": {"id": tmpl["persisted_id"], "version": 102}}
        st, hs, raw = session.graphql(op, body, headers, referer, ale_token=ale_token, timeout=args.timeout)
        text = raw.decode("utf-8", "replace")
        try:
            pj = json.loads(text)
        except Exception:
            pj = None
        counter["n"] += 1
        (out_dir / f"run_{counter['n']:02d}_{label or op}.json").write_text(text, encoding="utf-8")
        return st, pj

    return send


def cmd_run(log, args):
    """Interactive screen-driven signup flow (email, password, card prompts only)."""
    if not HAVE_CRYPTO:
        print("cryptography package is required", file=sys.stderr)
        return 2
    entries = log.get("entries", []) if log else []
    steps, _ = build_flow(log) if log else ([], [])
    templates = default_templates()
    for s in steps:
        templates[s["operation"]] = s
    base = args.base_url.rstrip("/")
    locale = (templates.get("CLCSWebInitSignup", {}).get("variables") or {}).get("locale", "en-ID")

    email = args.email or _ask("Netflix email: ")
    password = args.password or _ask_secret("Netflix password: ")
    profile = {"email": email, "password": password, "name": args.name, "card": None}
    if args.card_number:
        profile["card"] = {"num": args.card_number, "expMon": args.card_exp_month,
                           "expYr": args.card_exp_year, "cvv": args.card_cvv, "zip": args.card_zip}
        profile["name"] = args.name or profile["name"] or ""

    session = Session(base_url=base, proxy=args.proxy, impersonate=getattr(args, "impersonate", None))
    if not (args.seed_har_cookies or args.no_bootstrap):
        if not session.bootstrap():
            return 2
    else:
        session.seed_cookies_from_har(entries)

    provider = getattr(args, "recaptcha_provider", "off") or "off"
    if args.send_recaptcha and provider == "off":
        provider = "mint"
    minter = None
    if provider == "mint" and not args.no_recaptcha_auto:
        minter = RecaptchaMinter(origin=base, timeout=args.timeout, proxy=args.proxy)
    elif provider == "capsolver":
        minter = CapsolverMinter(page_url=f"{base}/id-en/", timeout=args.timeout)
    args.send_recaptcha = bool(minter)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    send = _make_send(session, templates, out_dir, args)
    print(f"[rek] interactive screen-driven flow | base={base} | locale={locale} | recaptcha={provider if minter else 'off'}")

    # ---- MembershipStatus ----
    ms = templates.get("MembershipStatus")
    if ms:
        st, pj = send("MembershipStatus", ms.get("variables") or {}, ms.get("headers") or {},
                      f"{base}/id-en/", label="membership")
        print(f"[rek] MembershipStatus -> {st}")

    # ---- CLCSWebInitSignup ----
    init = templates.get("CLCSWebInitSignup")
    if not init:
        print("no CLCSWebInitSignup template", file=sys.stderr)
        return 2
    ivars = json.loads(json.dumps(init["variables"]))
    fields = ivars.get("inputFields") or []
    site_key = (get_field(fields, "recaptchaSiteKey") or {}).get("stringValue") or ""
    set_field(fields, "flwssn", "stringValue", session.cookies.get("flwssn", ""))
    set_field(fields, "email", "stringValue", email)
    set_field(fields, "recaptchaError", "stringValue", "")
    set_field(fields, "recaptchaResponseTime", "stringValue", str(random.randint(120, 260)))
    if args.send_recaptcha and minter and site_key:
        print(f"  [recaptcha] minting for {site_key[:12]}…")
        set_field(fields, "recaptchaToken", "stringValue", minter.mint(site_key))
    else:
        # omit token entirely (server accepts missing token)
        fields = [f for f in fields if f.get("name") not in ("recaptchaToken", "recaptchaSiteKey", "recaptchaResponseTime")]
    ivars["inputFields"] = fields
    st, pj = send("CLCSWebInitSignup", ivars, init.get("headers") or {}, f"{base}/id-en/", label="init")
    screen, effect = _screen_from_response(pj)
    print(f"[rek] CLCSWebInitSignup -> {st} screen={screen.get('loggingViewName') if screen else None}")
    if isinstance(pj, dict) and pj.get("errors"):
        print("  errors:", json.dumps(pj["errors"])[:300])

    _screen_engine(session, minter, templates, profile, screen, effect, locale, args, out_dir, send, entries,
                   referer_path="/signup?serverState=", tag="rek")
    return 0


def cmd_login(log, args):
    """Interactive login flow via GraphQL: CLCSHookV2 -> ... -> /browse."""
    if not HAVE_CRYPTO:
        print("cryptography package is required", file=sys.stderr)
        return 2
    entries = log.get("entries", []) if log else []
    steps, _ = build_flow(log) if log else ([], [])
    templates = default_templates()
    for s in steps:
        templates[s["operation"]] = s
    base = args.base_url.rstrip("/")
    cfg = load_config()
    locale = args.locale or cfg.get("locale") or "en-ID"
    lcfg = cfg.get("login") if isinstance(cfg.get("login"), dict) else {}
    email = (args.email or lcfg.get("email") or cfg.get("username") or cfg.get("email"))
    if not email:
        email = _ask("Netflix email: ")
    password = (args.password or lcfg.get("password") or cfg.get("password"))
    if not password:
        password = _ask_secret("Netflix password: ")
    if lcfg.get("email") != email or lcfg.get("password") != password:
        try:
            save_login_credentials(email, password)
            print("[config] login credentials saved to config.json")
        except Exception as ex:
            print(f"[config] could not save credentials: {ex}")
    print(f"[lok] account: {email}")
    profile = {"email": email, "password": password, "name": args.name, "card": None}

    session = Session(base_url=base, proxy=args.proxy, impersonate=getattr(args, "impersonate", None))
    if not (args.seed_har_cookies or args.no_bootstrap):
        if not session.bootstrap():
            return 2
    else:
        session.seed_cookies_from_har(entries)

    provider = getattr(args, "recaptcha_provider", "off") or "off"
    if args.send_recaptcha and provider == "off":
        provider = "mint"
    minter = None
    if provider == "mint" and not args.no_recaptcha_auto:
        minter = RecaptchaMinter(origin=base, timeout=args.timeout, proxy=args.proxy)
    elif provider == "capsolver":
        minter = CapsolverMinter(page_url=f"{base}/id-en/login", timeout=args.timeout)
    args.send_recaptcha = bool(minter)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    send = _make_send(session, templates, out_dir, args)
    print(f"[lok] interactive login flow | base={base} | locale={locale} | recaptcha={provider if minter else 'off'}")

    ms = templates.get("MembershipStatus")
    if ms:
        st, pj = send("MembershipStatus", ms.get("variables") or {}, ms.get("headers") or {},
                      f"{base}/id-en/", label="membership")
        print(f"[lok] MembershipStatus -> {st}")

    hv = json.loads(json.dumps(templates["CLCSHookV2"]["variables"]))
    hv["locale"] = locale
    for param in hv.get("parameters", []):
        if param.get("name") == "flwssn":
            param.setdefault("value", {})["stringValue"] = session.cookies.get("flwssn", "")
    h = dict(templates["CLCSHookV2"]["headers"])
    _set_header(h, "x-netflix.request.client.context", json.dumps({"appstate": "foreground"}))
    st, pj = send("CLCSHookV2", hv, h, f"{base}/id-en/", label="hookv2")
    screen, effect = _screen_from_response(pj)
    print(f"[lok] CLCSHookV2 -> {st} screen={screen.get('loggingViewName') if screen else None}")
    if isinstance(pj, dict) and pj.get("errors"):
        print("  errors:", json.dumps(pj["errors"])[:300])

    result = _screen_engine(session, minter, templates, profile, screen, effect, locale, args, out_dir, send, entries,
                            referer_path="/id-en/login?serverState=", tag="lok")
    if result.get("status") == "browse_ok":
        print(f"[lok] LOGIN COMPLETE — reached {result.get('browse_path')} "
              f"(HTTP {result.get('browse_status')}, title={result.get('title')!r})")
    elif result.get("status") == "no_progress":
        print(f"[lok] stopped — server returned same screen; texts: {result.get('error_texts')}")
    elif result.get("status") == "email_link_required":
        print("[lok] stopped — email verification link required")
    return 0


def cmd_mint(log, args):
    if not args.site_key:
        print("mint needs --site-key (e.g. 6LdqW_EqAAAAAO87Fb_kcZfNzs0IqJRcKiJDYpUv)", file=sys.stderr)
        return 2
    minter = RecaptchaMinter(origin=args.base_url.rstrip("/"), timeout=args.timeout, proxy=args.proxy)
    for n in range(args.mint_count):
        tok = minter.mint(args.site_key)
        print(f"[{n+1}/{args.mint_count}] {tok}")
    return 0


def load_config():
    """Load config.json from CWD or the script directory (proxy, optional settings)."""
    here = Path(__file__).resolve().parent
    for cand in (Path.cwd() / "config.json", here / "config.json"):
        try:
            if cand.is_file():
                data = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def _config_write_path():
    here = Path(__file__).resolve().parent / "config.json"
    cwd = Path.cwd() / "config.json"
    return cwd if cwd.is_file() else here


def save_login_credentials(email, password):
    """Persist login email/password into config.json under "login"."""
    path = _config_write_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}
    login = data.get("login")
    if not isinstance(login, dict):
        login = {}
    login["email"] = email
    login["password"] = password
    data["login"] = login
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def main(argv=None):
    p = argparse.ArgumentParser(description="Netflix signup flow driver from HAR")
    p.add_argument("har", nargs="?", help="HAR file (optional for run/mint)")
    p.add_argument("mode", nargs="?", default="run", choices=["run", "login", "plan", "dry", "live", "mint", "rek", "lok", "ark"])
    p.add_argument("--base-url", default="https://www.netflix.com")
    p.add_argument("--proxy", default=os.environ.get("NETFLIX_PROXY"),
                   help="HTTP proxy URL (also read from NETFLIX_PROXY)")
    p.add_argument("--impersonate", metavar="TARGET",
                   help="use curl_cffi TLS/HTTP2 impersonation, e.g. firefox160, chrome136, safari184")
    p.add_argument("--no-proxy", action="store_true", help="ignore config/env proxy (direct connection)")
    p.add_argument("--locale", default=None, help="CLCS locale, e.g. en-ID / en-SG (default en-ID)")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--out", default="captures")
    p.add_argument("--save-cookies", metavar="FILE")
    p.add_argument("--stop-at-op", metavar="OPERATION")
    p.add_argument("--verbose", action="store_true")
    # live: identity / card
    p.add_argument("--email")
    p.add_argument("--password")
    p.add_argument("--name")
    p.add_argument("--plan-choice")
    p.add_argument("--card-number")
    p.add_argument("--card-exp-month")
    p.add_argument("--card-exp-year")
    p.add_argument("--card-cvv")
    p.add_argument("--card-zip")
    p.add_argument("--card-customer-id")
    p.add_argument("--device-data", metavar="JSON", help="override deviceDataCollectionFallback JSON")
    # live: recaptcha
    p.add_argument("--recaptcha-tokens", metavar="JSON")
    p.add_argument("--no-recaptcha-auto", action="store_true", help="disable headless anchor->reload minting")
    p.add_argument("--site-key", help="site key for the mint mode")
    p.add_argument("--mint-count", type=int, default=1)
    p.add_argument("--recaptcha", action="append", metavar="KEY=TOKEN")
    # live: session / behavior
    p.add_argument("--no-bootstrap", action="store_true")
    p.add_argument("--seed-har-cookies", action="store_true")
    p.add_argument("--reuse-har-secrets", action="store_true",
                   help="do not generate fresh ALE keys / do not unwrap (debug/mock)")
    p.add_argument("--reuse-har-card", action="store_true",
                   help="send the HAR's encryptedCard instead of encrypting --card-*")
    p.add_argument("--continue-on-error", action="store_true")
    p.add_argument("--max-steps", type=int, default=40)
    p.add_argument("--send-recaptcha", action="store_true",
                   help="include minted reCAPTCHA tokens in screen updates (default: omit)")
    p.add_argument("--recaptcha-provider", choices=["off", "mint", "capsolver"], default="off",
                   help="token provider when sending recaptcha fields (mint=anchor/reload, capsolver=API)")
    args = p.parse_args(argv)
    cfg = load_config()
    if args.no_proxy:
        args.proxy = None
    elif not args.proxy and cfg.get("proxy"):
        args.proxy = cfg["proxy"]
        p_host = parse_proxy(args.proxy)
        if p_host:
            print(f"[config] proxy -> {p_host['host']}:{p_host['port']}")
    if args.proxy:
        args.proxy = ensure_sticky_proxy(args.proxy)
    if args.timeout == 20.0 and cfg.get("timeout"):
        try:
            args.timeout = float(cfg["timeout"])
        except Exception:
            pass
    if not args.impersonate and cfg.get("impersonate"):
        args.impersonate = cfg["impersonate"]
    modes = ("run", "login", "plan", "dry", "live", "mint", "rek", "lok", "ark")
    if args.har in modes and args.mode == "run":
        args.mode = args.har
        args.har = None
    alias = {"rek": "run", "lok": "login", "ark": "login"}
    args.mode = alias.get(args.mode, args.mode)
    if args.har:
        log = load_har(args.har)
    else:
        if args.mode in ("plan", "dry", "live"):
            p.error(f"HAR file is required for mode '{args.mode}' (run/login/mint work without it)")
        log = None
    if args.mode == "plan":
        return cmd_plan(log, args)
    if args.mode == "dry":
        return cmd_dry(log, args)
    if args.mode == "mint":
        return cmd_mint(log, args)
    if args.mode == "run":
        return cmd_run(log, args)
    if args.mode == "login":
        return cmd_login(log, args)
    return cmd_live(log, args)


if __name__ == "__main__":
    sys.exit(main())
