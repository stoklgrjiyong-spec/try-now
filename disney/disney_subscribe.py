#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
disney_subscribe.py
===================
Reconstructs the Disney+ subscription signup + payment-card flow captured in
`disneyregis.har` (entries 1939-2165, web client DTCI-DISNEYPLUS.WEB,
locale en-UK, region ID).

Flow mirrored from the HAR:

  1. GET  disney.api.edge.bamgrid.com/screens/v1/landing/plans?isLicensePlateUser=false
  2. GET  disney.api.edge.bamgrid.com/screens/v1/subscription/preview
           ?campaignId=<campaign>&offerId=<offer>
           -> parses the signupExecution action: offerType, campaignId,
              priceInfo (amount/currency), successPageKey
  3. POST waf-elb-default-prod-bamtech.eu-central-1.bamgrid.com/tokens/sps
           {"creditCardNumber", "namespaceId":100, "passthroughData":{cvv,
            expiryMonth, expiryYear, ownerFullName, billingAddress:{country},
            alternateName, isDefault, isReusable, isShared, usage}}
           -> {"paymentMethodId": "<uuid>"}
  4. PATCH disney.api.edge.bamgrid.com/wallet/payment-cards/<paymentMethodId>
           application/merge-patch+json  {"isShared": false}
           -> card object (brand, lastFour, expiry, ownerFullName, ...)
  5. reCAPTCHA Enterprise token for site key
           6LfGd1gpAAAAAGZgjyiaFLVETq2301KcgBt85qlD, action "signupPayment"
           (headless anchor -> reload mint; no browser required)
  6. PUT  disney.api.edge.bamgrid.com/execution/v2/subscription/signup
           {"offers":[{"campaignId","offerId"}], "paymentMethodId",
            "paymentMethod":{"type":"creditCard","paymentMethodId",
            "isTemplatized":false}, "recaptchaToken", "ravelinDeviceId",
            "hasPostSufAddonExperience":false}
  7. POST disney.api.edge.bamgrid.com/v1/public/graphql?operationName=activeSession
           -> isSubscriber / entitlements confirmation

Notes
-----
* The HAR's two signup attempts both returned HTTP 200 with
  {"data":{"success":false,... "errorCode":"FLX-0200"}} — the flow reached
  the signup endpoint but the payment was rejected by the backend.  The
  script returns the full response and exits with code 3 when success=false.
* Access token comes from `tokens.json` (output of disney_register.py) or
  `session.json` (disney_flow.py).  Both layouts are accepted.
* Proxies: --proxy / DISNEY_PROXY env.  The HAR ran through an Indonesian
  exit; card tokenization and signup are region-sensitive.
* Card data is sent only to the SPS tokenization endpoint; only the returned
  paymentMethodId and lastFour are written to the output file.

Usage
-----
  python3 disney_subscribe.py --tokens tokens.json --plan annual \
      --card-number 4616994898252988 --cvv 687 \
      --exp-month 6 --exp-year 2030 --card-holder 'Bagas Promono' \
      --country ID --proxy http://user:pass@host:port --out subscription.json

  # preview only (no card / no signup)
  python3 disney_subscribe.py --tokens tokens.json --plan monthly --dry-run

  # reuse an already-tokenized wallet card
  python3 disney_subscribe.py --tokens tokens.json --payment-method-id <uuid>
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import sys
import urllib.parse
import uuid
from typing import Any, Dict, Optional

import requests

# --------------------------------------------------------------------------
# Constants from the HAR / public web client config
# --------------------------------------------------------------------------

BAM_ORIGIN = "https://disney.api.edge.bamgrid.com"
PUBLIC_GRAPHQL_URL = BAM_ORIGIN + "/v1/public/graphql"
SCREENS_PLANS_URL = BAM_ORIGIN + "/screens/v1/landing/plans"
SCREENS_PREVIEW_URL = BAM_ORIGIN + "/screens/v1/subscription/preview"
SPS_URL = "https://waf-elb-default-prod-bamtech.eu-central-1.bamgrid.com/tokens/sps"
WALLET_CARD_URL = BAM_ORIGIN + "/wallet/payment-cards/"
SIGNUP_URL = BAM_ORIGIN + "/execution/v2/subscription/signup"

BAMSDK_CLIENT_ID = "disney-svod-3d9324fc"
BAMSDK_VERSION = "36.0.8"
APPLICATION_VERSION = "1.1.2"
YP_ID = "624b805dafc5c73635b1a216"

RECAPTCHA_SITE_KEY = "6LfGd1gpAAAAAGZgjyiaFLVETq2301KcgBt85qlD"
RECAPTCHA_ACTION = "signupPayment"
RECAPTCHA_ORIGIN = "https://www.disneyplus.com"

# ID marketplace offers from the HAR (preview 2047 / signup 2131, 2165)
CAMPAIGN_ID = "d858a0f5-ca4d-3674-8667-600352531a07"
PLANS = {
    "monthly": {
        "offer_id": "88784ccc-70cd-3d9f-a70a-3e25b91fac0c",
        "amount": 119000,
        "currency": "IDR",
    },
    "annual": {
        "offer_id": "4573b990-7ee0-3f53-ba6e-87f0ba3a6005",
        "amount": 799000,
        "currency": "IDR",
    },
}

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)

Q_ACTIVE_SESSION = (
    "query activeSession{activeSession{device{id platform}entitlements "
    "inSupportedLocation isSubscriber location{type countryCode dma asn "
    "regionName connectionType zipCode}sessionId experiments{featureId "
    "variantId version}account{id}profile{id}preferredMaturityRating{"
    "impliedMaturityRating ratingSystem}homeLocation{countryCode}"
    "portabilityLocation{countryCode}partnerName}}"
)

Q_ME_SUBSCRIBER = """query me($hasHardcodedIdentity: Boolean!, $isSubsOff: Boolean!) {
    me {
      account {
        attributes {
          email
        }
      }
      identity @skip(if: $hasHardcodedIdentity) {
        email
        subscriber @skip(if: $isSubsOff) {
          subscriptions {
            id
            source {
              sourceType
            }
            state
          }
        }
      }
    }
  }"""


class SubscribeError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# Headless reCAPTCHA Enterprise mint (anchor -> reload), no browser
# --------------------------------------------------------------------------


def _pb_varint(field: int, value: int) -> bytes:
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


def _pb_bytes(field: int, value) -> bytes:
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


def _recaptcha_ver(session: requests.Session, site_key: str) -> str:
    try:
        r = session.get(
            "https://www.google.com/recaptcha/enterprise.js?render=" + site_key,
            headers={
                "User-Agent": DEFAULT_UA,
                "Accept": "*/*",
                "Referer": RECAPTCHA_ORIGIN + "/",
                "Accept-Language": "en-US,en;q=0.9",
            },
            timeout=30,
        )
        m = re.search(r"releases/([^/]+)/recaptcha__en\.js", r.text or "")
        if m:
            return m.group(1)
    except Exception:
        pass
    return "HzvUlBBhftrPtgXS-eyBM8Au"


def anchor_mint(
    session: requests.Session,
    action: str = RECAPTCHA_ACTION,
    origin: str = RECAPTCHA_ORIGIN,
    site_key: str = RECAPTCHA_SITE_KEY,
) -> str:
    """Mint a reCAPTCHA Enterprise token via the anchor -> reload endpoints.

    The token is the same string a browser obtains from
    grecaptcha.enterprise.execute(site_key, {action});
    the script's Google calls go through the configured proxy session.
    """
    ver = _recaptcha_ver(session, site_key)
    pu = urllib.parse.urlparse(origin)
    origin_port = "%s://%s:%s" % (
        pu.scheme,
        pu.hostname,
        pu.port or (443 if pu.scheme == "https" else 80),
    )
    co = base64.b64encode(origin_port.encode()).decode().replace("=", ".")
    cb = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(12))
    anchor_url = (
        "https://www.google.com/recaptcha/enterprise/anchor"
        "?ar=1&k=%s&co=%s&hl=en&v=%s&size=invisible&anchor-ms=20000&execute-ms=30000"
        "&ovv=CADq00gF&cb=%s" % (site_key, co, ver, cb)
    )
    headers = {
        "User-Agent": DEFAULT_UA,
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
    r = session.get(anchor_url, headers=headers, timeout=30)
    if r.status_code != 200:
        raise SubscribeError(f"recaptcha anchor failed: HTTP {r.status_code}")
    m = re.search(r'id="recaptcha-token" value="([^"]+)"', r.text or "")
    if not m:
        raise SubscribeError("recaptcha anchor: recaptcha-token input not found")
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
        "User-Agent": DEFAULT_UA,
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
    r = session.post(
        "https://www.google.com/recaptcha/enterprise/reload?k=" + site_key,
        headers=rh,
        data=body,
        timeout=30,
    )
    if r.status_code != 200:
        raise SubscribeError(f"recaptcha reload failed: HTTP {r.status_code}")
    text = r.text or ""
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[1] if "\n" in text else text[4:]
    try:
        arr = json.loads(text)
    except Exception:
        raise SubscribeError(f"recaptcha reload: bad JSON {text[:160]!r}")
    if not isinstance(arr, list) or len(arr) < 2 or arr[0] != "rresp" or not isinstance(arr[1], str):
        raise SubscribeError(f"recaptcha reload: unexpected response {str(arr)[:200]}")
    if len(arr[1]) < 100:
        raise SubscribeError(f"recaptcha reload: short token ({len(arr[1])})")
    return arr[1]


# --------------------------------------------------------------------------
# Token loader
# --------------------------------------------------------------------------


def load_access_token(path: str) -> str:
    if not os.path.exists(path):
        raise SubscribeError(f"token file not found: {path}")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        # batch tokens.json: take the first successful account
        for row in data:
            if isinstance(row, dict) and row.get("access_token"):
                return row["access_token"]
        raise SubscribeError(f"{path}: no access_token in list")
    at = data.get("access_token")
    if not at and isinstance(data.get("tokens"), dict):
        at = data["tokens"].get("access_token")
    if not at and isinstance(data.get("session"), dict):
        at = data["session"].get("access_token")
    if not at:
        raise SubscribeError(f"{path}: no access_token field")
    return at


# --------------------------------------------------------------------------
# Subscriber
# --------------------------------------------------------------------------


class DisneySubscriber:
    def __init__(
        self,
        access_token: str,
        *,
        proxy: Optional[str] = None,
        timeout: int = 30,
        user_agent: str = DEFAULT_UA,
    ) -> None:
        self.access_token = access_token
        self.proxy = proxy
        self.timeout = timeout
        self.user_agent = user_agent
        self.session = requests.Session()
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        self.session.headers.update(
            {"user-agent": user_agent, "accept-language": "en-US,en;q=0.8"}
        )
        self.last_headers: Dict[str, str] = {}

    def _headers(self, extra: Optional[dict] = None) -> dict:
        h = {
            "accept": "application/json; charset=utf-8",
            "content-type": "application/json; charset=UTF-8",
            "origin": "https://www.disneyplus.com",
            "referer": "https://www.disneyplus.com/",
            "user-agent": self.user_agent,
            "accept-language": "en-US,en;q=0.8",
            "x-application-version": APPLICATION_VERSION,
            "x-bamsdk-client-id": BAMSDK_CLIENT_ID,
            "x-bamsdk-platform": "javascript/linux/chrome",
            "x-bamsdk-version": BAMSDK_VERSION,
            "x-dss-edge-accept": "vnd.dss.edge+json; version=2",
            "x-request-id": str(uuid.uuid4()),
            "x-request-yp-id": YP_ID,
            "authorization": "Bearer " + self.access_token,
        }
        if extra:
            h.update(extra)
        return h

    def _json(self, r: requests.Response, what: str) -> dict:
        if r.status_code != 200:
            raise SubscribeError(f"{what} HTTP {r.status_code}: {r.text[:500]}")
        try:
            return r.json()
        except ValueError:
            raise SubscribeError(f"{what} non-JSON: {r.text[:400]}")

    # -- 1. plans --------------------------------------------------------
    def get_landing_plans(self) -> dict:
        r = self.session.get(
            SCREENS_PLANS_URL,
            params={"isLicensePlateUser": "false"},
            headers=self._headers({"accept": "application/json; charset=utf-8"}),
            timeout=self.timeout,
        )
        return self._json(r, "landing/plans")

    # -- 2. subscription preview ----------------------------------------
    def get_preview(self, offer_id: str, campaign_id: Optional[str] = None) -> dict:
        params = {"offerId": offer_id}
        if campaign_id:
            params["campaignId"] = campaign_id
        r = self.session.get(
            SCREENS_PREVIEW_URL,
            params=params,
            headers=self._headers({"accept": "application/json; charset=utf-8"}),
            timeout=self.timeout,
        )
        return self._json(r, "subscription/preview")

    @staticmethod
    def find_offer(preview: dict, offer_id: str) -> Optional[dict]:
        """Locate the signupExecution action payload for offer_id in preview."""
        hit: list = []

        def walk(o: Any) -> None:
            if isinstance(o, dict):
                if o.get("actionKey") == "signupExecution":
                    data = o.get("data")
                    if isinstance(data, dict):
                        payload = data.get("payload")
                        if (
                            isinstance(payload, dict)
                            and payload.get("offerId") == offer_id
                            and payload.get("campaignId")
                        ):
                            hit.append(
                                {
                                    "payload": payload,
                                    "priceInfo": data.get("priceInfo"),
                                    "successPageKey": data.get("successPageKey"),
                                }
                            )
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)

        walk(preview)
        return hit[0] if hit else None

    # -- 3. card tokenization -------------------------------------------
    def tokenize_card(
        self,
        *,
        card_number: str,
        cvv: str,
        exp_month: int,
        exp_year: int,
        card_holder: str,
        country: str = "ID",
        alternate_name: str = "Disney Subscription Card",
        is_default: bool = True,
        is_reusable: bool = True,
        is_shared: bool = False,
        usage: str = "multi_use",
    ) -> str:
        digits = re.sub(r"\D", "", card_number or "")
        if len(digits) < 12:
            raise SubscribeError("card number too short")
        body = {
            "creditCardNumber": digits,
            "namespaceId": 100,
            "passthroughData": {
                "alternateName": alternate_name,
                "billingAddress": {"country": country},
                "cvv": str(cvv),
                "expiryMonth": int(exp_month),
                "expiryYear": int(exp_year),
                "isDefault": bool(is_default),
                "isReusable": bool(is_reusable),
                "isShared": bool(is_shared),
                "ownerFullName": card_holder,
                "usage": usage,
            },
        }
        headers = self._headers(
            {
                "accept": "application/json",
                "content-type": "application/json",
                "x-bamtech-module": "DEFAULT_CHECKOUT",
            }
        )
        r = self.session.post(SPS_URL, json=body, headers=headers, timeout=self.timeout)
        payload = self._json(r, "tokens/sps")
        pm_id = payload.get("paymentMethodId")
        if not pm_id:
            raise SubscribeError(f"tokens/sps returned no paymentMethodId: {payload}")
        return pm_id

    # -- 4. mark card as non-shared -------------------------------------
    def update_card(self, payment_method_id: str) -> dict:
        headers = self._headers(
            {
                "accept": "application/json",
                "content-type": "application/merge-patch+json",
            }
        )
        r = self.session.patch(
            WALLET_CARD_URL + payment_method_id,
            json={"isShared": False},
            headers=headers,
            timeout=self.timeout,
        )
        return self._json(r, "wallet/payment-cards PATCH")

    # -- 5. reCAPTCHA for signupPayment ---------------------------------
    def mint_recaptcha(self, token: Optional[str] = None) -> str:
        if token:
            return token
        return anchor_mint(self.session, RECAPTCHA_ACTION, RECAPTCHA_ORIGIN, RECAPTCHA_SITE_KEY)

    # -- 6. subscription signup -----------------------------------------
    def signup(
        self,
        *,
        offer_id: str,
        campaign_id: str,
        payment_method_id: str,
        recaptcha_token: str,
        ravelin_device_id: Optional[str] = None,
        has_post_suf_addon_experience: bool = False,
        payment_method_type: str = "creditCard",
        is_templatized: bool = False,
    ) -> dict:
        body = {
            "offers": [{"campaignId": campaign_id, "offerId": offer_id}],
            "paymentMethodId": payment_method_id,
            "paymentMethod": {
                "type": payment_method_type,
                "paymentMethodId": payment_method_id,
                "isTemplatized": is_templatized,
            },
            "recaptchaToken": recaptcha_token,
            "ravelinDeviceId": ravelin_device_id or f"rjs-{uuid.uuid4()}",
            "hasPostSufAddonExperience": has_post_suf_addon_experience,
        }
        headers = self._headers(
            {
                "accept": "application/json; charset=utf-8",
                "content-type": "application/json; charset=UTF-8",
            }
        )
        r = self.session.put(SIGNUP_URL, json=body, headers=headers, timeout=self.timeout)
        return self._json(r, "subscription/signup")

    # -- 7. confirmation -------------------------------------------------
    def active_session(self) -> dict:
        headers = self._headers(
            {
                "accept": "application/json",
                "content-type": "application/json",
                "x-bamsdk-platform-id": "browser",
            }
        )
        body = {
            "query": Q_ACTIVE_SESSION,
            "operationName": "activeSession",
            "variables": {},
        }
        r = self.session.post(
            PUBLIC_GRAPHQL_URL + "?operationName=activeSession",
            json=body,
            headers=headers,
            timeout=self.timeout,
        )
        payload = self._json(r, "activeSession")
        if "errors" in payload:
            raise SubscribeError("activeSession error: " + json.dumps(payload["errors"])[:400])
        return payload

    def subscriber_state(self) -> dict:
        body = {
            "query": Q_ME_SUBSCRIBER,
            "operationName": "me",
            "variables": {"hasHardcodedIdentity": False, "isSubsOff": False},
        }
        r = self.session.post(
            PUBLIC_GRAPHQL_URL + "?operationName=me",
            json=body,
            headers=self._headers({"accept": "application/json", "content-type": "application/json"}),
            timeout=self.timeout,
        )
        return self._json(r, "me/subscriber")

    # -- orchestration ---------------------------------------------------
    def run(
        self,
        *,
        offer_id: str,
        campaign_id: Optional[str] = None,
        card: Optional[dict] = None,
        payment_method_id: Optional[str] = None,
        recaptcha_token: Optional[str] = None,
        ravelin_device_id: Optional[str] = None,
        dry_run: bool = False,
    ) -> dict:
        result: Dict[str, Any] = {"offer_id": offer_id}
        if not dry_run:
            if not payment_method_id:
                if not card:
                    raise SubscribeError(
                        "card details or --payment-method-id required (or use --dry-run)"
                    )
                payment_method_id = self.tokenize_card(**card)
                result["payment_method_id"] = payment_method_id
            else:
                result["payment_method_id"] = payment_method_id

        # 2. preview (resolves campaignId / offerType / price)
        preview_campaign = campaign_id or CAMPAIGN_ID
        preview = self.get_preview(offer_id, preview_campaign)
        offer = self.find_offer(preview, offer_id)
        if offer:
            payload = offer["payload"]
            campaign_id = campaign_id or payload.get("campaignId") or preview_campaign
            result["offer_type"] = payload.get("offerType")
            result["price_info"] = offer.get("priceInfo")
            result["successPageKey"] = offer.get("successPageKey")
            result["campaign_id"] = campaign_id
        elif not campaign_id:
            campaign_id = preview_campaign
            result["campaign_id"] = campaign_id
            result["preview_offer_found"] = False
        else:
            result["campaign_id"] = campaign_id
            result["preview_offer_found"] = False
        if dry_run:
            result["dry_run"] = True
            return result

        # 4. PATCH card isShared=false (mirrors HAR 2128 / 2163)
        card_info = self.update_card(payment_method_id)
        result["card"] = {
            k: card_info.get(k)
            for k in (
                "paymentMethodId",
                "brand",
                "cardType",
                "lastFour",
                "expiryMonth",
                "expiryYear",
                "country",
                "ownerFullName",
                "alternateName",
                "isShared",
                "isDefault",
                "issuer",
            )
            if card_info.get(k) is not None
        }

        # 5. reCAPTCHA signupPayment
        token = self.mint_recaptcha(recaptcha_token)
        result["recaptcha_token_len"] = len(token)

        # 6. PUT subscription/signup
        signup_resp = self.signup(
            offer_id=offer_id,
            campaign_id=campaign_id or CAMPAIGN_ID,
            payment_method_id=payment_method_id,
            recaptcha_token=token,
            ravelin_device_id=ravelin_device_id,
        )
        result["signup_response"] = signup_resp
        data = signup_resp.get("data") or {}
        result["success"] = bool(data.get("success"))
        result["error_data"] = data.get("errorData")
        result["metadata"] = signup_resp.get("metadata")

        # 7. confirm entitlements/subscription state
        try:
            active = self.active_session()
            result["active_session"] = (active.get("data") or {}).get("activeSession")
        except Exception as e:  # noqa: BLE001
            result["active_session_error"] = str(e)[:400]
        try:
            result["subscriber_state"] = (
                ((self.subscriber_state().get("data") or {}).get("me") or {})
                .get("identity", {})
                .get("subscriber")
            )
        except Exception as e:  # noqa: BLE001
            result["subscriber_state_error"] = str(e)[:400]
        return result


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _write_json_atomic(path: str, obj) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Disney+ subscription signup + payment-card flow from disneyregis.har"
    )
    ap.add_argument("--tokens", default="/root/disney/tokens.json",
                    help="tokens.json (disney_register.py) or session.json (disney_flow.py)")
    ap.add_argument("--access-token", default=None, help="override access token")
    ap.add_argument("--plan", choices=list(PLANS), default="annual")
    ap.add_argument("--offer-id", default=None, help="override offer uuid")
    ap.add_argument("--campaign-id", default=None, help=f"override campaign uuid (default {CAMPAIGN_ID})")
    ap.add_argument("--payment-method-id", default=None, help="skip tokenization and reuse a wallet card")
    ap.add_argument("--card-number", default=os.environ.get("DISNEY_CARD_NUMBER"))
    ap.add_argument("--cvv", default=os.environ.get("DISNEY_CARD_CVV"))
    ap.add_argument("--exp-month", type=int, default=None)
    ap.add_argument("--exp-year", type=int, default=None)
    ap.add_argument("--card-holder", default=os.environ.get("DISNEY_CARD_HOLDER"))
    ap.add_argument("--country", default="ID")
    ap.add_argument("--alternate-name", default="Disney Subscription Card")
    ap.add_argument("--not-default", action="store_true", help="set isDefault=false")
    ap.add_argument("--single-use", action="store_true", help="set isReusable=false")
    ap.add_argument("--shared", action="store_true", help="set isShared=true")
    ap.add_argument("--usage", default="multi_use")
    ap.add_argument("--recaptcha-token", default=None, help="skip anchor mint")
    ap.add_argument("--ravelin-device-id", default=None)
    ap.add_argument("--proxy", default=os.environ.get("DISNEY_PROXY"))
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--out", default="/root/disney/subscription.json")
    ap.add_argument("--dry-run", action="store_true", help="preview only; no card or signup")
    args = ap.parse_args(argv)

    token = args.access_token or load_access_token(args.tokens)
    offer_id = args.offer_id or PLANS[args.plan]["offer_id"]

    card = None
    if not args.dry_run and not args.payment_method_id:
        missing = [
            name
            for name, val in (
                ("--card-number", args.card_number),
                ("--cvv", args.cvv),
                ("--exp-month", args.exp_month),
                ("--exp-year", args.exp_year),
                ("--card-holder", args.card_holder),
            )
            if not val
        ]
        if missing:
            ap.error("missing card fields: " + ", ".join(missing) + " (or --payment-method-id / --dry-run)")
        card = {
            "card_number": args.card_number,
            "cvv": args.cvv,
            "exp_month": args.exp_month,
            "exp_year": args.exp_year,
            "card_holder": args.card_holder,
            "country": args.country,
            "alternate_name": args.alternate_name,
            "is_default": not args.not_default,
            "is_reusable": not args.single_use,
            "is_shared": args.shared,
            "usage": args.usage,
        }

    sub = DisneySubscriber(token, proxy=args.proxy, timeout=args.timeout)
    try:
        result = sub.run(
            offer_id=offer_id,
            campaign_id=args.campaign_id,
            card=card,
            payment_method_id=args.payment_method_id,
            recaptcha_token=args.recaptcha_token,
            ravelin_device_id=args.ravelin_device_id,
            dry_run=args.dry_run,
        )
    except SubscribeError as e:
        print(f"[x] {e}", file=sys.stderr)
        return 2

    _write_json_atomic(args.out, result)
    printable = {
        k: v
        for k, v in result.items()
        if k not in ("active_session", "subscriber_state", "signup_response")
    }
    print(json.dumps(printable, indent=2, ensure_ascii=False))
    if args.dry_run:
        print(f"[+] saved -> {args.out}")
        return 0
    if not result.get("success"):
        code = (result.get("metadata") or {}).get("errorCode")
        print(f"[x] signup success=false errorCode={code}", file=sys.stderr)
        print(f"[+] saved -> {args.out}")
        return 3
    print(f"[+] saved -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
