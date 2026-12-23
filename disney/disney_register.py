#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
disney_register.py
==================
Reconstructs the Disney+ / MyDisney OneID registration flow captured in
`disneyregis.har` (client DTCI-DISNEYPLUS.WEB, locale en-UK, region ID).

Flow (request order mirrors the HAR):

  1. POST disney.api.edge.bamgrid.com/graph/v1/device/graphql
       operationName=registerDevice        -> device grant assertion (JWT)
  2. POST .../graph/v1/device/graphql
       operationName=exchangeDeviceGrantForAccessToken
  3. GET  login.disney.com/authorize        (OAuth2 + PKCE S256 + twdc_auth_options)
       302 -> /{lang}/{country}/DTCI-DISNEYPLUS.WEB/interaction?interaction_token=...
  4. GET  that interaction URL              (loads the OneID interaction app)
  5. POST login.disney.com/api/graphql      getUnauthenticatedAssignments
  6. POST login.disney.com/api/graphql      checkUserFlow (email) -> REGISTRATION_FLOW
  7. Obtain Google reCAPTCHA Enterprise token, action="register"
     (default: anchor->reload over pure requests; optional: Playwright,
      or supplied with --recaptcha-token)
  8. POST login.disney.com/api/graphql      mutation register (input + g-recaptcha-token)
  9. POST login.disney.com/migrate-token    interaction_token + id_token + device_grant
       -> sso id_token + rotated interaction_token
 10. POST login.disney.com/api/graphql      getAuthenticatedAssignments
 11. POST login.disney.com/api/graphql      checkAccessPolicy
 12. POST login.disney.com/api/graphql      updateMarketingAndLegal
 13. POST login.disney.com/finish-authorize flow_data + sso_id_token + interaction_token
       302 -> https://www.disneyplus.com/identity/login/passkey?code=...
 14. POST login.disney.com/token            grant_type=authorization_code (+ PKCE verifier)
       -> access_token, refresh_token, id_token, session
 15. optional: refresh token, activeSession on disney.api.edge.bamgrid.com

Notes
-----
* The HAR stores no cookies/Authorization headers (sanitized export).  The
  script re-adds the public web client API key as `Authorization: Bearer ...`
  for the bamgrid device endpoints and keeps cookies in a requests.Session.
* Disney+ device registration is geofenced from the edge (HTTP 200 with
  "Forbidden location" when the egress IP is in an unsupported country).
  Use --proxy with a residential/datacenter exit in a supported region
  (the HAR ran from Indonesia, region=ID).
* The register mutation is protected by reCAPTCHA Enterprise (site key
  6Lcx8hUtAAAAAA3X3cEnP2NXw35jJutlVQ_Fb1Ln, action "register").
  Default mint is pure requests (`anchor_mint`): GET enterprise/anchor ->
  POST enterprise/reload protobuf -> ["rresp", token].  `--recaptcha-provider
  playwright` is still available as an optional fallback (needs Chromium),
  or pass a fresh token with --recaptcha-token.
* A default Disney+ profile is created server-side with the account; the
  registration response itself returns account=null and the /token response
  exposes session.account.id and the default profile after switchProfile.

Usage
-----
  pip install requests

  python3 disney_register.py \
      --email user@example.com --password 'Passw0rd!23' \
      --region ID --ui-locales en-UK \
      --proxy http://user:pass@host:port \
      --out tokens.json

  # optional: use Chromium instead of anchor mint
  # pip install playwright && playwright install chromium
  # python3 disney_register.py ... --recaptcha-provider playwright

  # Dry run: device register + authorize + checkUserFlow only
  python3 disney_register.py --email user@example.com --password 'Passw0rd!23' \
      --proxy http://user:pass@host:port --dry-run

Batch mode
----------
  # emails.txt: one `email,password` per line (or bare email + --password)
  # proxies.txt: one proxy URL per line, rotated per account
  python3 disney_register.py --emails-file emails.txt --proxies-file proxies.txt \
      --region ID --out tokens.json --out-csv tokens.csv --delay 2

  # tokens.json is a list of per-account results; tokens.csv has the summary
  # columns (email,status,identity_id,username,account_id,access_token,...).
  # DataImpulse proxy usernames get a fresh `__sessid-<hex>` per account so a
  # whole registration exits through one IP. Failures are recorded per row and
  # the batch continues; exit code is 2 if any account errored.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import hashlib
import json
import os
import re
import secrets
import sys
import time
import uuid
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

import requests

# --------------------------------------------------------------------------
# Constants taken from the HAR / public web client config
# --------------------------------------------------------------------------

LOGIN_ORIGIN = "https://login.disney.com"
BAMGRID_ORIGIN = "https://disney.api.edge.bamgrid.com"
DEVICE_GRAPHQL_URL = BAMGRID_ORIGIN + "/graph/v1/device/graphql"
PUBLIC_GRAPHQL_URL = BAMGRID_ORIGIN + "/v1/public/graphql"

CLIENT_ID = "DTCI-DISNEYPLUS.WEB"
CLIENT_ID_PROD = "DTCI-DISNEYPLUS.WEB-PROD"
REDIRECT_URI = "https://www.disneyplus.com/identity/login/passkey"
SCOPE = "openid api:identity:user.write streaming"
UI_LOCALES = "en-UK"
REGION = "ID"
LANGUAGE_PREFERENCE = "en-UK"
RETURN_TO = "https://www.disneyplus.com/en-id"

# Public web client API key (from the disneyplus.com bootstrap JSON:
# path.sdk.clientApiKey).  Sent as Bearer to bamgrid device endpoints and as
# x-dss-client-api-key to login.disney.com GraphQL.
CLIENT_API_KEY = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
DSS_CLIENT_API_KEY = CLIENT_API_KEY

BAMSDK_CLIENT_ID = "disney-svod-3d9324fc"
BAMSDK_VERSION = "36.0.8"
APPLICATION_VERSION = "87043beb"
RECAPTCHA_SITE_KEY_ID = "6Lcx8hUtAAAAAA3X3cEnP2NXw35jJutlVQ_Fb1Ln"
RECAPTCHA_ACTION = "register"

DEFAULT_MARKETING = [
    {
        "code": "Dominguez_L_WDIGFamilySites",
        "textID": "BU_*_LOCATION_*__1827ad6d23fbb42128c208f18d85446b",
        "subscribed": False,
    }
]
DEFAULT_LEGAL_ASSERTIONS = ["gtou_dplus-sub-id_ppv2_proxy"]

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)

# Unauthenticated flag list requested by the OneID web SDK (HAR entry 437).
UNAUTH_FLAG_IDS = [
    "wpnx-identity-login-focused-flow",
    "wpnx-identity-rol-suppress-language-picker",
    "wpnx-web-identity-otp-login-v5",
    "wpnx-web-identity-login-with-mobile",
    "wpnx-access-policy-check",
    "wpnx-otp-ppu-gate",
    "wpnx-web-identity-enable-mobile-sdk-handoff",
    "wpnx-web-identity-enable-reclaim-v5",
    "wpnx-identity-mrktn-dplus-cb",
    "wpnx-web-identity-mobile-collection-btn-variant",
    "wpnx-web-identity-mobile-management",
    "wpnx-web-identity-login-with-mobile__composite",
    "wpnx-skip-otp-confirmation",
    "wpnx-web-identity-defer-review-only-legal-v5",
    "wpnx-web-identity-v5-emea-soft-opt-in",
    "wpnx-web-identity-account-picker",
    "wpnx-web-identity-biometric-credential-sync-v5",
]

# --------------------------------------------------------------------------
# GraphQL documents (verbatim from the HAR)
# --------------------------------------------------------------------------

Q_REGISTER_DEVICE = """mutation registerDevice($input: RegisterDeviceInput!) {
      registerDevice(registerDevice: $input) {
        grant {
          grantType
          assertion
        },
        token {
          accessToken
          accessTokenType
          expiresIn
          refreshToken
          tokenType
        },
        session: activeSession {
          sessionId
          partnerName
          device {
            id
            category
            platform
          }
          profile {
            id
          }
          portabilityLocation {
            countryCode
            type
          }
          homeLocation {
            adsSupported
            countryCode
          }
          household {
            householdScore
          }
          preferredMaturityRating {
            impliedMaturityRating
            ratingSystem
          }
          identity {
            id
          }
          location {
            adsSupported
            type
            countryCode
            dma
            asn
            regionName
            connectionType
            zipCode
          }
          inSupportedLocation
          isSubscriber
        }
      }
    }"""

Q_EXCHANGE_DEVICE_GRANT = """mutation exchangeDeviceGrantForAccessToken($input: ExchangeDeviceGrantForAccessTokenInput!) {
      exchangeDeviceGrantForAccessToken(exchangeDeviceGrantForAccessToken: $input) {
        accepted
      }
    }"""

Q_UNAUTH_ASSIGNMENTS = """
  query getUnauthenticatedAssignments($input: GetAssignmentsInput!) {
    getUnauthenticatedAssignments(input: $input) {
      experimentAssignments {
        participantId {
          value
          type
        }
        experimentId
        featureId
        featureVersion
        variantId
        type
      }
      flagAssignments {
        flagValue {
          featureId
          flagValueId
          flagValueName
          payload
          hash
        }
      }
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
        mobilePhoneNumberStatus {
          collectionOptedOut
          exists
          verified
        }
      }
    }
  }
}
"""

Q_REGISTER = """mutation register($input: RegisterInput!) {
  register(input: $input) {
    user {
      keys {
        identityId
        swid
      }
      account {
        id
        profiles {
          id
          name
          languagePreferences {
            subtitleAppearance {
              backgroundColor
              size
              description
              edgeStyle
              backgroundOpacity
              windowColor
              textColor
              fontOpacity
              font
              windowOpacity
            }
            subtitleLanguage
            preferSDH
            subtitlesEnabled
            playbackLanguage
            preferAudioDescription
            appLanguage
          }
        }
        defaultProfile
      }
      identity {
        id
        swid
        email
        username
      }
      oneIDGuest {
        profile {
          swid
          referenceId
          testProfileFlag
          username
          prefix
          firstName
          middleName
          lastName
          suffix
          languagePreference
          region
          email
          parentEmail
          dateOfBirth
          gender
          ageBand
          ageBandAssumed
          countryCodeDetected
          emailVerified
          parentEmailVerified
          registrationDate
          dateLastModified
          linkedAccountsAvailable
          status
          addresses {
            addressGuid
            type
            line1
            line2
            line3
            city
            stateProvince
            postalCode
            country
            preferred
            dateCreated
            dateLastModified
          }
          phones {
            phoneGuid
            type
            number
            internationalPrefix
            extension
            preferred
            dateCreated
            dateLastModified
            countryCode
            verified
          }
          pronunciationName
        }
        linkedAccounts {
          swid
          isNRT
          isPrimaryDID
          username
          email
          parentEmail
          dateRegistered
          dateLastLogin
          registeredAffiliate
          loginDomains
          status
        }
        displayName {
          namespace
          displayName
          proposedDisplayName
          proposedStatus
          moderationStatusDate
        }
        geolocation {
          ip
          continentAlpha2
          countryAlpha2
          regionAlpha2
          latitude
          longitude
          usedFallback
        }
        marketing {
          code
          subscribed
          textID
        }
        entitlements {
          digitalAssetName
          digitalAssetSourceName
          productId
          assetId
          effectiveDate
          expirationDate
          policyType
        }
        activities {
          activities {
            activityCode
            activityList {
              dateRequested
              activityPermissionGuid
              approvalStatus
              swid
            }
          }
        }
        s2
        etag
        payload
      }
    }
    tokens {
      idToken
    }
    oneIDToken {
      access_token
      refresh_token
      swid
      ttl
      refresh_ttl
      scope
      sso
      id_token
      authenticator
      loginValue
      high_trust_expires_in
      initial_grant_in_chain_time
      client_id
      sessionTransferKey
      exp
      iat
      refresh_exp
      high_trust_exp
    }
  }
}"""

Q_AUTH_ASSIGNMENTS = """
  query getAuthenticatedAssignments($input: GetAssignmentsInput!) {
    getAuthenticatedAssignments(input: $input) {
      experimentAssignments {
        participantId {
          value
          type
        }
        experimentId
        featureId
        featureVersion
        variantId
        type
      }
      flagAssignments {
        flagValue {
          featureId
          flagValueId
          flagValueName
          payload
          hash
        }
      }
    }
  }
"""

Q_CHECK_ACCESS_POLICY = """
query checkAccessPolicy($input: CheckAccessPolicyInput!) {
  checkAccessPolicy(input: $input) {
    requirements {
      __typename
      ... on PasswordResetRequired {
        __typename
      }
      ... on EmailAddressRequired {
        __typename
      }
      ... on EmailVerificationRequired {
        __typename
      }
      ... on UserAttributeRequired {
        __typename
      }
      ... on LegalAssertionsRequired {
        __typename
      }
      ... on MarketingPreferencesRequired {
        __typename
      }
    }
    decision
  }
}
"""

Q_UPDATE_MARKETING_LEGAL = """
  mutation updateMarketingAndLegal($input: UpdateMarketingAndLegalInput!) {
    updateMarketingAndLegal(input: $input) {
    accepted
    }
  }
"""

Q_ACTIVE_SESSION = (
    "query activeSession{activeSession{device{id platform}entitlements "
    "inSupportedLocation isSubscriber location{type countryCode dma asn "
    "regionName connectionType zipCode}sessionId experiments{featureId "
    "variantId version}account{id}profile{id}preferredMaturityRating{"
    "impliedMaturityRating ratingSystem}homeLocation{countryCode}"
    "portabilityLocation{countryCode}partnerName}}"
)


# --------------------------------------------------------------------------
# Headless reCAPTCHA Enterprise mint (anchor -> reload), pure requests
# --------------------------------------------------------------------------

RECAPTCHA_ORIGIN = LOGIN_ORIGIN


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
                "user-agent": DEFAULT_UA,
                "accept": "*/*",
                "referer": RECAPTCHA_ORIGIN + "/",
                "accept-language": "en-US,en;q=0.9",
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
    site_key: str = RECAPTCHA_SITE_KEY_ID,
) -> str:
    """Mint a reCAPTCHA Enterprise token via GET anchor -> POST reload.

    Equivalent to grecaptcha.enterprise.execute(site_key, {action}) in the
    browser; returned string is what the web app sends as g-recaptcha-token.
    """
    ver = _recaptcha_ver(session, site_key)
    pu = urlparse(origin)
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
        "user-agent": DEFAULT_UA,
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-storage-access": "none",
        "sec-gpc": "1",
        "referer": origin.rstrip("/") + "/",
        "upgrade-insecure-requests": "1",
        "sec-fetch-dest": "iframe",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "cross-site",
        "priority": "u=4",
    }
    r = session.get(anchor_url, headers=headers, timeout=30)
    if r.status_code != 200:
        raise DisneyFlowError(f"recaptcha anchor failed: HTTP {r.status_code}")
    m = re.search(r'id="recaptcha-token" value="([^"]+)"', r.text or "")
    if not m:
        raise DisneyFlowError("recaptcha anchor: recaptcha-token input not found")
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
        "user-agent": DEFAULT_UA,
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9",
        "content-type": "application/x-protobuffer",
        "origin": "https://www.google.com",
        "referer": anchor_url,
        "sec-gpc": "1",
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
    }
    r = session.post(
        "https://www.google.com/recaptcha/enterprise/reload?k=" + site_key,
        headers=rh,
        data=body,
        timeout=30,
    )
    if r.status_code != 200:
        raise DisneyFlowError(f"recaptcha reload failed: HTTP {r.status_code}")
    text = r.text or ""
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[1] if "\n" in text else text[4:]
    try:
        arr = json.loads(text)
    except Exception:
        raise DisneyFlowError(f"recaptcha reload: bad JSON {text[:160]!r}")
    if not isinstance(arr, list) or len(arr) < 2 or arr[0] != "rresp" or not isinstance(arr[1], str):
        raise DisneyFlowError(f"recaptcha reload: unexpected response {str(arr)[:200]}")
    if len(arr[1]) < 100:
        raise DisneyFlowError(f"recaptcha reload: short token ({len(arr[1])})")
    return arr[1]


def playwright_proxy(proxy: Optional[str]) -> Optional[dict]:
    """Split an authenticated proxy URL into Playwright's proxy dict."""
    if not proxy:
        return None
    p = urlparse(proxy if "://" in proxy else "http://" + proxy)
    out: Dict[str, Any] = {
        "server": "%s://%s:%s" % (p.scheme, p.hostname, p.port or 80)
    }
    if p.username:
        out["username"] = p.username
    if p.password:
        out["password"] = p.password
    return out


class DisneyFlowError(RuntimeError):
    """Raised when any step of the HAR flow fails."""


class DisneyRegistrar:
    def __init__(
        self,
        email: str,
        password: str,
        *,
        region: str = REGION,
        ui_locales: str = UI_LOCALES,
        language_preference: str = LANGUAGE_PREFERENCE,
        return_to: str = RETURN_TO,
        first_name: str = "",
        last_name: str = "",
        date_of_birth: str = "",
        gender: str = "",
        marketing: Optional[list] = None,
        legal_assertions: Optional[list] = None,
        recaptcha_token: Optional[str] = None,
        recaptcha_provider: str = "anchor",
        recaptcha_headless: bool = True,
        proxy: Optional[str] = None,
        timeout: int = 30,
        user_agent: str = DEFAULT_UA,
        device_id: Optional[str] = None,
        device_grant: Optional[str] = None,
    ) -> None:
        self.email = email
        self.password = password
        self.region = region.upper()
        self.ui_locales = ui_locales
        self.language_preference = language_preference
        self.return_to = return_to
        self.first_name = first_name
        self.last_name = last_name
        self.date_of_birth = date_of_birth
        self.gender = gender
        self.marketing = (
            [dict(m) for m in marketing]
            if marketing is not None
            else [dict(m) for m in DEFAULT_MARKETING]
        )
        self.legal_assertions = (
            list(legal_assertions)
            if legal_assertions is not None
            else list(DEFAULT_LEGAL_ASSERTIONS)
        )
        self.recaptcha_token = recaptcha_token
        self.recaptcha_provider = (recaptcha_provider or "anchor").lower()
        self.recaptcha_headless = recaptcha_headless
        self.proxy = proxy
        self.timeout = timeout
        self.user_agent = user_agent

        self.session = requests.Session()
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        self.session.headers.update(
            {"user-agent": user_agent, "accept-language": "en-US,en;q=0.9"}
        )

        self.device_id = device_id or str(uuid.uuid4())
        self.device_grant = device_grant  # JWT assertion from registerDevice
        self.device_access_token: Optional[str] = None
        self.device_session: Optional[dict] = None

        self.pkce_verifier: Optional[str] = None
        self.pkce_challenge: Optional[str] = None
        self.state: Optional[str] = None
        self.twdc_auth_options: Optional[dict] = None

        self.interaction_location: Optional[str] = None
        self.interaction_token: Optional[str] = None
        self.interaction_base: str = ""
        self.interaction_page_url: Optional[str] = None

        self.register_response: Optional[dict] = None
        self.register_id_token: Optional[str] = None
        self.identity_id: Optional[str] = None
        self.swid: Optional[str] = None
        self.username: Optional[str] = None

        self.sso_id_token: Optional[str] = None
        self.rotated_interaction_token: Optional[str] = None
        self.auth_code: Optional[str] = None
        self.tokens: Optional[dict] = None

    # ------------------------------------------------------------------
    # Header builders
    # ------------------------------------------------------------------

    def _login_headers(
        self,
        *,
        referer: Optional[str] = None,
        prod_client_id: bool = False,
        extra: Optional[dict] = None,
        form: bool = False,
    ) -> dict:
        headers = {
            "accept": "application/json, text/plain, */*",
            "content-type": (
                "application/x-www-form-urlencoded" if form else "application/json"
            ),
            "device-id": self.device_id,
            "origin": LOGIN_ORIGIN,
            "referer": referer or self.registration_referer(),
            "x-bamtech-partner": "disney",
            "x-disney-identity-client-id": (
                CLIENT_ID_PROD if prod_client_id else CLIENT_ID
            ),
            "x-disney-identity-device-token": self.device_grant or "",
            "x-disney-identity-language-preference": self.language_preference,
            "x-dss-client-api-key": DSS_CLIENT_API_KEY,
            "user-agent": self.user_agent,
            "accept-language": "en-US,en;q=0.9",
        }
        if extra:
            headers.update(extra)
        return headers

    def registration_referer(self) -> str:
        if self.interaction_base:
            return self.interaction_base + "/registration"
        return f"{LOGIN_ORIGIN}/{self.ui_locales}/{self.region}/{CLIENT_ID}/interaction/registration"

    def _bamgrid_headers(self, *, login_origin: bool = False) -> dict:
        return {
            "accept": "*/*",
            "content-type": "application/json",
            "accept-language": "en-US,en;q=0.9",
            "origin": LOGIN_ORIGIN if login_origin else "https://www.disneyplus.com",
            "referer": (
                LOGIN_ORIGIN + "/" if login_origin else "https://www.disneyplus.com/"
            ),
            "x-application-version": APPLICATION_VERSION,
            "x-bamsdk-client-id": BAMSDK_CLIENT_ID,
            "x-bamsdk-platform": "javascript/linux/chrome",
            "x-bamsdk-platform-id": "browser",
            "x-bamsdk-version": f"{APPLICATION_VERSION}-disneyplus-nsx",
            "x-bamtech-wpnx-mlp-identifier": "/",
            "x-bamtech-wpnx-mlp-locale": f"en-{self.region.lower()}",
            "x-disney-identity-client-id": CLIENT_ID,
            "user-agent": self.user_agent,
        }

    # ------------------------------------------------------------------
    # 1-2. Device registration
    # ------------------------------------------------------------------

    def register_device(self) -> dict:
        body = {
            "operationName": "registerDevice",
            "query": Q_REGISTER_DEVICE,
            "variables": {
                "input": {
                    "deviceFamily": "browser",
                    "applicationRuntime": "chrome",
                    "deviceProfile": "linux",
                    "deviceLanguage": "en",
                    "devicePlatformId": "browser",
                    "attributes": {
                        "brand": "web",
                        "browserName": "chrome",
                        "browserVersion": "159.0.0.0",
                        "manufacturer": "n/a",
                        "operatingSystem": "linux",
                        "operatingSystemVersion": "86.64",
                    },
                }
            },
        }
        headers = self._bamgrid_headers(login_origin=False)
        headers["authorization"] = f"Bearer {CLIENT_API_KEY}"
        r = self.session.post(
            DEVICE_GRAPHQL_URL, json=body, headers=headers, timeout=self.timeout
        )
        try:
            payload = r.json()
        except ValueError:
            raise DisneyFlowError(
                f"registerDevice: HTTP {r.status_code}, non-JSON body: {r.text[:400]}"
            )
        if r.status_code != 200 or not payload.get("data"):
            errors = payload.get("errors") or payload
            msg = json.dumps(errors)[:600]
            hint = ""
            if "Forbidden location" in msg or "forbidden" in msg.lower():
                hint = (
                    " (egress IP is geoblocked; pass --proxy with an exit in a "
                    "supported region such as ID)"
                )
            raise DisneyFlowError(
                f"registerDevice failed: HTTP {r.status_code}: {msg}{hint}"
            )
        data = payload["data"]["registerDevice"]
        self.device_grant = data["grant"]["assertion"]
        token = data.get("token") or {}
        self.device_access_token = token.get("accessToken")
        self.device_session = data.get("session")

        # HAR entry 457: login.disney.com SDK exchanges the device grant for
        # an access token before starting /authorize.  Not strictly required
        # for the OneID cookie-less flow, but mirrors the capture.
        exchange_body = {
            "operationName": "exchangeDeviceGrantForAccessToken",
            "query": Q_EXCHANGE_DEVICE_GRANT,
            "variables": {"input": {"deviceGrant": self.device_grant}},
        }
        exch_headers = {
            "accept": "*/*",
            "content-type": "application/json",
            "accept-language": "en-US,en;q=0.9",
            "origin": LOGIN_ORIGIN,
            "referer": LOGIN_ORIGIN + "/",
            "user-agent": self.user_agent,
            "authorization": f"Bearer {CLIENT_API_KEY}",
        }
        try:
            self.session.post(
                DEVICE_GRAPHQL_URL,
                json=exchange_body,
                headers=exch_headers,
                timeout=self.timeout,
            )
        except requests.RequestException:
            # Non-fatal: authorize only needs the grant assertion.
            pass
        return data

    # ------------------------------------------------------------------
    # 3-4. OAuth authorize + interaction session
    # ------------------------------------------------------------------

    def start_authorize(self) -> str:
        if not self.device_grant:
            raise DisneyFlowError("device grant missing; call register_device() first")

        self.pkce_verifier = secrets.token_hex(32)
        self.pkce_challenge = (
            base64.urlsafe_b64encode(
                hashlib.sha256(self.pkce_verifier.encode()).digest()
            )
            .rstrip(b"=")
            .decode()
        )

        conversation_id = str(uuid.uuid4())
        sdk_install_id = str(uuid.uuid4())
        ts = str(int(time.time() * 1000))
        state_obj = {
            "conversationId": conversation_id,
            "sdkInstallId": sdk_install_id,
            "deviceId": self.device_id,
            "ts": ts,
            "autoRedirect": False,
            "returnTo": self.return_to,
        }
        self.state = (
            secrets.token_hex(16)
            + ";"
            + json.dumps(state_obj, separators=(",", ":"))
        )
        self.twdc_auth_options = {
            "conversationId": conversation_id,
            "sdkInstallId": sdk_install_id,
            "deviceId": self.device_id,
            "ts": ts,
            "autoRedirect": False,
            "identityOptions": {},
            "deviceGrantAssertion": self.device_grant,
            "activity_id": str(uuid.uuid4()),
            "sdkSwid": str(uuid.uuid4()),
            "platform": "web",
            "sdkVersion": "5.2.8",
        }

        params = {
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": SCOPE,
            "state": self.state,
            "code_challenge": self.pkce_challenge,
            "code_challenge_method": "S256",
            "response_mode": "query",
            "ui_locales": self.ui_locales,
            "twdc_auth_options": json.dumps(
                self.twdc_auth_options, separators=(",", ":")
            ),
        }
        r = self.session.get(
            LOGIN_ORIGIN + "/authorize",
            params=params,
            allow_redirects=False,
            timeout=self.timeout,
            headers={"user-agent": self.user_agent},
        )
        if r.status_code not in (301, 302, 303, 307):
            raise DisneyFlowError(
                f"authorize: expected 302, got HTTP {r.status_code}: {r.text[:400]}"
            )
        location = r.headers.get("location", "")
        if not location:
            raise DisneyFlowError("authorize: 302 without Location header")
        if location.startswith("/"):
            location = LOGIN_ORIGIN + location
        parsed = urlparse(location)
        qs = parse_qs(parsed.query)
        token_vals = qs.get("interaction_token") or []
        if not token_vals:
            raise DisneyFlowError(
                f"authorize redirect has no interaction_token: {location[:300]}"
            )
        self.interaction_location = location
        self.interaction_token = token_vals[0]
        # e.g. https://login.disney.com/en-UK/IN/DTCI-DISNEYPLUS.WEB/interaction
        base_path = parsed.path.rsplit("/interaction", 1)[0]
        self.interaction_base = f"{parsed.scheme}://{parsed.netloc}{base_path}"

        # Load the interaction page (sets any interaction cookies).
        page = self.session.get(
            location,
            timeout=self.timeout,
            headers={
                "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "user-agent": self.user_agent,
            },
        )
        self.interaction_page_url = page.url
        if page.status_code != 200:
            raise DisneyFlowError(
                f"interaction page: HTTP {page.status_code}: {page.text[:300]}"
            )
        return location

    # ------------------------------------------------------------------
    # Generic login.disney.com GraphQL
    # ------------------------------------------------------------------

    def _graphql(
        self,
        query: str,
        variables: dict,
        *,
        prod_client_id: bool = False,
        referer: Optional[str] = None,
        extra_headers: Optional[dict] = None,
        allow_graphql_errors: bool = False,
    ) -> dict:
        headers = self._login_headers(
            referer=referer,
            prod_client_id=prod_client_id,
            extra=extra_headers,
        )
        r = self.session.post(
            LOGIN_ORIGIN + "/api/graphql",
            json={"query": query, "variables": variables},
            headers=headers,
            timeout=self.timeout,
        )
        if r.status_code != 200:
            raise DisneyFlowError(
                f"graphql HTTP {r.status_code}: {r.text[:500]}"
            )
        try:
            payload = r.json()
        except ValueError:
            raise DisneyFlowError(f"graphql non-JSON: {r.text[:400]}")
        if payload.get("errors") and not allow_graphql_errors:
            raise DisneyFlowError(
                "graphql error: " + json.dumps(payload["errors"])[:800]
            )
        return payload

    # ------------------------------------------------------------------
    # 5-6. Assignments + user flow
    # ------------------------------------------------------------------

    def get_unauthenticated_assignments(self) -> dict:
        variables = {
            "input": {
                "weaponXPartner": "disney",
                "experiments": {"teams": ["Identity SDK"]},
                "flags": {"featureIds": list(UNAUTH_FLAG_IDS)},
                "targeting": [
                    {"name": "clientID", "value": {"T": CLIENT_ID}},
                    {"name": "region", "value": {"T": self.region}},
                    {"name": "deviceID", "value": {"T": self.device_id}},
                ],
            }
        }
        referer = (
            f"{self.interaction_base}?interaction_token={self.interaction_token}"
            if self.interaction_base
            else None
        )
        return self._graphql(
            Q_UNAUTH_ASSIGNMENTS,
            variables,
            prod_client_id=False,
            referer=referer,
        )

    def check_user_flow(self) -> str:
        headers_extra = {
            "x-disney-identity-email-validation-support": "true",
            "x-disney-identity-orchestration-debug": "true",
            "x-disney-identity-passwordless-support": "true",
        }
        payload = self._graphql(
            Q_CHECK_USER_FLOW,
            {"input": {"alias": {"email": self.email}}},
            prod_client_id=True,
            referer=(
                f"{self.interaction_base}?context=create"
                if self.interaction_base
                else None
            ),
            extra_headers=headers_extra,
        )
        flow = (
            payload.get("data", {})
            .get("checkUserFlow", {})
            .get("userFlow")
        )
        if flow != "REGISTRATION_FLOW":
            raise DisneyFlowError(
                f"checkUserFlow returned {flow!r}, expected REGISTRATION_FLOW "
                "(email may already be registered or flow changed)"
            )
        return flow

    # ------------------------------------------------------------------
    # 7. reCAPTCHA Enterprise token
    # ------------------------------------------------------------------

    async def _recaptcha_async(self) -> str:
        try:
            from playwright.async_api import async_playwright
        except ImportError as e:
            raise DisneyFlowError(
                "playwright is not installed. Install it with "
                "`pip install playwright && playwright install chromium`, "
                "or pass --recaptcha-token <fresh token>."
            ) from e

        async with async_playwright() as p:
            launch_kwargs: Dict[str, Any] = {
                "headless": self.recaptcha_headless,
                "args": ["--no-sandbox"],
            }
            if self.proxy:
                launch_kwargs["proxy"] = playwright_proxy(self.proxy)
            browser = await p.chromium.launch(**launch_kwargs)
            try:
                context = await browser.new_context(
                    user_agent=self.user_agent,
                    locale="en-US",
                    viewport={"width": 1366, "height": 900},
                )
                page = await context.new_page()
                await page.goto(
                    self.interaction_page_url or self.interaction_location,
                    wait_until="domcontentloaded",
                    timeout=60_000,
                )
                # Wait for the site's own enterprise.js loader.
                ready = False
                for _ in range(15):
                    ready = await page.evaluate(
                        "typeof grecaptcha !== 'undefined' && "
                        "!!grecaptcha.enterprise && "
                        "typeof grecaptcha.enterprise.execute === 'function'"
                    )
                    if ready:
                        break
                    await page.wait_for_timeout(1000)
                if not ready:
                    await page.evaluate(
                        """(key) => new Promise((resolve, reject) => {
                            const s = document.createElement('script');
                            s.src = 'https://www.google.com/recaptcha/enterprise.js?render=' + key;
                            s.onload = () => resolve(true);
                            s.onerror = () => reject(new Error('recaptcha script load failed'));
                            document.head.appendChild(s);
                        })""",
                        RECAPTCHA_SITE_KEY_ID,
                    )
                    await page.wait_for_timeout(2000)
                token = await page.evaluate(
                    """(key) => grecaptcha.enterprise.execute(key, {action: 'register'})""",
                    RECAPTCHA_SITE_KEY_ID,
                )
                if not token:
                    raise DisneyFlowError(
                        "grecaptcha.enterprise.execute returned an empty token"
                    )
                return token
            finally:
                await browser.close()

    def get_recaptcha_token(self) -> str:
        if self.recaptcha_token:
            return self.recaptcha_token
        provider = (self.recaptcha_provider or "anchor").lower()
        if provider == "anchor":
            # Pure requests: anchor -> reload through the same session/proxy.
            token = anchor_mint(
                self.session,
                action=RECAPTCHA_ACTION,
                origin=RECAPTCHA_ORIGIN,
                site_key=RECAPTCHA_SITE_KEY_ID,
            )
        elif provider == "playwright":
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                token = asyncio.run(self._recaptcha_async())
            else:
                # Running inside an existing event loop: run in a helper thread.
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                    token = ex.submit(asyncio.run, self._recaptcha_async()).result()
        else:
            raise DisneyFlowError(f"unknown recaptcha provider: {provider}")
        self.recaptcha_token = token
        return token

    # ------------------------------------------------------------------
    # 8. Register mutation
    # ------------------------------------------------------------------

    def build_register_input(self) -> dict:
        profile: Dict[str, Any] = {"region": self.region}
        if self.first_name:
            profile["firstName"] = self.first_name
        if self.last_name:
            profile["lastName"] = self.last_name
        if self.date_of_birth:
            profile["dateOfBirth"] = self.date_of_birth
        if self.gender:
            profile["gender"] = self.gender

        return {
            "profile": profile,
            "email": self.email,
            "password": self.password,
            "marketing": self.marketing,
            "legalAssertions": self.legal_assertions,
            "autogenerateUsername": True,
        }

    def register_account(self) -> dict:
        recaptcha_token = self.get_recaptcha_token()
        payload = self._graphql(
            Q_REGISTER,
            {"input": self.build_register_input()},
            prod_client_id=True,
            extra_headers={"g-recaptcha-token": recaptcha_token},
        )
        reg = (payload.get("data") or {}).get("register")
        if not reg:
            raise DisneyFlowError(
                "register returned no data: " + json.dumps(payload)[:800]
            )
        self.register_response = reg
        self.register_id_token = (
            (reg.get("tokens") or {}).get("idToken")
        )
        if not self.register_id_token:
            raise DisneyFlowError(
                "register response has no tokens.idToken: "
                + json.dumps(reg)[:800]
            )
        user = reg.get("user") or {}
        keys = user.get("keys") or {}
        identity = user.get("identity") or {}
        self.identity_id = keys.get("identityId") or identity.get("id")
        self.swid = keys.get("swid") or identity.get("swid")
        self.username = identity.get("username")
        return reg

    # ------------------------------------------------------------------
    # 9. Migrate OneID token -> SSO token
    # ------------------------------------------------------------------

    def migrate_token(self) -> dict:
        if not self.interaction_token or not self.register_id_token:
            raise DisneyFlowError(
                "migrate_token requires interaction_token and register idToken"
            )
        data = {
            "interaction_token": self.interaction_token,
            "id_token": self.register_id_token,
            "device_grant": self.device_grant or "",
        }
        headers = self._login_headers(
            form=True,
            referer=self.registration_referer(),
        )
        r = self.session.post(
            LOGIN_ORIGIN + "/migrate-token",
            data=data,
            headers=headers,
            timeout=self.timeout,
        )
        if r.status_code != 200:
            raise DisneyFlowError(
                f"migrate-token HTTP {r.status_code}: {r.text[:500]}"
            )
        payload = r.json()
        if not payload.get("id_token") or not payload.get("interaction_token"):
            raise DisneyFlowError(
                "migrate-token missing id_token/interaction_token: "
                + json.dumps(payload)[:500]
            )
        self.sso_id_token = payload["id_token"]
        self.rotated_interaction_token = payload["interaction_token"]
        return payload

    # ------------------------------------------------------------------
    # 10-12. Post-registration GraphQL calls
    # ------------------------------------------------------------------

    def get_authenticated_assignments(self) -> dict:
        variables = {
            "input": {
                "weaponXPartner": "disney",
                "experiments": {"teams": ["Identity SDK"]},
                "flags": {"featureIds": []},
                "targeting": [
                    {"name": "clientID", "value": {"T": CLIENT_ID}},
                    {"name": "region", "value": {"T": self.region}},
                    {"name": "deviceID", "value": {"T": self.device_id}},
                ],
            }
        }
        return self._graphql(
            Q_AUTH_ASSIGNMENTS, variables, prod_client_id=False
        )

    def check_access_policy(self) -> dict:
        payload = self._graphql(
            Q_CHECK_ACCESS_POLICY,
            {"input": {"clientId": CLIENT_ID}},
            prod_client_id=True,
        )
        policy = (payload.get("data") or {}).get("checkAccessPolicy") or {}
        decision = policy.get("decision")
        requirements = policy.get("requirements") or []
        if decision != "ALLOW":
            raise DisneyFlowError(
                f"checkAccessPolicy decision={decision!r}, "
                f"requirements={json.dumps(requirements)[:500]}"
            )
        if requirements:
            raise DisneyFlowError(
                "checkAccessPolicy requires additional steps: "
                + json.dumps(requirements)[:500]
                + " (e.g. EmailVerificationRequired needs an emailed OTP)"
            )
        return policy

    def update_marketing_and_legal(self) -> dict:
        payload = self._graphql(
            Q_UPDATE_MARKETING_LEGAL,
            {
                "input": {
                    "legalAssertions": self.legal_assertions,
                    "clientId": CLIENT_ID,
                    "marketing": self.marketing,
                }
            },
            prod_client_id=False,
            allow_graphql_errors=True,
        )
        accepted = (
            (payload.get("data") or {})
            .get("updateMarketingAndLegal", {})
            .get("accepted")
        )
        if not accepted:
            raise DisneyFlowError(
                "updateMarketingAndLegal not accepted: "
                + json.dumps(payload)[:600]
            )
        return payload

    # ------------------------------------------------------------------
    # 13. finish-authorize -> authorization code
    # ------------------------------------------------------------------

    def finish_authorize(self) -> str:
        if not self.sso_id_token or not self.rotated_interaction_token:
            raise DisneyFlowError(
                "finish_authorize requires sso_id_token and rotated interaction_token"
            )
        data = {
            "flow_data": json.dumps({"aC": 1, "fI": 0}, separators=(",", ":")),
            "sso_id_token": self.sso_id_token,
            "interaction_token": self.rotated_interaction_token,
        }
        headers = {
            "accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,"
                "image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8"
            ),
            "content-type": "application/x-www-form-urlencoded",
            "origin": LOGIN_ORIGIN,
            "referer": self.registration_referer(),
            "user-agent": self.user_agent,
            "cache-control": "max-age=0",
            "upgrade-insecure-requests": "1",
        }
        r = self.session.post(
            LOGIN_ORIGIN + "/finish-authorize",
            data=data,
            headers=headers,
            allow_redirects=False,
            timeout=self.timeout,
        )
        location = r.headers.get("location", "")
        if r.status_code not in (301, 302, 303, 307):
            raise DisneyFlowError(
                f"finish-authorize: expected 302, got HTTP {r.status_code}: "
                f"{r.text[:400]}"
            )
        if not location:
            raise DisneyFlowError("finish-authorize: 302 without Location")
        qs = parse_qs(urlparse(location).query)
        if "error" in qs:
            raise DisneyFlowError(
                "finish-authorize redirect error: "
                + json.dumps({k: v for k, v in qs.items()}, default=str)[:500]
            )
        codes = qs.get("code") or []
        if not codes:
            raise DisneyFlowError(
                f"finish-authorize Location has no code: {location[:300]}"
            )
        self.auth_code = codes[0]
        return self.auth_code

    # ------------------------------------------------------------------
    # 14. Token exchange
    # ------------------------------------------------------------------

    def _token_headers(self) -> dict:
        return {
            "accept": "application/json",
            "content-type": "application/x-www-form-urlencoded",
            "origin": "https://www.disneyplus.com",
            "referer": "https://www.disneyplus.com/",
            "user-agent": self.user_agent,
            "x-bamsdk-version": BAMSDK_VERSION,
        }

    def exchange_code(self) -> dict:
        if not self.auth_code or not self.pkce_verifier:
            raise DisneyFlowError("exchange_code requires auth code and PKCE verifier")
        data = {
            "grant_type": "authorization_code",
            "redirect_uri": REDIRECT_URI,
            "code": self.auth_code,
            "code_verifier": self.pkce_verifier,
            "client_id": CLIENT_ID,
        }
        r = self.session.post(
            LOGIN_ORIGIN + "/token",
            data=data,
            headers=self._token_headers(),
            timeout=self.timeout,
        )
        if r.status_code != 200:
            raise DisneyFlowError(
                f"token exchange HTTP {r.status_code}: {r.text[:500]}"
            )
        payload = r.json()
        if not payload.get("access_token"):
            raise DisneyFlowError(
                "token exchange returned no access_token: "
                + json.dumps(payload)[:500]
            )
        self.tokens = payload
        return payload

    def refresh_tokens(self, refresh_token: str) -> dict:
        data = {
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": refresh_token,
        }
        r = self.session.post(
            LOGIN_ORIGIN + "/token",
            data=data,
            headers=self._token_headers(),
            timeout=self.timeout,
        )
        if r.status_code != 200:
            raise DisneyFlowError(
                f"token refresh HTTP {r.status_code}: {r.text[:500]}"
            )
        payload = r.json()
        self.tokens = payload
        return payload

    # ------------------------------------------------------------------
    # 15. Disney+ edge activeSession (optional confirmation)
    # ------------------------------------------------------------------

    def active_session(self, access_token: str) -> dict:
        headers = {
            "accept": "application/json",
            "content-type": "application/json",
            "origin": "https://www.disneyplus.com",
            "referer": "https://www.disneyplus.com/",
            "authorization": f"Bearer {access_token}",
            "x-application-version": "1.1.2",
            "x-bamsdk-client-id": BAMSDK_CLIENT_ID,
            "x-bamsdk-platform": "javascript/linux/chrome",
            "x-bamsdk-platform-id": "browser",
            "x-bamsdk-version": BAMSDK_VERSION,
            "x-dss-edge-accept": "vnd.dss.edge+json; version=2",
            "x-request-id": str(uuid.uuid4()),
            "x-request-yp-id": "624b805dafc5c73635b1a216",
            "user-agent": self.user_agent,
            "accept-language": "en-US,en;q=0.8",
        }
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
        if r.status_code != 200:
            raise DisneyFlowError(
                f"activeSession HTTP {r.status_code}: {r.text[:500]}"
            )
        return r.json()

    # ------------------------------------------------------------------
    # Orchestration
    # ------------------------------------------------------------------

    def run(self, *, dry_run: bool = False) -> dict:
        result: Dict[str, Any] = {
            "email": self.email,
            "region": self.region,
            "ui_locales": self.ui_locales,
        }

        if not self.device_grant:
            self.register_device()
            result["device_registered"] = True
        else:
            result["device_registered"] = False
        result["device_id"] = self.device_id

        self.start_authorize()
        result["interaction_base"] = self.interaction_base
        result["has_interaction_token"] = bool(self.interaction_token)

        self.get_unauthenticated_assignments()
        flow = self.check_user_flow()
        result["user_flow"] = flow

        if dry_run:
            result["dry_run"] = True
            return result

        self.register_account()
        result.update(
            {
                "identity_id": self.identity_id,
                "swid": self.swid,
                "username": self.username,
            }
        )

        migrated = self.migrate_token()
        result["sso_token_expires_in"] = migrated.get("expires_in")

        self.get_authenticated_assignments()
        self.check_access_policy()
        self.update_marketing_and_legal()

        self.finish_authorize()
        tokens = self.exchange_code()

        session_info = tokens.get("session") or {}
        result.update(
            {
                "access_token": tokens.get("access_token"),
                "refresh_token": tokens.get("refresh_token"),
                "id_token": tokens.get("id_token"),
                "token_type": tokens.get("token_type"),
                "expires_in": tokens.get("expires_in"),
                "refresh_expires_in": tokens.get("refresh_expires_in"),
                "access_token_type": tokens.get("access_token_type"),
                "session_id": tokens.get("session_id"),
                "account_id": (session_info.get("account") or {}).get("id"),
                "session": session_info,
            }
        )

        # Optional: confirm the session at the Disney+ edge.  Non-fatal if the
        # egress location changed between steps.
        try:
            active = self.active_session(tokens["access_token"])
            result["active_session"] = active.get("data", {}).get("activeSession")
        except Exception as e:  # noqa: BLE001
            result["active_session_error"] = str(e)[:400]

        return result


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _parse_marketing(spec: Optional[str]) -> Optional[list]:
    if not spec:
        return None
    try:
        val = json.loads(spec)
    except json.JSONDecodeError as e:
        raise SystemExit(f"--marketing must be JSON array: {e}")
    if not isinstance(val, list):
        raise SystemExit("--marketing must be a JSON array")
    return val


def _load_accounts(path: str, default_password: Optional[str]) -> list:
    """Read email[,password] per line (comma / tab / semicolon separated)."""
    accounts = []
    with open(path, newline="", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "\t" in line:
                parts = line.split("\t", 1)
            elif ";" in line and "," not in line:
                parts = line.split(";", 1)
            else:
                row = next(csv.reader([line]))
                parts = [row[0], row[1]] if len(row) > 1 else [row[0]]
            email = parts[0].strip()
            password = (
                parts[1].strip()
                if len(parts) > 1 and parts[1].strip()
                else (default_password or "")
            )
            if not email or not password:
                raise SystemExit(f"{path}:{lineno}: missing email or password")
            accounts.append((email, password))
    if not accounts:
        raise SystemExit(f"{path}: no accounts found")
    return accounts


def _load_proxies(path: str) -> list:
    out = []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out


def _sticky_proxy(proxy: Optional[str], index: int) -> Optional[str]:
    """Append a unique DataImpulse __sessid so one account uses one exit IP."""
    if not proxy or "dataimpulse" not in proxy or "sessid" in proxy:
        return proxy
    sep = proxy.find("://")
    scheme = proxy[: sep + 3] if sep >= 0 else ""
    rest = proxy[sep + 3 :] if sep >= 0 else proxy
    userinfo, at, host = rest.partition("@")
    if not at:
        return proxy
    sess = f"__sessid-{index:04x}{secrets.token_hex(2)}"
    if ":" in userinfo:
        user, pw = userinfo.split(":", 1)
        userinfo = f"{user}{sess}:{pw}"
    else:
        userinfo = f"{userinfo}{sess}"
    return f"{scheme}{userinfo}@{host}"


def _write_json_atomic(path: str, obj) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


CSV_COLUMNS = [
    "email",
    "status",
    "identity_id",
    "username",
    "account_id",
    "swid",
    "access_token",
    "refresh_token",
    "id_token",
    "expires_in",
    "error",
    "proxy_used",
]


def _write_csv(path: str, rows: list) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in CSV_COLUMNS})
    os.replace(tmp, path)


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Disney+ OneID registration flow reconstructed from disneyregis.har"
    )
    ap.add_argument("--email", default=None)
    ap.add_argument("--password", default=None)
    ap.add_argument(
        "--emails-file",
        default=None,
        help="batch mode: file with email[,password] per line (uses --password if omitted)",
    )
    ap.add_argument(
        "--proxies-file",
        default=None,
        help="batch mode: proxy list, rotated per account (overrides --proxy)",
    )
    ap.add_argument("--out-csv", default=None, help="also write a summary CSV")
    ap.add_argument("--delay", type=float, default=0.0, help="seconds between batch accounts")
    ap.add_argument("--region", default=REGION)
    ap.add_argument("--ui-locales", default=UI_LOCALES)
    ap.add_argument("--language-preference", default=LANGUAGE_PREFERENCE)
    ap.add_argument("--return-to", default=RETURN_TO)
    ap.add_argument("--first-name", default="")
    ap.add_argument("--last-name", default="")
    ap.add_argument("--date-of-birth", default="", help="YYYY-MM-DD (optional; HAR ID flow sent none)")
    ap.add_argument("--gender", default="", help="optional profile gender code")
    ap.add_argument(
        "--marketing",
        default=None,
        help="JSON array for input.marketing (default: HAR value, subscribed=false)",
    )
    ap.add_argument(
        "--legal-assertions",
        default=None,
        help="comma-separated legal assertions (default: %s)" % DEFAULT_LEGAL_ASSERTIONS[0],
    )
    ap.add_argument(
        "--recaptcha-token",
        default=None,
        help="fresh g-recaptcha-token for action=register (skips minting; single account only)",
    )
    ap.add_argument(
        "--recaptcha-provider",
        choices=["anchor", "playwright"],
        default="anchor",
        help="token mint method: anchor (pure requests, default) or playwright (optional browser)",
    )
    ap.add_argument("--no-headless", action="store_true", help="run playwright recaptcha browser headed")
    ap.add_argument("--proxy", default=None, help="http://user:pass@host:port")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--out", default="tokens.json")
    ap.add_argument("--device-id", default=None, help="reuse an existing device id")
    ap.add_argument("--device-grant", default=None, help="reuse an existing device grant JWT")
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="stop after checkUserFlow (uses no reCAPTCHA / creates no account)",
    )
    args = ap.parse_args(argv)

    batch = bool(args.emails_file)
    if not batch and not args.email:
        ap.error("--email or --emails-file is required")
    if not batch and not args.password:
        ap.error("--password is required with --email")
    if batch and args.recaptcha_token:
        ap.error("--recaptcha-token cannot be reused across batch accounts; omit it")

    marketing = _parse_marketing(args.marketing)
    legal = (
        [x.strip() for x in args.legal_assertions.split(",") if x.strip()]
        if args.legal_assertions
        else None
    )

    common = dict(
        region=args.region,
        ui_locales=args.ui_locales,
        language_preference=args.language_preference,
        return_to=args.return_to,
        first_name=args.first_name,
        last_name=args.last_name,
        date_of_birth=args.date_of_birth,
        gender=args.gender,
        marketing=marketing,
        legal_assertions=legal,
        recaptcha_provider=args.recaptcha_provider,
        recaptcha_headless=not args.no_headless,
        timeout=args.timeout,
        device_id=args.device_id,
        device_grant=args.device_grant,
    )

    if not batch:
        reg = DisneyRegistrar(
            email=args.email,
            password=args.password,
            recaptcha_token=args.recaptcha_token,
            proxy=args.proxy,
            **common,
        )
        try:
            result = reg.run(dry_run=args.dry_run)
        except DisneyFlowError as e:
            print(f"[x] {e}", file=sys.stderr)
            return 2
        result["status"] = "dry_run" if args.dry_run else "ok"
        result["proxy_used"] = args.proxy
        _write_json_atomic(args.out, result)
        if args.out_csv:
            _write_csv(args.out_csv, [result])
        print(
            json.dumps(
                {k: v for k, v in result.items() if k != "session"},
                indent=2,
                ensure_ascii=False,
            )
        )
        print(f"[+] saved -> {args.out}")
        return 0

    accounts = _load_accounts(args.emails_file, args.password)
    proxies = (
        _load_proxies(args.proxies_file)
        if args.proxies_file
        else ([args.proxy] if args.proxy else [])
    )
    out_csv = args.out_csv or (os.path.splitext(args.out)[0] + ".csv")
    results = []

    for idx, (email, password) in enumerate(accounts, 1):
        base_proxy = proxies[(idx - 1) % len(proxies)] if proxies else None
        proxy = _sticky_proxy(base_proxy, idx)
        print(
            f"[{idx}/{len(accounts)}] {email} proxy={proxy.split('@')[-1] if proxy else 'direct'}",
            file=sys.stderr,
        )
        reg = DisneyRegistrar(
            email=email,
            password=password,
            recaptcha_token=None,
            proxy=proxy,
            **common,
        )
        try:
            res = reg.run(dry_run=args.dry_run)
            res["status"] = "dry_run" if args.dry_run else "ok"
        except Exception as e:  # noqa: BLE001 - keep batch going per account
            res = {
                "email": email,
                "region": args.region,
                "status": "error",
                "error": str(e)[:1000],
            }
        res["proxy_used"] = proxy
        results.append(res)
        _write_json_atomic(args.out, results)
        _write_csv(out_csv, results)
        print(
            f"    -> {res['status']}"
            + (f" ({res.get('error', '')[:160]})" if res["status"] == "error" else ""),
            file=sys.stderr,
        )
        if args.delay and idx < len(accounts):
            time.sleep(args.delay)

    summary = [
        {k: v for k, v in r.items() if k not in ("session", "access_token", "refresh_token", "id_token")}
        for r in results
    ]
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"[+] saved -> {args.out} ; {out_csv}")
    return 0 if all(r["status"] != "error" for r in results) else 2


if __name__ == "__main__":
    raise SystemExit(main())
