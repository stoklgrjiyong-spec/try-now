#!/usr/bin/env python3
"""Offline decoder for the Netflix CLCS / ALE crypto artifacts in the HAR.

What it does
============
report   Parse every encrypted artifact in the HAR and decode the layers that
         are plaintext: JWE/JOSE headers, ALE key-provision metadata, RSA
         public keys (SPKI), wrapped-key sizes, card PAYLOAD/EDATA/AID/KID,
         serverState protobuf envelopes, cookie blobs.
decrypt  Decrypt ALE-encrypted fields (`encryptedStringValue`) once you supply
         the session key material:
           --private-key PEM   RSA private key that matches the pubkey sent in
                               AleProvision, to RSA-OAEP-SHA256 unwrap
                               `wrappedkey` -> 16-byte AES key
           --ale-key B64HEX    the 16-byte ALE key directly (base64url / hex)
         Also supports `--try-token` to attempt A128GCMKW token decryption.
selftest Round-trip test of the JWE + RSA-OAEP code with a synthetic key.

Crypto scheme recovered from the captured JS bundles:
  * ALE (CLCS) provisioning (AleProvision):
      browser: crypto.subtle.generateKey({name:"RSA-OAEP", modulusLength:2048,
               hash:"SHA-256"}, extractable=false, ["encrypt","decrypt"])
      request : keyProvisionReq.keyx = {scheme:"RSA-OAEP-256", data:{pubkey: SPKI b64url}}
      response: {wrappedkey: b64url(RSA-OAEP-256(aesKey)), kid, token, ttl, rw}
      session : aesKey (16B) + kid  -> JWE_A128GCM(key=aesKey, kid=kid)
      field   : compact JWE  b64url(header) + ".." + b64url(iv) + "." +
                b64url(ciphertext) + "." + b64url(tag)
                header = {"alg":"dir","enc":"A128GCM","kid":<kid>}
                AAD    = ASCII bytes of b64url(header)
      token   : sent on later requests as `x-netflix.context.ale.token`
                header = {"alg":"A128GCMKW","enc":"A128GCM","kid":...,"ver":1,
                          "skid":<provision kid>,"ckid":...,"iv":...,"tag":...}
  * Card (legacy payment form, encryptedCard):
      {"VERSION":1,"PAYLOAD": b64({EDATA, AID, KID})}
      EDATA = base64(RSA-OAEP-SHA1(cardJson, server modulus/exponent))
      AID=2, KID=<key id>  -> only Netflix's payment service can decrypt.
  * serverState / serverScreenUpdate: 0x06 + protobuf envelope
      field 1 varint (counter/id), field 2 bytes (opaque AES record),
      field 3 varint (6), field 4 bytes (nested: field 1 = 12 random bytes).
  * NetflixId cookie: v=3&ct=<base64url(0x06 + protobuf envelope)>
  * SecureNetflixId:  v=3&mac=<44-char b64 '.'>&dt=<ms>

Verdict (HAR-only material):
  The ALE RSA private key is generated in the browser with extractable=false and
  never leaves JS memory, so `wrappedkey` cannot be unwrapped from the HAR.
  The token is a server-issued JWE (A128GCMKW) and the card is encrypted to
  Netflix's payment RSA public key. None of these ciphertexts are decryptable
  offline from the HAR alone; a runtime key capture is required.

Usage:
  python3 netflix_decode.py HAR report
  python3 netflix_decode.py HAR decrypt --capture ale-capture.json
  python3 netflix_decode.py HAR decrypt --private-key key.pem
  python3 netflix_decode.py HAR decrypt --ale-key <b64url|hex>
  python3 netflix_decode.py HAR decrypt --private-key key.pem --try-token
  python3 netflix_decode.py selftest
"""

import json
import base64
import hashlib
import argparse
import sys

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False


# ---------------------------------------------------------------- encoding ----

def b64u_dec(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def b64_dec(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# -------------------------------------------------------------------- jwe -----

def parse_jwe(s):
    """Return dict if s is a 5-part compact JWE with JSON header, else None."""
    if not isinstance(s, str) or s.count(".") != 4:
        return None
    parts = s.split(".")
    try:
        header = json.loads(b64u_dec(parts[0]))
    except Exception:
        return None
    if not isinstance(header, dict) or "alg" not in header or "enc" not in header:
        return None
    out = {
        "header_b64": parts[0],
        "header": header,
        "iv": b64u_dec(parts[2]) if parts[2] else b"",
        "ciphertext": b64u_dec(parts[3]) if parts[3] else b"",
        "tag": b64u_dec(parts[4]) if parts[4] else b"",
        "enc_key": parts[1],
    }
    return out


def decrypt_jwe_dir(jwe, key_bytes):
    """Decrypt a `dir` + A128GCM JWE. Returns plaintext bytes. Needs cryptography."""
    if not HAVE_CRYPTO:
        raise RuntimeError("cryptography not installed")
    h = jwe["header"]
    if h.get("alg") != "dir":
        raise ValueError(f"unsupported alg for dir decrypt: {h.get('alg')}")
    if h.get("enc") != "A128GCM":
        raise ValueError(f"unsupported enc: {h.get('enc')}")
    if len(key_bytes) != 16:
        raise ValueError(f"A128GCM needs a 16-byte key, got {len(key_bytes)}")
    aad = jwe["header_b64"].encode("ascii")
    aes = AESGCM(key_bytes)
    return aes.decrypt(jwe["iv"], jwe["ciphertext"] + jwe["tag"], aad)


def decrypt_jwe_gcmkw(jwe, kek_bytes):
    """A128GCMKW JWE: unwrap CEK with header iv/tag, then decrypt content."""
    if not HAVE_CRYPTO:
        raise RuntimeError("cryptography not installed")
    h = jwe["header"]
    if h.get("alg") != "A128GCMKW":
        raise ValueError(f"unsupported alg: {h.get('alg')}")
    aad = jwe["header_b64"].encode("ascii")
    kw_iv = b64u_dec(h["iv"])
    kw_tag = b64u_dec(h["tag"])
    wrapped = b64u_dec(jwe["enc_key"])
    # RFC 7518 §4.7.1.1: key-wrap AAD is the empty octet string
    cek = AESGCM(kek_bytes).decrypt(kw_iv, wrapped + kw_tag, b"")
    if h.get("enc") != "A128GCM":
        raise ValueError(f"unsupported content enc: {h.get('enc')}")
    return AESGCM(cek).decrypt(jwe["iv"], jwe["ciphertext"] + jwe["tag"], aad)


def unwrap_wrappedkey(wrappedkey_b64u, private_key_pem):
    """RSA-OAEP-SHA256 decrypt of ALE wrappedkey -> 16 bytes."""
    if not HAVE_CRYPTO:
        raise RuntimeError("cryptography not installed")
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    ct = b64u_dec(wrappedkey_b64u)
    return priv.decrypt(
        ct,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None),
    )


# ------------------------------------------------------------------ protobuf --

def pb_varint(b, i):
    r = 0
    s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            return r, i


def pb_fields(b, start=0):
    i = start
    out = []
    while i < len(b):
        tag, i = pb_varint(b, i)
        f, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = pb_varint(b, i)
            out.append({"field": f, "wire": "varint", "value": v})
        elif wt == 2:
            ln, i = pb_varint(b, i)
            v = b[i:i + ln]
            i += ln
            out.append({"field": f, "wire": "bytes", "len": ln, "value": v})
        elif wt == 1:
            v = b[i:i + 8]
            i += 8
            out.append({"field": f, "wire": "64bit", "value": v})
        elif wt == 5:
            v = b[i:i + 4]
            i += 4
            out.append({"field": f, "wire": "32bit", "value": v})
        else:
            out.append({"field": f, "wire": f"wt{wt}", "value": b[i:i + 16].hex()})
            break
    return out


def parse_state_blob(raw):
    """serverState-ish blob: 0x06 prefix + protobuf."""
    out = {"total_len": len(raw), "prefix": raw[0] if raw else None, "fields": []}
    if not raw or raw[0] != 0x06:
        out["prefix"] = None
        return out
    for f in pb_fields(raw, 1):
        item = {"field": f["field"], "wire": f["wire"]}
        if f["wire"] == "varint":
            item["value"] = f["value"]
        elif f["wire"] == "bytes":
            v = f["value"]
            item["len"] = len(v)
            item["sha256"] = hashlib.sha256(v).hexdigest()[:16]
            item["head_hex"] = v[:12].hex()
            # try nested protobuf (field 4: 0a 0c <12B>)
            try:
                nested = pb_fields(v)
                if nested and all(n["field"] <= 8 and n["wire"] in ("varint", "bytes") for n in nested):
                    item["nested"] = [
                        {"field": n["field"],
                         "value": (n["value"] if n["wire"] == "varint" else n["value"].hex())}
                        for n in nested
                    ]
            except Exception:
                pass
        out["fields"].append(item)
    return out


# --------------------------------------------------------------- har scan ----

def load_log(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)["log"]


def iter_strings(obj, path=""):
    """Yield (json_path, str) for every string inside a JSON structure."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from iter_strings(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_strings(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj


def entry_req_json(e):
    try:
        return json.loads(e["request"]["postData"]["text"])
    except Exception:
        return None


def entry_resp_json(e):
    try:
        return json.loads(e["response"]["content"].get("text") or "")
    except Exception:
        return None


def collect_har_facts(log):
    entries = log.get("entries", [])
    facts = {
        "provisions": [],
        "jwe_fields": [],
        "tokens": [],
        "cards": [],
        "states": [],
        "cookies": [],
        "ale_headers": [],
    }

    for i, e in enumerate(entries):
        req_j = entry_req_json(e)
        resp_j = entry_resp_json(e)
        op = req_j.get("operationName") if isinstance(req_j, dict) else None

        # provisions
        if op in ("AleProvision", "AleProvisionMopEncryption"):
            pubkey_b64 = None
            if op == "AleProvision":
                pk = ((req_j.get("variables") or {}).get("keyProvisionReq") or {})
                pubkey_b64 = (((pk.get("keyx") or {}).get("data") or {}).get("pubkey"))
                resp_obj = ((resp_j or {}).get("data") or {}).get("keyProvision") if resp_j else None
            else:
                req_str = ((req_j.get("variables") or {}).get("input") or {}).get("request")
                try:
                    inner = json.loads(req_str or "{}")
                    pubkey_b64 = (((inner.get("keyx") or {}).get("data") or {}).get("pubkey"))
                except Exception:
                    pass
                resp_obj = ((resp_j or {}).get("data") or {}).get("growthProvisionMopEncryption") if resp_j else None
                if isinstance(resp_obj, dict) and isinstance(resp_obj.get("response"), str):
                    try:
                        resp_obj = json.loads(resp_obj["response"])
                    except Exception:
                        pass

            prov = {"idx": i, "op": op, "pubkey_b64": pubkey_b64, "pubkey_bits": None,
                    "pubkey_sha256": None, "pubkey_fingerprint": None,
                    "kid": None, "scheme": None, "wrappedkey": None,
                    "wrappedkey_bytes": None, "token": None, "token_header": None,
                    "ttl": None, "rw": None}
            if pubkey_b64:
                der = b64u_dec(pubkey_b64)
                prov["pubkey_sha256"] = hashlib.sha256(der).hexdigest()
                if HAVE_CRYPTO:
                    try:
                        k = serialization.load_der_public_key(der)
                        nums = k.public_numbers()
                        prov["pubkey_bits"] = nums.n.bit_length()
                        prov["pubkey_sha256_1"] = hashlib.sha256(
                            b64u_dec(pubkey_b64) if b64u_dec(pubkey_b64)[:1] == b"\x30" else b64u_enc(der).encode()
                        ).hexdigest()
                        prov["pubkey_fingerprint"] = hashlib.sha256(
                            k.public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
                        ).hexdigest()
                    except Exception:
                        pass
            if isinstance(resp_obj, dict):
                keyx = resp_obj.get("keyx") or {}
                data = keyx.get("data") or {}
                prov["kid"] = resp_obj.get("kid") or keyx.get("kid")
                prov["scheme"] = resp_obj.get("scheme")
                prov["wrappedkey"] = data.get("wrappedkey")
                if prov["wrappedkey"]:
                    prov["wrappedkey_bytes"] = len(b64u_dec(prov["wrappedkey"]))
                prov["token"] = resp_obj.get("token")
                prov["ttl"] = resp_obj.get("ttl")
                prov["rw"] = resp_obj.get("rw")
                if prov["token"]:
                    j = parse_jwe(prov["token"])
                    prov["token_header"] = j["header"] if j else None
            facts["provisions"].append(prov)

        # header ale tokens
        for h in e["request"].get("headers", []):
            if h.get("name", "").lower() == "x-netflix.context.ale.token":
                j = parse_jwe(h.get("value", ""))
                facts["ale_headers"].append({
                    "idx": i, "header": j["header"] if j else None,
                    "len": len(h.get("value", "")),
                })

        # request bodies: JWE fields + encryptedCard
        if isinstance(req_j, dict):
            vars_ = req_j.get("variables") or {}
            for p, s in iter_strings(vars_, "variables"):
                j = parse_jwe(s)
                if j and j["header"].get("alg") == "dir":
                    facts["jwe_fields"].append({
                        "idx": i, "op": op, "path": p,
                        "kid": j["header"].get("kid"),
                        "enc": j["header"].get("enc"),
                        "iv_len": len(j["iv"]),
                        "ct_len": len(j["ciphertext"]),
                        "tag_len": len(j["tag"]),
                        "value": s,
                    })
                # encryptedCard payload
                if p.endswith(".encryptedCard.stringValue") or p.endswith("encryptedCard"):
                    try:
                        card = json.loads(s)
                        payload = b64_dec(card.get("PAYLOAD", ""))
                        inner = json.loads(payload.decode())
                        edata = b64_dec(inner.get("EDATA", ""))
                        facts["cards"].append({
                            "idx": i, "version": card.get("VERSION"),
                            "AID": inner.get("AID"), "KID": inner.get("KID"),
                            "edata_bytes": len(edata),
                            "edata_sha256": hashlib.sha256(edata).hexdigest()[:16],
                        })
                    except Exception:
                        pass
            # server state blobs
            for key, val in vars_.items():
                if key in ("serverState", "serverScreenUpdate") and isinstance(val, str):
                    try:
                        raw = b64_dec(val)
                        facts["states"].append({"idx": i, "op": op, "var": key, "raw_len": len(raw),
                                                "sha256": hashlib.sha256(raw).hexdigest()[:16],
                                                **parse_state_blob(raw)})
                    except Exception:
                        pass
                if key == "serverStates" and isinstance(val, list):
                    for k, sv in enumerate(val):
                        try:
                            raw = b64_dec(sv)
                            facts["states"].append({"idx": i, "op": op, "var": f"serverStates[{k}]",
                                                    "raw_len": len(raw),
                                                    "sha256": hashlib.sha256(raw).hexdigest()[:16],
                                                    **parse_state_blob(raw)})
                        except Exception:
                            pass
                if key == "inputFields" and isinstance(val, list):
                    for f in val:
                        if f.get("name") == "encryptedCard":
                            s = ((f.get("value") or {}).get("stringValue") or "")
                            if s and not any(c["idx"] == i for c in facts["cards"]):
                                try:
                                    card = json.loads(s)
                                    payload = b64_dec(card.get("PAYLOAD", ""))
                                    inner = json.loads(payload.decode())
                                    edata = b64_dec(inner.get("EDATA", ""))
                                    facts["cards"].append({
                                        "idx": i, "version": card.get("VERSION"),
                                        "AID": inner.get("AID"), "KID": inner.get("KID"),
                                        "edata_bytes": len(edata),
                                        "edata_sha256": hashlib.sha256(edata).hexdigest()[:16],
                                    })
                                except Exception:
                                    pass

        # response bodies: ALE tokens (A128GCMKW)
        if isinstance(resp_j, dict):
            for p, s in iter_strings(resp_j, "response"):
                j = parse_jwe(s)
                if j and j["header"].get("alg") == "A128GCMKW":
                    facts["tokens"].append({
                        "idx": i, "op": op, "path": p,
                        "header": j["header"], "len": len(s),
                    })

        # cookies (request jar)
        if i == 0 or not facts["cookies"]:
            for c in e["request"].get("cookies", []):
                name = c.get("name")
                val = c.get("value") or ""
                info = {"idx": i, "name": name, "len": len(val), "decoded": None}
                if name == "NetflixId" and "ct=" in val:
                    ct = val.split("ct=", 1)[1].split("&", 1)[0]
                    try:
                        raw = b64u_dec(ct)
                        info["decoded"] = parse_state_blob(raw)
                    except Exception:
                        pass
                elif name == "netflix-mfa-nonce":
                    try:
                        info["decoded"] = parse_state_blob(b64u_dec(val))
                    except Exception:
                        pass
                elif name == "SecureNetflixId":
                    info["fields"] = val
                facts["cookies"].append(info)

    # dedup cookies (keep first entry data)
    return facts


# ---------------------------------------------------------------- commands ----

def cmd_report(log, args):
    facts = collect_har_facts(log)
    print("=" * 72)
    print("ALE / CLCS key provisioning")
    print("=" * 72)
    for p in facts["provisions"]:
        print(f"\n#{p['idx']} {p['op']}")
        print(f"  request pubkey : SPKI {p['pubkey_bits']} bits, sha256={p['pubkey_sha256'][:16]}..."
              if p["pubkey_bits"] else f"  request pubkey : sha256={p['pubkey_sha256']}")
        print(f"  response kid   : {p['kid']}  scheme={p['scheme']}")
        print(f"  wrappedkey     : {p['wrappedkey_bytes']} bytes (base64url)")
        print(f"  ttl/rw         : {p['ttl']} / {p['rw']}")
        if p["token_header"]:
            print(f"  token header   : {json.dumps(p['token_header'])}")
        else:
            print("  token          : (none)")
    print("\n  key binding map:")
    for p in facts["provisions"]:
        users = [f for f in facts["jwe_fields"] if f["kid"] == p["kid"]]
        hdr_users = [h for h in facts["ale_headers"]
                     if h["header"] and p["token"] and h["idx"] > p["idx"]]
        print(f"    kid={p['kid']} (#{p['idx']}) -> encrypted fields: "
              f"{[(u['idx'], u['path'].split('.')[-1]) for u in users] or 'none'}; "
              f"ale.token headers after: {[h['idx'] for h in hdr_users][:6]}")

    print("\n" + "=" * 72)
    print("JWE encrypted request fields (alg=dir, enc=A128GCM)")
    print("=" * 72)
    for f in facts["jwe_fields"]:
        print(f"  #{f['idx']} {f['op']} {f['path']}  kid={f['kid']} "
              f"iv={f['iv_len']}B ct={f['ct_len']}B tag={f['tag_len']}B")

    print("\n" + "=" * 72)
    print("ALE tokens (alg=A128GCMKW, enc=A128GCM)")
    print("=" * 72)
    for t in facts["tokens"]:
        h = t["header"]
        print(f"  #{t['idx']} {t['op']} kid={h.get('kid')} skid={h.get('skid')} "
              f"ckid={h.get('ckid')} ver={h.get('ver')} kw_iv={len(b64u_dec(h.get('iv','')))}B "
              f"kw_tag={len(b64u_dec(h.get('tag','')))}B")

    print("\n" + "=" * 72)
    print("encryptedCard (legacy payment RSA-OAEP-SHA1 to Netflix public key)")
    print("=" * 72)
    for c in facts["cards"]:
        print(f"  #{c['idx']} VERSION={c['version']} AID={c['AID']} KID={c['KID']} "
              f"EDATA={c['edata_bytes']}B sha256={c['edata_sha256']}")

    print("\n" + "=" * 72)
    print("serverState / serverScreenUpdate envelopes (0x06 + protobuf)")
    print("=" * 72)
    for s in facts["states"]:
        flds = []
        for f in s["fields"]:
            if f["wire"] == "varint":
                flds.append(f"f{f['field']}={f['value']}")
            else:
                extra = ""
                if f.get("nested"):
                    extra = " nested=" + ",".join(f"f{n['field']}:{n['value']}" for n in f["nested"])
                flds.append(f"f{f['field']}={f['len']}B{extra}")
        print(f"  #{s['idx']} {s['var']:16} {s['raw_len']:3}B : " + " | ".join(flds))

    print("\n" + "=" * 72)
    print("Cookies")
    print("=" * 72)
    for c in facts["cookies"]:
        if c["name"] == "NetflixId" and c.get("decoded"):
            d = c["decoded"]
            flds = []
            for f in d.get("fields", []):
                if f["wire"] == "varint":
                    flds.append(f"f{f['field']}={f['value']}")
                else:
                    flds.append(f"f{f['field']}={f['len']}B")
            print(f"  NetflixId.ct ({c['len']} chars): 0x06+pb " + " | ".join(flds))
        elif c["name"] == "netflix-mfa-nonce" and c.get("decoded"):
            d = c["decoded"]
            flds = [f"f{f['field']}={f['value'] if f['wire']=='varint' else str(f['len'])+'B'}"
                    for f in d.get("fields", [])]
            print(f"  netflix-mfa-nonce ({c['len']} chars): 0x06+pb " + " | ".join(flds))
        elif c["name"] == "SecureNetflixId":
            print(f"  SecureNetflixId: {c.get('fields')}")
        else:
            print(f"  {c['name']}: {c['len']} chars")

    print("\n" + "=" * 72)
    print("VERDICT")
    print("=" * 72)
    print("""  Decryptable from HAR alone : NONE.
  Why:
    - ALE wrappedkey is RSA-OAEP-SHA256 to the browser's ephemeral RSA-2048
      key. The JS generates it with extractable=false
      (crypto.subtle.generateKey(..., false, ["encrypt","decrypt"])) and keeps
      it in JS memory; no private key material appears in the HAR.
    - The A128GCMKW token is a server-issued JWE session; the CEK wrap needs
      the session key / server key.
    - encryptedCard EDATA is RSA-OAEP (SHA-1) to Netflix's payment RSA public
      key (AID=2, KID); only Netflix can decrypt it.
    - serverState/serverScreenUpdate field 2 is an opaque server-side AES
      record inside a protobuf envelope (only 0x06 prefix, counters, 12-byte
      nonce wrapper and lengths are readable).

  To decrypt ALE fields you need one of:
    * the 16-byte ALE session key (capture at runtime: hook
      crypto.subtle or AleSession.encryptString / AleKeyxRsaOaep.processKeyxResponse
      in the page before the signup flow), or
    * the ephemeral RSA private key (hook crypto.subtle.generateKey to force
      extractable=true, or hook the KeyPair object), then:
        python3 netflix_decode.py HAR decrypt --private-key key.pem
        python3 netflix_decode.py HAR decrypt --ale-key <base64url-16B>""")
    return 0


def gather_jwe_fields(log):
    facts = collect_har_facts(log)
    return facts


def _fix_pem_padding(pem):
    """Older hook builds stripped base64 '=' padding from the PKCS#8 PEM.
    Re-pad it if the strict PEM loader rejects it."""
    lines = [ln.strip() for ln in pem.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or not lines[0].startswith("-----BEGIN") or not lines[-1].startswith("-----END"):
        return pem
    body = "".join(lines[1:-1]).replace(" ", "")
    if "=" not in body and len(body) % 4:
        body += "=" * (-len(body) % 4)
        wrapped = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        return f"{lines[0]}\n{wrapped}\n{lines[-1]}\n"
    return pem


def capture_keys(capture_path, facts):
    """Load key material from a hook capture (ale-capture.json) -> {kid: key}."""
    if not HAVE_CRYPTO:
        raise RuntimeError("cryptography not installed")
    cap = json.loads(open(capture_path, encoding="utf-8").read())
    out = {}
    provs = facts["provisions"]

    # 1) direct session keys captured at crypto.subtle.decrypt(RSA-OAEP)
    for rd in cap.get("rsa_decrypts", []):
        try:
            key = bytes.fromhex(rd["key_hex"])
        except Exception:
            continue
        kids = []
        wrapped_b64u = rd.get("wrappedkey_b64u")
        if wrapped_b64u:
            for p in provs:
                if p.get("wrappedkey") == wrapped_b64u:
                    kids.append(p["kid"])
            if not kids:
                wb = b64u_dec(wrapped_b64u)
                for p in provs:
                    if p.get("wrappedkey") and b64u_dec(p["wrappedkey"]) == wb:
                        kids.append(p["kid"])
        if kids:
            for kid in kids:
                out[kid] = key
            print(f"  capture rsa_decrypt: key={len(key)}B ({key.hex()[:16]}...) -> kid={kids}")
        else:
            for p in provs:
                out.setdefault(p["kid"], key)
            print(f"  capture rsa_decrypt: key={len(key)}B ({key.hex()[:16]}...) -> unmatched wrappedkey, "
                  f"applied to all kids")

    # 2) private keys captured from generateKey -> unwrap wrappedkey
    for kp in cap.get("keypairs", []):
        pem = kp.get("private_key_pem")
        if not pem:
            continue
        try:
            priv = serialization.load_pem_private_key(pem.encode(), password=None)
        except Exception:
            pem = _fix_pem_padding(pem)
            try:
                priv = serialization.load_pem_private_key(pem.encode(), password=None)
            except Exception as ex:
                print(f"  capture keypair: bad PEM ({type(ex).__name__}: {ex})")
                continue
        pem_b = pem.encode()
        try:
            pub_der = priv.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            fp = hashlib.sha256(pub_der).hexdigest()
        except Exception as ex:
            print(f"  capture keypair: bad PEM ({type(ex).__name__}: {ex})")
            continue
        matched = False
        for p in provs:
            if p.get("pubkey_sha256") == fp and p.get("wrappedkey"):
                try:
                    key = unwrap_wrappedkey(p["wrappedkey"], pem_b)
                    out[p["kid"]] = key
                    matched = True
                    print(f"  capture keypair: fp={fp[:16]} matches provision #{p['idx']} kid={p['kid']} "
                          f"-> key={len(key)}B ({key.hex()[:16]}...)")
                except Exception as ex:
                    print(f"  capture keypair: unwrap failed for kid={p['kid']}: {type(ex).__name__}")
        if not matched:
            for p in provs:
                if not p.get("wrappedkey"):
                    continue
                try:
                    key = unwrap_wrappedkey(p["wrappedkey"], pem_b)
                    out[p["kid"]] = key
                    print(f"  capture keypair: fp={fp[:16]} unwrapped provision #{p['idx']} kid={p['kid']} "
                          f"-> key={len(key)}B ({key.hex()[:16]}...)")
                except Exception:
                    pass
    return out


def cmd_decrypt(log, args):
    if not HAVE_CRYPTO:
        print("cryptography package is required for decrypt", file=sys.stderr)
        return 2
    facts = gather_jwe_fields(log)
    fields = facts["jwe_fields"]

    # Build kid -> key map
    keys = {}  # kid -> 16-byte key
    if getattr(args, "capture", None):
        print(f"loading capture: {args.capture}")
        for kid, key in capture_keys(args.capture, facts).items():
            keys[kid] = key
    if args.private_key:
        pem = open(args.private_key, "rb").read()
        priv = serialization.load_pem_private_key(pem, password=None)
        pub_der = priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        my_fp = hashlib.sha256(pub_der).hexdigest()
        print(f"private key loaded: RSA-{priv.key_size} sha256(fp)={my_fp[:16]}")
        matched = 0
        for p in facts["provisions"]:
            if not p["wrappedkey"] or not p["pubkey_sha256"]:
                continue
            if p["pubkey_sha256"] == my_fp:
                key = unwrap_wrappedkey(p["wrappedkey"], pem)
                print(f"  provision #{p['idx']} kid={p['kid']}: unwrapped key = "
                      f"{len(key)} bytes ({key.hex()})")
                keys[p["kid"]] = key
                matched += 1
        if not matched:
            print("  no provision matched this key's public key; "
                  "trying unwrap against every provision...")
            for p in facts["provisions"]:
                if not p["wrappedkey"]:
                    continue
                try:
                    key = unwrap_wrappedkey(p["wrappedkey"], pem)
                    print(f"  provision #{p['idx']} kid={p['kid']}: unwrapped key = "
                          f"{len(key)} bytes ({key.hex()})")
                    keys[p["kid"]] = key
                except Exception as ex:
                    print(f"  provision #{p['idx']} kid={p['kid']}: unwrap failed ({type(ex).__name__})")
    if args.ale_key:
        raw = args.ale_key.strip()
        if raw.startswith("0x"):
            key = bytes.fromhex(raw[2:])
        else:
            try:
                key = bytes.fromhex(raw) if len(raw) == 32 and all(c in "0123456789abcdefABCDEF" for c in raw) \
                    else b64u_dec(raw)
            except Exception:
                key = b64u_dec(raw)
        print(f"ale key supplied: {len(key)} bytes")
        for kid in {f["kid"] for f in fields}:
            keys.setdefault(kid, key)

    if not keys:
        print("no key material supplied (use --private-key or --ale-key)")
        return 2

    decoded_any = False
    for f in fields:
        jwe = parse_jwe(f["value"])
        key = keys.get(f["kid"])
        name = f["path"].split(".")[-2] if f["path"].endswith(".stringValue") else f["path"]
        if not key:
            print(f"  #{f['idx']} {name:24} kid={f['kid']}  [no key for kid]")
            continue
        try:
            pt = decrypt_jwe_dir(jwe, key)
            decoded_any = True
            try:
                txt = pt.decode()
            except Exception:
                txt = pt.hex()
            print(f"  #{f['idx']} {name:24} kid={f['kid']}  OK -> {txt}")
        except Exception as ex:
            print(f"  #{f['idx']} {name:24} kid={f['kid']}  FAIL ({type(ex).__name__}: {ex})")

    if args.try_token:
        print("\n-- token decryption attempts (A128GCMKW) --")
        for t in facts["tokens"]:
            print(f"  #{t['idx']} token kid={t['header'].get('kid')} skid={t['header'].get('skid')}")
            tok_entry = None
            # find raw token string in entries
            for i, e in enumerate(log.get("entries", [])):
                if i != t["idx"]:
                    continue
                raw = e["response"]["content"].get("text") or ""
                for _, s in iter_strings(json.loads(raw) if raw else {}, "r"):
                    j = parse_jwe(s)
                    if j and j["header"].get("alg") == "A128GCMKW":
                        tok_entry = j
                        break
            if not tok_entry:
                continue
            for kid, key in keys.items():
                for label, k in (("raw", key), ("sha256-16", hashlib.sha256(key).digest()[:16])):
                    try:
                        pt = decrypt_jwe_gcmkw(tok_entry, k)
                        print(f"    OK with {label} key kid={kid}: {pt.decode('utf-8','replace')[:200]}")
                    except Exception:
                        pass
            print("    (no key combination decrypted the token — expected: KEK is server-side)")

    if not decoded_any:
        print("\nNo field decrypted. If using --private-key, the key must be the one "
              "whose SPKI matches the provision request pubkey.")
        return 1
    return 0


def cmd_selftest(log, args):
    if not HAVE_CRYPTO:
        print("cryptography package is required for selftest", file=sys.stderr)
        return 2
    import os
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    aes_key = os.urandom(16)
    wrapped = priv.public_key().encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    kid = "TESTKID1234"
    header = json.dumps({"alg": "dir", "enc": "A128GCM", "kid": kid},
                        separators=(",", ":")).encode()
    header_b64 = b64u_enc(header)
    iv = os.urandom(12)
    plaintext = b"caldsz@calzs.my.id"
    ct_tag = AESGCM(aes_key).encrypt(iv, plaintext, header_b64.encode())
    jwe_str = ".".join([header_b64, "", b64u_enc(iv),
                        b64u_enc(ct_tag[:-16]), b64u_enc(ct_tag[-16:])])
    jwe = parse_jwe(jwe_str)
    key2 = priv.decrypt(wrapped, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    pt = decrypt_jwe_dir(jwe, key2)
    assert pt == plaintext, (pt, plaintext)
    assert key2 == aes_key
    print("selftest OK: RSA-OAEP-SHA256 unwrap + JWE dir/A128GCM round-trip")

    # GCMKW round-trip
    kek = os.urandom(16)
    cek = os.urandom(16)
    kw_iv = os.urandom(12)
    kw_out = AESGCM(kek).encrypt(kw_iv, cek, b"")
    hdr2 = dict(jwe["header"])
    hdr2 = {"alg": "A128GCMKW", "enc": "A128GCM", "kid": "T2", "ver": 1,
            "iv": b64u_enc(kw_iv), "tag": b64u_enc(kw_out[-16:])}
    h2 = b64u_enc(json.dumps(hdr2, separators=(",", ":")).encode())
    iv2 = os.urandom(12)
    ct2 = AESGCM(cek).encrypt(iv2, b"hello-token", h2.encode())
    tok = ".".join([h2, b64u_enc(kw_out[:-16]), b64u_enc(iv2),
                    b64u_enc(ct2[:-16]), b64u_enc(ct2[-16:])])
    pj = parse_jwe(tok)
    assert decrypt_jwe_gcmkw(pj, kek) == b"hello-token"
    print("selftest OK: A128GCMKW token round-trip")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Netflix HAR crypto decoder")
    p.add_argument("target", help="HAR path, or 'selftest'")
    p.add_argument("command", nargs="?", default="report", choices=["report", "decrypt", "selftest"])
    p.add_argument("--private-key", metavar="PEM")
    p.add_argument("--ale-key", metavar="KEY", help="16-byte key as base64url or 32-char hex")
    p.add_argument("--capture", metavar="JSON", help="ale-capture.json produced by ale-hook/hook.js")
    p.add_argument("--try-token", action="store_true")
    args = p.parse_args(argv)
    if args.target == "selftest" or args.command == "selftest":
        return cmd_selftest(None, args)
    log = load_log(args.target)
    if args.command == "report":
        return cmd_report(log, args)
    return cmd_decrypt(log, args)


if __name__ == "__main__":
    sys.exit(main())
