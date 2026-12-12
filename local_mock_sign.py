#!/usr/bin/env python3
"""
local_mock_sign.py — demo PENUH skema signing request, 100% lokal.
Semua key di-generate SENDIRI (bukan key pihak mana pun). Tujuan: melatih pola:
  canonical = "METHOD:path?query:uuid:sha256hex(body):timestamp"
  x-signature  = HMAC-SHA256(hmac_key, canonical)
  body         = AES-256-CBC(body_plain)            -> dikirim terenkripsi
  per-request key K di-wrap: RSA-OAEP(pub, base64(K))
  x-timestamp  = AES-ECB(K, timestamp)              (timestamp terenkripsi)
  PIN          = AES-ECB(K2, pinpad)

Dijalankan: python local_mock_sign.py   (self-test round-trip client<->server)
"""
import os, json, hmac, hashlib, base64, datetime
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad

# ---------- KEY MILIK KAMU SENDIRI (di-generate sekali) ----------
HMAC_KEY   = os.urandom(32)                 # kunci HMAC per-service (lokal)
RESP_KEY   = os.urandom(32)                 # AES-256-CBC untuk body response
RSA_PUB, RSA_PRIV = (lambda k: (k.publickey(), k))(RSA.generate(2048))

def sha256hex(b: bytes) -> str: return hashlib.sha256(b).hexdigest()

def canonical(method, path_query, uuid, body_bytes, ts):
    return f"{method}:{path_query}:{uuid}:{sha256hex(body_bytes)}:{ts}"

def sign(hmac_key, canon: str) -> bytes:
    return hmac.new(hmac_key, canon.encode(), hashlib.sha256).digest()

# ---- primitif ----
def aes_cbc_enc(key, data, iv):
    return iv + AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, 16))
def aes_cbc_dec(key, blob):
    iv, ct = blob[:16], blob[16:]
    return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16)
def aes_ecb_enc(key, data): return AES.new(key, AES.MODE_ECB).encrypt(pad(data, 16))
def rsa_wrap(b64_k): return PKCS1_OAEP.new(RSA_PUB, hashAlgo=SHA256).encrypt(b64_k.encode())
def rsa_unwrap(ct):  return PKCS1_OAEP.new(RSA_PRIV, hashAlgo=SHA256).decrypt(ct)

# ================= CLIENT (yang kamu tulis) =================
def build_request(method, path_query, uuid, body_obj, pin):
    body = json.dumps(body_obj).encode()
    ts   = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
    K    = os.urandom(32)                                   # per-request key

    body_enc = aes_cbc_enc(K, body, os.urandom(16))         # body -> AES-CBC
    x_key    = base64.b64encode(rsa_wrap(base64.b64encode(K))).decode()  # K di-wrap RSA
    x_ts     = base64.b64encode(aes_ecb_enc(K, ts.encode())).decode()    # ts AES-ECB
    sig      = base64.b64encode(sign(HMAC_KEY, canonical(method, path_query, uuid, body, ts))).decode()
    pin_enc  = base64.b64encode(aes_ecb_enc(K, pin.encode())).decode()   # PIN AES-ECB

    return dict(headers={
        "x-key": x_key, "x-timestamp": x_ts, "x-signature": sig,
        "authorization": "Bearer " + uuid, "content-type": "application/json",
    }, body_enc=body_enc, pin=pin_enc, ts=ts, K=K, body=body)

# ================= SERVER (verifikator lokal) =================
def verify(req, method, path_query, uuid):
    h = req["headers"]
    # 1) pulihkan per-request K dari x-key
    K = base64.b64decode(rsa_unwrap(base64.b64decode(h["x-key"])))
    # 2) pulihkan timestamp dari x-timestamp
    ts = unpad(AES.new(K, AES.MODE_ECB).decrypt(base64.b64decode(h["x-timestamp"])), 16).decode()
    # 3) decrypt body
    body = aes_cbc_dec(K, req["body_enc"])
    # 4) cek signature
    expect = sign(HMAC_KEY, canonical(method, path_query, uuid, body, ts))
    got    = base64.b64decode(h["x-signature"])
    ok = hmac.compare_digest(expect, got)
    # 5) decrypt PIN
    pin = unpad(AES.new(K, AES.MODE_ECB).decrypt(base64.b64decode(req["pin"])), 16).decode()
    # response terenkripsi
    resp = aes_cbc_enc(RESP_KEY, json.dumps({"status": "OK" if ok else "DENIED"}).encode(), os.urandom(16))
    return ok, body, pin, ts, resp

if __name__ == "__main__":
    UUID = "11111111-2222-3333-4444-555555555555"
    PATH = "/v2/trx/claim-tagging-ro"
    payload = {"programId": "DEMO25", "programType": "SP", "amount": 25, "msisdn": "1000000000"}
    req = build_request("POST", PATH, UUID, payload, "1234")

    ok, body, pin, ts, resp = verify(req, "POST", PATH, UUID)
    print("signature valid :", ok)
    print("body diterima   :", body.decode())
    print("PIN terdekripsi :", pin)
    print("timestamp       :", ts)
    print("resp decrypt    :", aes_cbc_dec(RESP_KEY, resp).decode())
    assert ok and pin == "1234"
    assert base64.b64decode(req["headers"]["x-signature"]) == sign(HMAC_KEY, canonical("POST", PATH, UUID, req["body"], ts))
    print("\nOK — round-trip lokal (sign, AES body, RSA wrap, AES-ECB PIN, verifikasi) 100% jalan.")
