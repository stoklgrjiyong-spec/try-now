#!/usr/bin/env python3
"""
xsign_rebuilt.py — rekonstruksi skema x-timestamp / x-signature SiDIVA
(diturunkan dari trace Frida: AES-ECB + HMAC-SHA256 + RSA-OAEP-SHA256).

Alur yang direkonstruksi dari trace:

  x-timestamp:
    ts_str = "yyyy-MM-dd'T'HH:mm:ss.SSS"            (lokal, default Asia/Jakarta)
    ts_ct  = AES-ECB-PKCS5(ts_str, K_ts)            23B -> 32B
    header = b64( RSA-OAEP-SHA256(pub, b64(ts_ct)) )    ascii-in 44B -> header 344B

  x-signature:
    body_hash = sha256(body_bytes).hex()            GET tanpa body -> sha256("{}")
    msg       = METHOD:path(+query):uuid:body_hash:ts_str
    h         = hmac_sha256_hex(ASCII(K_mac_hex), msg)   64 char
    blob      = h + ":" + ts_str                    88B  (cocok dgn input cipher di trace)
    sig_ct    = AES-ECB-PKCS5(blob, K_sig)          96B -> b64 128 char (input RSA di trace)
    header    = b64( RSA-OAEP-SHA256(pub, b64(sig_ct)) )

  Catatan dari trace:
    - Kunci AES = 29 char uppercase + b"\\x1d\\x1e\\x1f" (marker konstan, total 32B).
    - K_mac dipakai sebagai byte ASCII dari string hex 64-char (bukan 32B hasil decode).
    - Java/Android "OAEPWithSHA-256AndMGF1Padding" memakai MGF1-SHA1. Wajib SHA1,
      kalau MGF1-SHA256 server menolak.
    - Dua baris [CIPHER-INIT] di trace = artefak hook (init di-log dua kali).
    - Blob AES sign-request = hex HMAC + "|" + ts (88B) — dikonfirmasi dari dump FULL=.
    - DER public key 294B sudah terisi (dari hook X509EncodedKeySpec).

Butuh: pip install cryptography requests

Pakai:
  python xsign_rebuilt.py              # self-test (offline, vektor dari trace)
  python xsign_rebuilt.py --send       # self-test + kirim contoh claim-tagging
"""
import base64
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as ap
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

TZ = ZoneInfo(os.environ.get("XSIGN_TZ", "Asia/Jakarta"))
MARKER = b"\x1d\x1e\x1f"                                    # ekor konstan tiap kunci AES
PIN_KEY = "EB3BBFC3B185CCB7DBD29B2B82AE4".encode() + MARKER  # kunci PIN, tetap per user/device

SIG_BLOB_FMT = "{h}|{ts}"   # hex HMAC + '|' + ts (dikonfirmasi dari dump FULL= 88B)

PUB_DER_HEX = (
    "30820122300d06092a864886f70d01010105000382010f003082010a0282010100c41eb23b6efc20d5c20aadde8eba34a3dcd37e802a7aba7d3085fd11b2e6cd"
    "01eefb7f3a55aa84cc9220ddcc0ed56a4887ed785641ba09ac5ea6a8bb33e602cacb97ed89599ec4a7b76cce1057654bf2c28eda220e4b89b7a67e8b9f917"
    "62e3f5dff946280420ef8e54b389d8c11ef3c99c49a37f8fa23419e4fbf8db29585dfbc90e0e2ca823e8eec7ec3aef30a700ea8d9eda213dcdc82a29089cf"
    "dfdb75515465ba835aef86f3a0bf1545c3c9094457bb9effaa757dfc1d89f76f38880813cc12bd4b45175394d4d4ade4960ebb19ebd3360a08c831f811b8a8"
    "2dac86a233886c1b3a50bc93fe494aa004388e176a484dfe5920d3e79a2c6d8452a1056a8f0203010001"
)


# ---------------------------------------------------------------- primitives
def aes_key(base29: str) -> bytes:
    if len(base29) != 29:
        raise ValueError(f"base AES key harus 29 char, dapat {len(base29)}")
    return base29.encode() + MARKER


def aes_ecb_enc(pt: bytes, key: bytes) -> bytes:
    padder = PKCS7(128).padder()
    pt = padder.update(pt) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(pt) + enc.finalize()


def rsa_oaep(pub, data: bytes) -> bytes:
    return pub.encrypt(
        data,
        ap.OAEP(mgf=ap.MGF1(algorithm=hashes.SHA1()),   # default Java/Android
                algorithm=hashes.SHA256(), label=None),
    )


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def load_pubkey(pem_path: str | None = None, der_hex: str | None = None):
    pem_path = pem_path or os.environ.get("XSIGN_PUB_PEM")
    if pem_path:
        raw = open(pem_path, "rb").read()
        if b"BEGIN" in raw:
            return serialization.load_pem_public_key(raw)
        return serialization.load_der_public_key(raw)

    der_hex = der_hex or os.environ.get("XSIGN_PUB_DER_HEX") or PUB_DER_HEX
    der_hex = "".join(der_hex.split())
    if len(der_hex) != 588:
        raise SystemExit(
            f"butuh DER 294B (588 hex), dapat {len(der_hex) // 2}B. "
            "Dump penuh via hook X509EncodedKeySpec.getEncoded(), "
            "lalu isi PUB_DER_HEX / XSIGN_PUB_DER_HEX / XSIGN_PUB_PEM."
        )
    return serialization.load_der_public_key(bytes.fromhex(der_hex))


# ---------------------------------------------------------------- signing
def fmt_ts(dt: datetime | None = None) -> str:
    dt = dt or datetime.now(TZ)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def encrypt_pin(pin: str, key: bytes = PIN_KEY) -> str:
    return b64(aes_ecb_enc(pin.encode(), key))


def build_headers(method: str, path_qs: str, session_uuid: str, keys: dict,
                  body: bytes | None = None, pub=None, ts: str | None = None) -> dict:
    """keys = {"ts_key": bytes, "sig_key": bytes, "mac_key": str_hex64}."""
    pub = pub or load_pubkey()
    ts = ts or fmt_ts()

    ts_ct = aes_ecb_enc(ts.encode(), keys["ts_key"])
    x_timestamp = b64(rsa_oaep(pub, b64(ts_ct).encode()))

    body_hash = hashlib.sha256(body if body is not None else b"{}").hexdigest()
    msg = f"{method}:{path_qs}:{session_uuid}:{body_hash}:{ts}"
    h = hmac.new(keys["mac_key"].encode(), msg.encode(), hashlib.sha256).hexdigest()
    blob = SIG_BLOB_FMT.format(h=h, ts=ts).encode()
    sig_ct = aes_ecb_enc(blob, keys["sig_key"])
    x_signature = b64(rsa_oaep(pub, b64(sig_ct).encode()))

    return {
        "x-timestamp": x_timestamp,
        "x-signature": x_signature,
        "_ts": ts,
        "_msg": msg,
        "_hmac": h,
        "_lens": {"blob": len(blob), "sig_ct": len(sig_ct),
                  "ts_ct": len(ts_ct), "rsa_sig_in": len(b64(sig_ct)),
                  "rsa_ts_in": len(b64(ts_ct))},
    }


# ---------------------------------------------------------------- vektor trace
UUID_CAPTURE = "05ad464b-3179-42c4-80db-24de4c6ef4a1"
HASH_EMPTY = hashlib.sha256(b"{}").hexdigest()
MAC_D085 = "d085217d605915a9c085c1c59d04239efcec19642d05c98e64467fadba67a401"

# dump FULL= 88B dari trace claim-tagging (2026-12-12T18:33:26.465)
CLAIM_FULL = (
    "6233646262656232353230383363326233623136363261323936303030356365636265383937326662653063"
    "61663662633765363439616430373566656236637c323032362d31322d31325431383a33333a32362e343635"
)

# pasangan (msg, sig) yang identifier key-nya tunggal di trace (tidak terinterleave)
SELFTEST_VECTORS = [
    (f"GET:/v1/common/prefix/6281935941831:{UUID_CAPTURE}:{HASH_EMPTY}:"
     "2026-12-12T17:33:34.184",
     "1d710b2fe368fa9ac5a5dce0368b4966c59deb7a009e9244fec44d9951f6dccf"),
    (f"GET:/v3/common/datadog-whitelist:{UUID_CAPTURE}:{HASH_EMPTY}:"
     "2026-12-12T17:38:46.821",
     "12b3cc8fca945fea27fb589e89173c15e0ad506bdd1729fb8ae7f6bd5e2f1293"),
]

# keyset claim-tagging (untuk demo build_headers)
KEYS_CAPTURE = {
    "ts_key": aes_key("9876GG83VJP9BRK2QEDB3T445DF8G"),
    "sig_key": aes_key("9NHX2S8T92SZ5C65MYMU485E2FYR4"),
    "mac_key": "6c22e114afc125af39723627c40022f4923c88c76b077fea7abfcb237916519c",
}


def self_test() -> None:
    for msg, want in SELFTEST_VECTORS:
        h = hmac.new(MAC_D085.encode(), msg.encode(), hashlib.sha256).hexdigest()
        assert h == want, f"HMAC mismatch: {h} != {want}"

    # blob format (hex HMAC + '|' + ts) dicocokkan dgn dump FULL= penuh dari trace
    claim_h = "b3dbbeb252083c2b3b1662a2960005cecbe8972fbe0caf6bc7e649ad075feb6c"
    claim_ts = "2026-12-12T18:33:26.465"
    assert bytes.fromhex(CLAIM_FULL).decode() == SIG_BLOB_FMT.format(h=claim_h, ts=claim_ts)

    blob = SIG_BLOB_FMT.format(h=claim_h, ts=claim_ts).encode()
    assert len(blob) == 88, len(blob)
    sig_ct = aes_ecb_enc(blob, KEYS_CAPTURE["sig_key"])
    assert len(sig_ct) == 96 and len(b64(sig_ct)) == 128
    ts_ct = aes_ecb_enc(claim_ts.encode(), KEYS_CAPTURE["ts_key"])
    assert len(ts_ct) == 32 and len(b64(ts_ct)) == 44

    # PIN: trace in=32323232 ("2222"), key=EB3BBF...+1d1e1f -> b64 di payload & path
    assert encrypt_pin("2222") == "XrHT9pmy9B8WtUGmuvVBNw=="

    # DER public key utuh (294B) harus bisa di-load
    load_pubkey()
    print("[ok] HMAC == trace (x2); blob(fmt|) == trace FULL; PIN == trace; DER ok; "
          "panjang 88/96/128 & 32/44")


# ---------------------------------------------------------------- demo
def demo(send: bool = False) -> None:
    import requests

    url = "https://srg-txl-transaction-service.ext.dp.xl.co.id/v2/trx/claim-tagging-ro"
    path = "/v2/trx/claim-tagging-ro"
    uuid = "05ad464b-3179-42c4-80db-24de4c6ef4a1"

    payload = {
        "inputValidation": "071623",
        "language": "in",
        "msisdn": "6281918563439",
        "paymentMethod": "DOMPUL",
        "pin": encrypt_pin("071623"),
        "programId": "HOT25",
        "programType": "SP",
    }
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()

    target = "335284b7c070292eba3470b2cc131694c663882cebe95b2eb7537457338503ff"
    for label, s in {
        "compact": json.dumps(payload, separators=(",", ":"), ensure_ascii=False),
        "spaced": json.dumps(payload, ensure_ascii=False),
    }.items():
        match = hashlib.sha256(s.encode()).hexdigest() == target
        print(f"serializer {label:8s} -> body-hash == trace: {match}")

    hdrs = build_headers("POST", path, uuid, KEYS_CAPTURE, body=body)
    print("msg   :", hdrs["_msg"])
    print("lens  :", hdrs["_lens"])

    headers = {
        "User-Agent": "SiDOMPUL",
        "Accept": "application/json",
        "Content-Type": "application/json; charset=UTF-8",
        "authorization": f"Bearer {uuid}",
        "language": "ID",
        "version": "10.0.0",
        "x-timestamp": hdrs["x-timestamp"],
        "x-signature": hdrs["x-signature"],
    }
    if not send:
        print("headers siap (pakai --send untuk kirim). x-signature len =",
              len(headers["x-signature"]))
        return

    r = requests.post(url, data=body, headers=headers, timeout=30)
    print(r.status_code, r.text[:400])


if __name__ == "__main__":
    self_test()
    if "--send" in sys.argv:
        demo(send=True)
    elif "--demo" in sys.argv:
        demo(send=False)
