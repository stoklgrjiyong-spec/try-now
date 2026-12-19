/* hook-console.js — paste-and-run DevTools console version.
 *
 * No extension, no collector, no server.
 * Paste the whole file into the page console on https://www.netflix.com/id-en/
 * BEFORE starting the signup step (AleProvision runs later, after the email
 * step, so pasting right after the landing page loads is enough — the signup
 * flow is a SPA, no page reload, so the hook stays installed).
 *
 * After the flow, run in console:
 *   __ale_download()   -> saves ale-capture.json
 *   copy(__ale_dump()) -> copy JSON to clipboard (DevTools helper)
 *   __ale_status()     -> show what has been captured so far
 *
 * Then: python3 netflix_decode.py HAR decrypt --capture ale-capture.json
 */
(() => {
  if (window.__ALE_HOOK_INSTALLED__) {
    console.log('%c[ALE-HOOK]', 'color:#e50914;font-weight:bold', 'already installed. use __ale_status()');
    return;
  }
  window.__ALE_HOOK_INSTALLED__ = true;

  const state = {
    hook_version: '1.0-console',
    started_at: new Date().toISOString(),
    user_agent: navigator.userAgent,
    page_url: location.href,
    keypairs: [],
    rsa_decrypts: [],
    provisions: [],
  };
  window.__ALE_CAPTURE__ = state;

  const toU8 = (x) => {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    return new Uint8Array(x);
  };
  const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
  const toB64u = (u8) => {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    }
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const derToPem = (u8, label) => {
    let b64 = toB64u(u8).replace(/-/g, '+').replace(/_/g, '/');
    b64 += '='.repeat((4 - (b64.length % 4)) % 4);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
  };
  const log = (...a) => { try { console.log('%c[ALE-HOOK]', 'color:#e50914;font-weight:bold', ...a); } catch (_) {} };
  const ready = () => {
    log('capture complete — run __ale_download() to save ale-capture.json ' +
        '(or copy(__ale_dump()))');
  };

  const SP = (typeof SubtleCrypto !== 'undefined') ? SubtleCrypto.prototype : null;
  if (!SP) { console.warn('[ALE-HOOK] SubtleCrypto not available'); return; }

  const origGenerateKey = SP.generateKey;
  const origDecrypt = SP.decrypt;
  const origExportKey = SP.exportKey;
  const origDigest = SP.digest;

  SP.generateKey = async function (algorithm, extractable, keyUsages) {
    const name = (algorithm && algorithm.name) || '';
    if (!/^RSA-OAEP/i.test(name)) return origGenerateKey.call(this, algorithm, extractable, keyUsages);

    let result;
    let forced = false;
    try {
      result = await origGenerateKey.call(this, algorithm, true, keyUsages);
      forced = (extractable === false);
    } catch (e) {
      result = await origGenerateKey.call(this, algorithm, extractable, keyUsages);
    }
    if (result && result.privateKey && result.publicKey) {
      try {
        const pkcs8 = toU8(await origExportKey.call(this, 'pkcs8', result.privateKey));
        const spki = toU8(await origExportKey.call(this, 'spki', result.publicKey));
        let fp = null;
        try {
          fp = toHex(toU8(await origDigest.call(this, 'SHA-256', spki)));
        } catch (_) {}
        state.keypairs.push({
          ts: new Date().toISOString(),
          algorithm: name,
          modulus_length: algorithm.modulusLength || null,
          original_extractable: extractable,
          forced_extractable: forced,
          private_key_pem: derToPem(pkcs8, 'PRIVATE KEY'),
          public_key_spki_b64u: toB64u(spki),
          spki_sha256_hex: fp,
        });
        log('keypair captured', { bits: algorithm.modulusLength, spki_sha256: fp && fp.slice(0, 16) });
      } catch (e) {
        log('keypair export failed', e && e.message);
      }
    }
    return result;
  };

  SP.decrypt = async function (algorithm, key, data) {
    const name = (algorithm && algorithm.name) || (typeof algorithm === 'string' ? algorithm : '');
    const result = await origDecrypt.apply(this, arguments);
    if (/^RSA-OAEP/i.test(name)) {
      try {
        const keyU8 = toU8(result);
        const wrappedU8 = toU8(data);
        state.rsa_decrypts.push({
          ts: new Date().toISOString(),
          algorithm: name,
          wrappedkey_b64u: toB64u(wrappedU8),
          wrappedkey_len: wrappedU8.length,
          key_hex: toHex(keyU8),
          key_b64u: toB64u(keyU8),
          key_len: keyU8.length,
        });
        log('session key captured', { len: keyU8.length, hex: toHex(keyU8).slice(0, 16) + '…' });
        ready();
      } catch (e) {
        log('session key capture failed', e && e.message);
      }
    }
    return result;
  };

  // provision responses (kid / wrappedkey pairing)
  const looksLikeProvision = (t) =>
    typeof t === 'string' &&
    (t.includes('wrappedkey') || t.includes('keyProvision') || t.includes('growthProvisionMopEncryption'));

  const recordProvision = (url, text) => {
    try {
      state.provisions.push({ ts: new Date().toISOString(), url, response: JSON.parse(text) });
      log('provision response captured', url);
    } catch (_) {}
  };

  if (window.fetch) {
    const origFetch = window.fetch;
    window.fetch = async function (...args) {
      const resp = await origFetch.apply(this, args);
      try {
        const url = typeof args[0] === 'string' ? args[0] : (args[0] && args[0].url) || '';
        if (url.includes('/graphql')) {
          resp.clone().text()
            .then((t) => { if (looksLikeProvision(t)) recordProvision(url, t); })
            .catch(() => {});
        }
      } catch (_) {}
      return resp;
    };
  }

  const XP = XMLHttpRequest.prototype;
  const origOpen = XP.open;
  const origSend = XP.send;
  XP.open = function (method, url) {
    try { this.__ale_url = url; } catch (_) {}
    return origOpen.apply(this, arguments);
  };
  XP.send = function (...args) {
    try {
      this.addEventListener('load', () => {
        const url = this.__ale_url || '';
        if (url.includes('/graphql') && typeof this.responseText === 'string' && looksLikeProvision(this.responseText)) {
          recordProvision(url, this.responseText);
        }
      });
    } catch (_) {}
    return origSend.apply(this, args);
  };

  // ------------------------------------------------------------- helpers -----
  window.__ale_dump = () => JSON.stringify(state, null, 2);
  window.__ale_status = () => {
    const s = {
      keypairs: state.keypairs.length,
      rsa_decrypts: state.rsa_decrypts.length,
      provisions: state.provisions.length,
      session_key_hex: state.rsa_decrypts[0] ? state.rsa_decrypts[0].key_hex : null,
      keypair_pem: state.keypairs[0] ? 'present' : null,
    };
    console.log('%c[ALE-HOOK]', 'color:#e50914;font-weight:bold', s);
    return s;
  };
  window.__ale_download = () => {
    const blob = new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'ale-capture.json';
    document.documentElement.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    return 'downloaded ale-capture.json';
  };
  window.__ale_clear = () => {
    state.keypairs.length = 0;
    state.rsa_decrypts.length = 0;
    state.provisions.length = 0;
    return 'cleared';
  };

  log('installed. Now do the signup flow. At the end run: __ale_download()');
})();
