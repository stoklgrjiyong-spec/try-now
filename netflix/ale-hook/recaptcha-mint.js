/* recaptcha-mint.js — paste into DevTools console on https://www.netflix.com/id-en/
 * Mint reCAPTCHA Enterprise tokens for the signup steps, then immediately run
 *   python3 netflix_flow.py HAR live ... --recaptcha-tokens recaptcha-tokens.json
 * Tokens are single-use and expire in ~2 minutes.
 *
 * Site keys (extracted from the HAR screens):
 *   6LdqW_EqAAAAAO87Fb_kcZfNzs0IqJRcKiJDYpUv  x1  (#89 CLCSWebInitSignup.recaptchaToken)
 *   6LeDeyYaAAAAABFLwg58qHaXTEuhbrbUq8nDvOCp  x2  (#146 email submit, #173 password submit)
 *   6LcOdtsZAAAAAM6nliHfnrGYhvRBtuxIhaeFA6YC  x1  (#264 card submit)
 *
 * Output: window.__recap_tokens__ = { siteKey: [token, ...] }
 * Save:   __recap_download()  -> recaptcha-tokens.json
 *         or copy(JSON.stringify(__recap_tokens__))
 */
(async () => {
  const KEYS = {
    '6LdqW_EqAAAAAO87Fb_kcZfNzs0IqJRcKiJDYpUv': 1,
    '6LeDeyYaAAAAABFLwg58qHaXTEuhbrbUq8nDvOCp': 2,
    '6LcOdtsZAAAAAM6nliHfnrGYhvRBtuxIhaeFA6YC': 1,
  };

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const log = (...a) => console.log('%c[RECAP]', 'color:#e50914;font-weight:bold', ...a);

  const load = (key) => new Promise((resolve) => {
    const src = 'https://www.google.com/recaptcha/enterprise.js?render=' + encodeURIComponent(key);
    if ([...document.scripts].some((s) => s.src === src)) return resolve(true);
    const el = document.createElement('script');
    el.src = src;
    el.async = true;
    el.defer = true;
    el.onload = () => resolve(true);
    el.onerror = () => resolve(false);
    document.head.appendChild(el);
    setTimeout(() => resolve(false), 8000);
  });

  const waitG = async () => {
    for (let i = 0; i < 100; i++) {
      if (window.grecaptcha && window.grecaptcha.enterprise &&
          typeof window.grecaptcha.enterprise.execute === 'function') return true;
      await sleep(100);
    }
    return false;
  };

  const mint = async (key) => {
    if (!(await waitG())) throw new Error('grecaptcha.enterprise not available');
    let lastErr;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        return await new Promise((res, rej) => {
          const t = setTimeout(() => rej(new Error('execute timeout')), 8000);
          window.grecaptcha.enterprise.execute(key, { action: '' }).then(
            (v) => { clearTimeout(t); res(v); },
            (e) => { clearTimeout(t); rej(e); },
          );
        });
      } catch (e) {
        lastErr = e;
        await sleep(500);
      }
    }
    throw new Error('mint failed for ' + key + ': ' + (lastErr && lastErr.message));
  };

  const out = {};
  for (const [key, n] of Object.entries(KEYS)) {
    out[key] = [];
    const ok = await load(key);
    log('script', key.slice(0, 10) + '…', ok ? 'loaded' : 'load timeout, trying anyway');
    for (let i = 0; i < n; i++) {
      const tok = await mint(key);
      out[key].push(tok);
      log(key.slice(0, 10) + '…', (i + 1) + '/' + n, tok.slice(0, 18) + '…', 'len=' + tok.length);
    }
  }

  window.__recap_tokens__ = out;
  window.__recap_status = () => out;
  window.__recap_download = () => {
    const blob = new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'recaptcha-tokens.json';
    document.documentElement.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    return 'downloaded recaptcha-tokens.json';
  };

  log('all tokens minted — run __recap_download() then netflix_flow.py live within 2 minutes');
  return out;
})();
