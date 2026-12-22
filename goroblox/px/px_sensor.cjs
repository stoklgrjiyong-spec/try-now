// px_sensor.cjs — run the HUMAN/PerimeterX sensor (main.min.js) in jsdom to obtain
// the PX cookies (_pxvid / pxcts) that Roblox's captchav2 check requires, tunneling
// collector requests through Go's sticky proxy bridge (`PX_BRIDGE_URL`).
//
// Usage: node px_sensor.cjs [path/to/px-main.min.js]
// Prints COOKIES_JSON="..." on stdout after the sensor has settled.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { JSDOM } = require(require.resolve('jsdom', {
  paths: [
    __dirname,
    process.cwd(),
    path.resolve(__dirname, '../../../../node_modules'),
  ],
}));

const defaultUpstreamBin = path.join(__dirname, 'px-main.min.js');
const fallbackHarBin = path.join(__dirname, 'px-main-har.min.js');
const sensorPath = process.argv[2] || (fs.existsSync(defaultUpstreamBin) ? defaultUpstreamBin : fallbackHarBin);
const WAIT_MS = Number(process.env.PX_SENSOR_WAIT_MS || 18000);
const BRIDGE_URL = process.env.PX_BRIDGE_URL || '';

let inflightBridge = 0;

function forwardViaBridge(method, targetUrl, headers, body) {
  return new Promise((resolve, reject) => {
    if (!BRIDGE_URL) return reject(new Error('no bridge configured'));
    inflightBridge++;
    const doneReq = () => { inflightBridge = Math.max(0, inflightBridge - 1); };
    const u = new URL('/proxy', BRIDGE_URL);
    const payload = JSON.stringify({
      method: String(method || 'GET').toUpperCase(),
      url: String(targetUrl),
      headers: headers || {},
      body: typeof body === 'string' ? body : (body ? String(body) : ''),
    });
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
        timeout: 15000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          doneReq();
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', (err) => { doneReq(); reject(err); });
    req.on('timeout', () => { req.destroy(new Error('bridge timeout')); });
    req.write(payload);
    req.end();
  });
}

const dom = new JSDOM('<!DOCTYPE html><html><head></head><body></body></html>', {
  url: 'https://www.roblox.com/',
  runScripts: 'outside-only',
  pretendToBeVisual: true,
});
const w = dom.window;
const NATIVE_UA = process.env.PX_USER_AGENT || (w.navigator && w.navigator.userAgent) || '';
// px.go passes the Chrome UA via PX_USER_AGENT; also apply it to the JSDOM navigator
// so the sensor's fingerprint matches the TLS client's chromeUA.
if (process.env.PX_USER_AGENT && w.navigator) {
  try { Object.defineProperty(w.navigator, 'userAgent', { value: process.env.PX_USER_AGENT, configurable: true }); } catch (_) {}
}

if (BRIDGE_URL) {
  const OrigXHR = w.XMLHttpRequest;

  class BridgeXHR extends OrigXHR {
    constructor() {
      super();
      this._bMethod = 'GET';
      this._bUrl = '';
      this._bHeaders = {};
      this._bRespHeaders = {};
      this._bState = 0;
      this._bStatus = 0;
      this._bStatusText = '';
      this._bRespText = '';
      this._bUseBridge = false;
      this._bListeners = new Map();
    }

    get readyState() { return this._bUseBridge ? this._bState : super.readyState; }
    get status() { return this._bUseBridge ? this._bStatus : super.status; }
    get statusText() { return this._bUseBridge ? this._bStatusText : super.statusText; }
    get responseText() { return this._bUseBridge ? this._bRespText : super.responseText; }
    get response() {
      if (!this._bUseBridge) return super.response;
      if (this.responseType === 'json') {
        try { return JSON.parse(this._bRespText || 'null'); } catch (_) { return null; }
      }
      return this._bRespText;
    }
    get responseURL() { return this._bUseBridge ? this._bUrl : super.responseURL; }

    addEventListener(type, fn, opts) {
      if (!this._bListeners.has(type)) this._bListeners.set(type, new Set());
      if (typeof fn === 'function') this._bListeners.get(type).add(fn);
      try { super.addEventListener(type, fn, opts); } catch (_) {}
    }

    removeEventListener(type, fn, opts) {
      if (this._bListeners.has(type)) this._bListeners.get(type).delete(fn);
      try { super.removeEventListener(type, fn, opts); } catch (_) {}
    }

    _emit(type) {
      const ev = new w.Event(type);
      const handler = this['on' + type];
      if (typeof handler === 'function') {
        try { handler.call(this, ev); } catch (_) {}
      }
      const set = this._bListeners.get(type);
      if (set) {
        for (const fn of [...set]) {
          try { fn.call(this, ev); } catch (_) {}
        }
      }
    }

    open(method, url, asyncFlag = true) {
      this._bMethod = String(method || 'GET').toUpperCase();
      try {
        this._bUrl = new URL(url, 'https://www.roblox.com/').toString();
      } catch (_) {
        this._bUrl = String(url || '');
      }
      this._bUseBridge = /px-cloud\.net|px-cdn\.net|pxchk\.net|perimeterx\.net/i.test(this._bUrl);
      if (this._bUseBridge) {
        this._bState = 1;
        this._emit('readystatechange');
        return;
      }
      return super.open(method, url, asyncFlag);
    }

    setRequestHeader(k, v) {
      if (this._bUseBridge) {
        this._bHeaders[k] = v;
        return;
      }
      return super.setRequestHeader(k, v);
    }

    getAllResponseHeaders() {
      if (!this._bUseBridge) return super.getAllResponseHeaders();
      return Object.entries(this._bRespHeaders).map(([k, v]) => `${k}: ${v}`).join('\r\n');
    }

    getResponseHeader(k) {
      if (!this._bUseBridge) return super.getResponseHeader(k);
      const lower = String(k || '').toLowerCase();
      for (const [hk, hv] of Object.entries(this._bRespHeaders)) {
        if (hk.toLowerCase() === lower) return hv;
      }
      return null;
    }

    send(body) {
      if (!this._bUseBridge) return super.send(body);
      const hdrs = { ...this._bHeaders };
      if (!hdrs['User-Agent'] && !hdrs['user-agent'] && NATIVE_UA) {
        hdrs['User-Agent'] = NATIVE_UA;
      }
      forwardViaBridge(this._bMethod, this._bUrl, hdrs, body)
        .then((res) => {
          this._bRespHeaders = res.headers || {};
          this._bStatus = res.status || 200;
          this._bStatusText = this._bStatus === 200 ? 'OK' : String(this._bStatus);
          this._bRespText = res.body || '';
          this._bState = 2;
          this._emit('readystatechange');
          this._bState = 3;
          this._emit('readystatechange');
          this._bState = 4;
          this._emit('readystatechange');
          this._emit('load');
          this._emit('loadend');
        })
        .catch(() => {
          this._bState = 4;
          this._bStatus = 0;
          this._emit('readystatechange');
          this._emit('error');
          this._emit('loadend');
        });
    }

    abort() {
      if (!this._bUseBridge) return super.abort();
    }
  }

  w.XMLHttpRequest = BridgeXHR;
  w.fetch = (input, init = {}) => {
    const url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    const method = (init && init.method) || 'GET';
    const headers = (init && init.headers) || {};
    const body = (init && init.body) || '';
    return forwardViaBridge(method, new URL(url, 'https://www.roblox.com/').toString(), headers, body).then((res) => ({
      ok: res.status >= 200 && res.status < 300,
      status: res.status || 200,
      text: async () => res.body || '',
      json: async () => JSON.parse(res.body || '{}'),
      headers: { get: (k) => (res.headers || {})[String(k).toLowerCase()] || null },
    }));
  };
  if (w.navigator) {
    w.navigator.sendBeacon = (url, data) => {
      forwardViaBridge('POST', new URL(url, 'https://www.roblox.com/').toString(), { 'Content-Type': 'text/plain;charset=UTF-8' }, data || '').catch(() => {});
      return true;
    };
  }
}

w._pxAppId = 'PXbf8PROpW';
w._pxJsClientSrc = process.env.PX_JS_CLIENT_SRC || 'https://client.perimeterx.net/PXbf8PROpW/main.min.js';
w._pxFirstPartyEnabled = false;
w._pxVid = process.env.PX_VID || '';
w._pxUuid = process.env.PX_UUID || '';
w._pxHostUrl = process.env.PX_HOST_URL || 'https://collector-PXbf8PROpW.perimeterx.net';

try {
  w.eval(fs.readFileSync(sensorPath, 'utf8'));
} catch (e) {
  console.error('sensor eval error:', e.message);
}

// Match upstream px_sensor.js poll: exit immediately once both _pxvid and pxcts are baked
// (with up to WAIT_MS=18000 fallback for slow residential proxies).
const started = Date.now();
const poll = setInterval(() => {
  const ck = w.document.cookie || '';
  const ready = ck.indexOf('_pxvid=') !== -1 && ck.indexOf('pxcts=') !== -1;
  if (ready || Date.now() - started >= WAIT_MS) {
    clearInterval(poll);
    process.stdout.write('COOKIES_JSON=' + JSON.stringify(ck) + '\n');
    process.exit(0);
  }
}, 400);
