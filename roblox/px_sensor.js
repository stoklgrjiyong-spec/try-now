// px_sensor.js — run the HUMAN/PerimeterX sensor (main.min.js) in jsdom to obtain
// the PX cookies (_pxvid / pxcts) that Roblox's captchav2 check requires.
//
// Usage: node px_sensor.js [path/to/px-main.min.js]
// Prints COOKIES_JSON="..." on stdout after the sensor has settled.
//
// Optional environment variables:
//   PX_PROXY         http://user:pass@host:port — route the sensor's own requests
//                    (collector, ift, dvp, ...) through the same egress proxy as
//                    the HTTP client (PX cookies are IP-bound).
//   PX_UUID          block payload uuid from POST /v2/captcha
//   PX_VID           block payload vid
//   PX_HOST_URL      block payload hostUrl (default collector-PXbf8PROpW.perimeterx.net)
//   PX_JS_CLIENT_SRC block payload jsClientSrc
//   PX_SENSOR_WAIT_MS  ms to wait for the sensor to settle (default 6000)
const { JSDOM, ResourceLoader } = require(require.resolve('jsdom', {paths: [__dirname]}));
const fs = require('fs');

const sensorPath = process.argv[2] || __dirname + '/px-main.min.js';
const WAIT_MS = Number(process.env.PX_SENSOR_WAIT_MS || 6000);
const PROXY = process.env.PX_PROXY || undefined;

const dom = new JSDOM('<!DOCTYPE html><html><head></head><body></body></html>', {
  url: 'https://www.roblox.com/',
  runScripts: 'outside-only',
  pretendToBeVisual: true,
  resources: new ResourceLoader({ proxy: PROXY }),
});
const w = dom.window;
w._pxAppId = 'PXbf8PROpW';
w._pxJsClientSrc = process.env.PX_JS_CLIENT_SRC ||
  'https://client.perimeterx.net/PXbf8PROpW/main.min.js';
w._pxFirstPartyEnabled = false;
w._pxVid = process.env.PX_VID || '';
w._pxUuid = process.env.PX_UUID || '';
w._pxHostUrl = process.env.PX_HOST_URL || 'https://collector-PXbf8PROpW.perimeterx.net';

try {
  w.eval(fs.readFileSync(sensorPath, 'utf8'));
} catch (e) {
  console.error('sensor eval error:', e.message);
}

// Poll for cookies; bail out early once both _pxvid and pxcts are present so
// the sensor doesn't stall the whole flow when the proxy is slow.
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
