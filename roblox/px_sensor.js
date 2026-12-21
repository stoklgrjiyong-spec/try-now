// px_sensor.js — run the HUMAN/PerimeterX sensor (main.min.js) in jsdom to obtain
// the PX cookies (_pxvid / pxcts) that Roblox's captchav2 check requires.
//
// Usage: node px_sensor.js [path/to/px-main.min.js]
// Prints COOKIES_JSON="..." on stdout after the sensor has settled.
const { JSDOM } = require(require.resolve('jsdom', {paths: [__dirname]}));
const fs = require('fs');

const sensorPath = process.argv[2] || __dirname + '/px-main.min.js';
const WAIT_MS = Number(process.env.PX_SENSOR_WAIT_MS || 5000);

const dom = new JSDOM('<!DOCTYPE html><html><head></head><body></body></html>', {
  url: 'https://www.roblox.com/',
  runScripts: 'outside-only',
  pretendToBeVisual: true,
});
const w = dom.window;
w._pxAppId = 'PXbf8PROpW';
w._pxJsClientSrc = 'https://client.perimeterx.net/PXbf8PROpW/main.min.js';
w._pxFirstPartyEnabled = false;
w._pxVid = '';
w._pxUuid = process.env.PX_UUID || '';
w._pxHostUrl = 'https://collector-PXbf8PROpW.perimeterx.net';

try {
  w.eval(fs.readFileSync(sensorPath, 'utf8'));
} catch (e) {
  console.error('sensor eval error:', e.message);
}

setTimeout(() => {
  process.stdout.write('COOKIES_JSON=' + JSON.stringify(w.document.cookie) + '\n');
  process.exit(0);
}, WAIT_MS);
