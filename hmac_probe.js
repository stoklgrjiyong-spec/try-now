/*
 * hmac_probe.js — attach TANPA restart/login.
 * Perlihatkan argumen asli + return dari com.base.app.network.hmac.HmacUtils.getHmac,
 * plus init/doFinal Mac, supaya transformasi kunci HMAC langsung kelihatan.
 *
 * Pakai di app yang SUDAH login & sedang jalan:
 *   frida -U -p <pid> -l hmac_probe.js
 * lalu picu 1 request (tagging/pin) di app. Tidak perlu logout.
 */
'use strict';

function hexAll(jb) {
  try {
    if (!jb) return 'null';
    var out = '';
    for (var i = 0; i < jb.length; i++) { var x = jb[i] & 0xff; out += (x < 16 ? '0' : '') + x.toString(16); }
    return out;
  } catch (e) { return '?'; }
}
function lp(t, m) { try { console.log('[' + t + '] ' + m); } catch (e) {} }
function tid() { try { return '' + Java.use('java.lang.Thread').currentThread().getId(); } catch (e) { return '?'; } }
function argStr(v) {
  try {
    if (v === null) return 'null';
    if (typeof v === 'string') return JSON.stringify(v);
    if (v && v.length !== undefined) return '[' + (v.$className || 'bytes') + ']' + hexAll(v);
    return '[' + (v.$className || typeof v) + ']' + v;
  } catch (e) { return '?'; }
}

Java.perform(function () {
  try {
    var HU = Java.use('com.base.app.network.hmac.HmacUtils');
    HU.getHmac.overloads.forEach(function (ov) {
      try {
        var sig = ov.argumentTypes.map(function (t) { return t.className; }).join(',');
        lp('HUTYPES', 'getHmac(' + sig + ')');
        ov.implementation = function () {
          var a = Array.prototype.slice.call(arguments);
          var r = ov.apply(this, a);
          try {
            var parts = a.map(argStr).join(' ');
            var ret = (typeof r === 'string') ? JSON.stringify(r) : ('' + r);
            lp('HHMAC', 'tid=' + tid() + ' args=' + parts + ' ret=' + ret);
          } catch (e) {}
          return r;
        };
      } catch (e) {}
    });
  } catch (e) { lp('HUTYPES', 'HmacUtils tidak ketemu: ' + e); }

  lp('PROBE', 'hmac_probe aktif. Picu tagging/pin di app (tanpa logout).');
});
