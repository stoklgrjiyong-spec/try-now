/*
 * dump_sig.js (v2, ringan) — ambil AES key/IV (body) + HMAC key/message (x-signature)
 * + header OkHttp, TANPA bikin app hang (log dipotong).
 *   frida -U -p <pid> -l bypass.js -l dump_sig.js
 * Lalu picu login / stock / tagging.
 */
'use strict';

function hex(jb, max) {
  try {
    var n = jb.length, lim = Math.min(n, max || 48), out = '';
    for (var i = 0; i < lim; i++) { var x = jb[i] & 0xff; out += (x < 16 ? '0' : '') + x.toString(16); }
    return out + (n > lim ? '…(' + n + 'B)' : '');
  } catch (e) { return '?'; }
}
function hexAll(jb) {
  try {
    var out = '';
    for (var i = 0; i < jb.length; i++) { var x = jb[i] & 0xff; out += (x < 16 ? '0' : '') + x.toString(16); }
    return out;
  } catch (e) { return '?'; }
}
function txt(jb, max) {
  try {
    var n = jb.length, lim = Math.min(n, max || 60), s = '';
    for (var i = 0; i < lim; i++) { var x = jb[i] & 0xff; s += (x >= 32 && x < 127) ? String.fromCharCode(x) : '.'; }
    return s + (n > lim ? '…' : '');
  } catch (e) { return '?'; }
}
function lp(t, m) { console.log('[' + t + '] ' + m); }
function opmode(m) { return m === 1 ? 'ENCRYPT' : m === 2 ? 'DECRYPT' : m; }

Java.perform(function () {
  // AES key material
  try {
    var SKS = Java.use('javax.crypto.spec.SecretKeySpec');
    SKS.$init.overload('[B', 'java.lang.String').implementation = function (k, alg) {
      lp('KEY', 'SecretKeySpec alg=' + alg + ' key=' + hex(k, 64));
      return this.$init(k, alg);
    };
  } catch (e) {}

  // Cipher.init -> mode + key + IV (INI yang bikin bisa reproduksi AES-CBC)
  try {
    var C = Java.use('javax.crypto.Cipher');
    var hookInit = function (ov) {
      ov.implementation = function () {
        var a = Array.prototype.slice.call(arguments);
        var s = 'mode=' + opmode(a[0]) + ' alg=' + this.getAlgorithm();
        try { if (a[1] && a[1].getEncoded) s += ' key=' + hex(a[1].getEncoded(), 64); } catch (e) {}
        try { if (a[2] && a[2].$className.indexOf('IvParameterSpec') >= 0) s += ' IV=' + hex(a[2].getIV(), 64); } catch (e) {}
        lp('CIPHER-INIT', s);
        return ov.apply(this, a);
      };
    };
    C.init.overloads.forEach(function (ov) { try { hookInit(ov); } catch (e) {} });
  } catch (e) {}

  // Cipher.doFinal -> data terenkripsi/terdekripsi (dipotong)
  try {
    var C2 = Java.use('javax.crypto.Cipher');
    C2.doFinal.overload('[B').implementation = function (a) {
      var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
      var out = this.doFinal(a);
      var extra = '';
      // 88B = sign-blob AES (hex HMAC + 24B ekor). Dump penuh supaya ekornya ketahuan.
      if (a.length === 88) extra = ' FULL=' + hexAll(a);
      lp('CIPHER', alg + ' in=' + hex(a, 40) + ' out=' + txt(out, 80) + extra);
      return out;
    };
  } catch (e) {}

  // DER public key utuh (trace lama kepotong, butuh 294B)
  try {
    var X = Java.use('java.security.spec.X509EncodedKeySpec');
    X.$init.overload('[B').implementation = function (k) {
      try { lp('PUBKEY', 'X509EncodedKeySpec len=' + k.length + ' DER=' + hexAll(k)); } catch (e) {}
      return this.$init(k);
    };
  } catch (e) {}

  // Mac.init(key) + Mac.doFinal(msg) -> x-signature
  try {
    var M = Java.use('javax.crypto.Mac');
    M.init.overload('java.security.Key').implementation = function (k) {
      try { lp('MACKEY', 'alg=' + this.getAlgorithm() + ' key=' + hex(k.getEncoded(), 64)); } catch (e) {}
      return this.init(k);
    };
    M.doFinal.overload('[B').implementation = function (a) {
      var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
      var out = this.doFinal(a);
      lp('MAC', alg + '\n  msg txt=' + txt(a, 160) + '\n  msg hex=' + hex(a, 48) + '\n  sig=' + hex(out, 48));
      return out;
    };
  } catch (e) {}

  // Header OkHttp
  try {
    var RB = Java.use('okhttp3.Request$Builder');
    ['addHeader', 'header'].forEach(function (mn) {
      try {
        RB[mn].overload('java.lang.String', 'java.lang.String').implementation = function (k, v) {
          lp('HDR', k + ': ' + (('' + v).length > 120 ? ('' + v).slice(0, 120) + '…' : v));
          return this[mn](k, v);
        };
      } catch (e) {}
    });
  } catch (e) {}

  lp('DUMP', 'dump_sig v2 aktif (log dipotong). Picu tagging sekarang.');
});
