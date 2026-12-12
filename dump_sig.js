/*
 * dump_sig.js — intip penandatanganan (x-signature / x-timestamp) & enkripsi PIN.
 * Load BARENG bypass.js:
 *   frida -U -p <pid> -l bypass.js -l dump_sig.js
 * Lalu picu request (login / stock / tagging). Konsol akan mencetak:
 *   [KEY]  SecretKeySpec alg=HmacSHA256 key=<hex>
 *   [MAC]  alg=HmacSHA256 in=<canonical string hex/ascii> out=<sig hex>
 *   [CIPHER] alg=RSA/ECB/PKCS1Padding in=<PIN plaintext hex> out=<cipher hex>
 *   [HDR] x-timestamp: ...
 *   [HDR] x-signature: ...
 * Dari sini kita rekonstruksi: x-signature = HMAC(key, canonical); x-timestamp
 * ada di canonical; PIN = Enkripsi(plaintext, getPubKey) dgn algo yg sama.
 */
'use strict';

function hexOf(jb) {
  try {
    var n = jb.length, out = '';
    for (var i = 0; i < n; i++) { var x = jb[i] & 0xff; out += (x < 16 ? '0' : '') + x.toString(16); }
    return out;
  } catch (e) { return '?'; }
}
function asciiOf(jb) {
  try {
    var s = '';
    for (var i = 0; i < jb.length; i++) { var x = jb[i] & 0xff; s += (x >= 32 && x < 127) ? String.fromCharCode(x) : '.'; }
    return s;
  } catch (e) { return '?'; }
}
function logp(t, m) { console.log('[' + t + '] ' + m); }

Java.perform(function () {
  // 1) HMAC key material (HmacSHA256 dsb)
  try {
    var SKS = Java.use('javax.crypto.spec.SecretKeySpec');
    SKS.$init.overload('[B', 'java.lang.String').implementation = function (k, alg) {
      logp('KEY', 'SecretKeySpec alg=' + alg + ' hex=' + hexOf(k) + ' ascii=' + asciiOf(k));
      return this.$init(k, alg);
    };
  } catch (e) { logp('KEY', 'skip ' + e); }

  // 2) HMAC doFinal -> input (canonical string) + output (signature)
  try {
    var Mac = Java.use('javax.crypto.Mac');
    Mac.doFinal.overload('[B').implementation = function (a) {
      var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
      var out = this.doFinal(a);
      logp('MAC', 'alg=' + alg + '\n  in  hex=' + hexOf(a) + '\n  in  txt=' + asciiOf(a) + '\n  out hex=' + hexOf(out));
      return out;
    };
  } catch (e) { logp('MAC', 'skip ' + e); }

  // 3) Cipher (PIN) -> plaintext & ciphertext + algorithm
  try {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.doFinal.overload('[B').implementation = function (a) {
      var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
      var out = this.doFinal(a);
      logp('CIPHER', 'alg=' + alg + '\n  in  hex=' + hexOf(a) + '\n  in  txt=' + asciiOf(a) + '\n  out hex=' + hexOf(out));
      return out;
    };
    Cipher.doFinal.overload('[B', 'int', 'int').implementation = function (a, o, l) {
      var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
      var out = this.doFinal(a, o, l);
      logp('CIPHER', 'alg=' + alg + ' (chunk) out=' + hexOf(out));
      return out;
    };
  } catch (e) { logp('CIPHER', 'skip ' + e); }

  // 4) Header OkHttp (x-timestamp / x-signature / lain)
  try {
    var RB = Java.use('okhttp3.Request$Builder');
    ['addHeader', 'header'].forEach(function (mn) {
      try {
        RB[mn].overload('java.lang.String', 'java.lang.String').implementation = function (k, v) {
          logp('HDR', k + ': ' + v);
          return this[mn](k, v);
        };
      } catch (e) {}
    });
  } catch (e) { logp('HDR', 'skip ' + e); }

  logp('DUMP', 'dump_sig aktif — picu request (login/stock/tagging) sekarang');
});
