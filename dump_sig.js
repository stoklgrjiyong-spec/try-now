/*
 * dump_sig.js (v3, hardened) — ambil AES key/IV (body) + HMAC key/message (x-signature)
 * + header OkHttp + DER public key + plaintext sign 88B, TANPA bikin app crash/beku.
 *
 * Prinsip anti-crash:
 *  - SEMUA callback hook dibungkus try/catch; exception logging tidak pernah
 *    merambat ke thread Java app.
 *  - Panggilan method asli (this.doFinal / this.$init) dijalankan seperti biasa;
 *    hanya bagian logging yang dibungkus.
 *  - Logging berat cuma di kondisi sempit: FULL hex hanya saat input 88B,
 *    DER hanya di X509EncodedKeySpec (sekali saat startup).
 *  - console.log dibungkus try/catch (kalau frida-cli mati, app tetap jalan).
 *
 *   frida -U -f com.toko.xl -l bypass.js -l dump_sig.js 2>&1 | tee cap.txt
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
    if (!jb) return '?';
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
function lp(t, m) { try { console.log('[' + t + '] ' + m); } catch (e) {} }
function opmode(m) { return m === 1 ? 'ENCRYPT' : m === 2 ? 'DECRYPT' : m; }
function tid() { try { return '' + Java.use('java.lang.Thread').currentThread().getId(); } catch (e) { return '?'; } }
function caller() {
  try {
    var T = Java.use('java.lang.Throwable');
    var s = Java.use('android.util.Log').getStackTraceString(T.$new());
    var lines = s.split('\n'), out = [];
    for (var i = 1; i < lines.length && out.length < 4; i++) {
      var m = ('' + lines[i]).match(/at\s+([^(]+)/);
      if (m) out.push(m[1]);
    }
    return out.join(' < ');
  } catch (e) { return '?'; }
}

Java.perform(function () {
  // AES key material (32B key -> hex penuh; 64B ke atas dipotong oleh hex())
  try {
    var SKS = Java.use('javax.crypto.spec.SecretKeySpec');
    SKS.$init.overload('[B', 'java.lang.String').implementation = function (k, alg) {
      var r = this.$init(k, alg);
      try { lp('KEY', 'SecretKeySpec alg=' + alg + ' key=' + hex(k, 64)); } catch (e) {}
      return r;
    };
  } catch (e) {}

  // Cipher.init -> mode + key + IV
  try {
    var C = Java.use('javax.crypto.Cipher');
    var hookInit = function (ov) {
      ov.implementation = function () {
        var a = Array.prototype.slice.call(arguments);
        var r = ov.apply(this, a);          // jalankan asli dulu
        try {
          var s = 'mode=' + opmode(a[0]) + ' alg=' + this.getAlgorithm();
          try { if (a[1] && a[1].getEncoded) s += ' key=' + hex(a[1].getEncoded(), 64); } catch (e) {}
          try { if (a[2] && a[2].$className && a[2].$className.indexOf('IvParameterSpec') >= 0) s += ' IV=' + hex(a[2].getIV(), 64); } catch (e) {}
          lp('CIPHER-INIT', s);
        } catch (e) {}
        return r;
      };
    };
    C.init.overloads.forEach(function (ov) { try { hookInit(ov); } catch (e) {} });
  } catch (e) {}

  // Cipher.doFinal -> data terenkripsi/terdekripsi (dipotong) + FULL hanya utk 88B
  try {
    var C2 = Java.use('javax.crypto.Cipher');
    C2.doFinal.overload('[B').implementation = function (a) {
      var out = this.doFinal(a);            // jalankan asli; error asli tetap naik seperti biasa
      try {
        var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
        var extra = '';
        if (a && a.length === 88) extra = ' FULL=' + hexAll(a);
        lp('CIPHER', alg + ' in=' + hex(a, 40) + ' out=' + txt(out, 80) + extra);
      } catch (e) {}
      return out;
    };
  } catch (e) {}

  // DER public key utuh (trace lama kepotong; butuh 294B) — sekali saat startup
  try {
    var X = Java.use('java.security.spec.X509EncodedKeySpec');
    X.$init.overload('[B').implementation = function (k) {
      var r = this.$init(k);
      try { if (k) lp('PUBKEY', 'X509EncodedKeySpec len=' + k.length + ' DER=' + hexAll(k)); } catch (e) {}
      return r;
    };
  } catch (e) {}

  // HmacUtils.getHmac — log argumen asli + return (sumber kebenaran transformasi key)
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
            var parts = a.map(function (v, i) {
              try {
                if (v === null) return 'null';
                if (typeof v === 'string') return JSON.stringify(v);
                if (v && v.length !== undefined) return '[' + v.$className + ']' + hexAll(v);
                return '[' + (v.$className || typeof v) + ']' + v;
              } catch (e) { return '?'; }
            }).join(' ');
            var ret = (typeof r === 'string') ? JSON.stringify(r) : ('' + r);
            lp('HHMAC', 'args=' + parts + ' ret=' + ret);
          } catch (e) {}
          return r;
        };
      } catch (e) {}
    });
  } catch (e) { lp('HUTYPES', 'HmacUtils tidak ketemu: ' + e); }

  // Mac.init + Mac.doFinal -> x-signature
  // SEMUA overload init di-hook: sebagian request (claim-tagging, pin) pakai
  // init(Key, AlgorithmParameterSpec) yang sebelumnya tidak ter-log.
  try {
    var M = Java.use('javax.crypto.Mac');
    M.init.overloads.forEach(function (ov) {
      try {
        ov.implementation = function () {
          var a = Array.prototype.slice.call(arguments);
          var r = ov.apply(this, a);
          try {
            var k = a[0], s = 'alg=' + this.getAlgorithm() + ' nargs=' + a.length;
            if (k && k.getEncoded) {
              var enc = k.getEncoded();
              s += ' key=' + (enc ? hexAll(enc) : 'null');
            }
            s += ' tid=' + tid() + ' at=' + caller();
            lp('MACKEY', s);
          } catch (e) {}
          return r;
        };
      } catch (e) {}
    });
    M.update.overloads.forEach(function (ov) {
      try {
        ov.implementation = function () {
          var a = Array.prototype.slice.call(arguments);
          var r = ov.apply(this, a);
          try {
            var info = '';
            if (a[0] && a[0].length !== undefined) {
              var off = (a.length >= 3) ? a[1] : 0, len = (a.length >= 3) ? a[2] : a[0].length;
              info = 'bytes=' + len + ' txt=' + txt(a[0], 120) + ' hex=' + hex(a[0], 32);
            }
            lp('UPDATE', 'alg=' + this.getAlgorithm() + ' tid=' + tid() + ' nargs=' + a.length + ' ' + info);
          } catch (e) {}
          return r;
        };
      } catch (e) {}
    });
    M.doFinal.overload('[B').implementation = function (a) {
      var pre = '';
      try { pre = txt(a, 160) + '\n  pre hex=' + hex(a, 48); } catch (e) {}
      var out = this.doFinal(a);
      try {
        var alg = ''; try { alg = this.getAlgorithm(); } catch (e) {}
        lp('MAC', alg + '\n  tid=' + tid() + '\n  msg txt=' + pre +
           '\n  post txt=' + txt(a, 80) + '\n  sig=' + hexAll(out));
      } catch (e) {}
      return out;
    };
  } catch (e) {}

  // Header OkHttp
  try {
    var RB = Java.use('okhttp3.Request$Builder');
    ['addHeader', 'header'].forEach(function (mn) {
      try {
        RB[mn].overload('java.lang.String', 'java.lang.String').implementation = function (k, v) {
          var r = this[mn](k, v);
          try { lp('HDR', k + ': ' + (('' + v).length > 120 ? ('' + v).slice(0, 120) + '…' : v)); } catch (e) {}
          return r;
        };
      } catch (e) {}
    });
  } catch (e) {}

  lp('DUMP', 'dump_sig v3 (hardened) aktif. Picu login + 1 tagging yang SUKSES.');
});
