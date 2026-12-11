/*
 * SiDIVA (com.toko.xl) — Universal bypass
 * Target proteksi:
 *   - V-Key DexObfuscator  : libyfokegjkzo.so  (packer, decrypt payload dex)
 *   - V-Key VGuard (RASP)   : libchecks.so     (anti-root, anti-debug, func-ptr hook check)
 *                             libtamperguard.so (native watchdog: frida/maps/ptrace/port -> crash)
 *   - V-Key VOS             : libvosWrapperEx.so (code virtualization)
 *   - SSL/cert pinning      : TrustManager + OkHttp CertificatePinner + native getSSLKey
 *
 * Cara pakai (Frida spawn, USB):
 *   frida -U -f com.toko.xl -l bypass.js --no-pause
 *
 * Catatan: kelas com.base.app.* / com.vkey.* baru ada SETELAH llvai() men-decrypt
 * payload (attachBaseContext). Karena itu hook Java di-defer/di-poll.
 */

'use strict';

/* ============================ helper ============================ */
function log(tag, msg) { console.log('[' + tag + '] ' + msg); }
function safe(fn, name) { try { fn(); } catch (e) { log('ERR', name + ': ' + e); } }

var LIB = {
  checks:    'libchecks.so',
  tamper:    'libtamperguard.so',
  vos:       'libvosWrapperEx.so',
  packer:    'libyfokegjkzo.so',
  nativelib: 'libnativelib.so',
};

/* ==================================================================
 * 1) ANTI-FRIDA / ANTI-DEBUG (native watchdog: libtamperguard.so)
 *    Watchdog memakai dlsym+strstr/memmem untuk mencari indikator di
 *    /proc/self/maps, /proc/self/status (TracerPid), /proc/net/tcp (port).
 *    Strategi: netralkan strstr/memmem saat "needle" adalah indikator,
 *    dan sembunyikan file /su,/magisk,frida di layer open/fopen/access.
 * ================================================================== */
var IND_FRIDA = ['frida', 'gum-js', 'gum-js-loop', 'gmain', 'linjector',
                 'frida-server', 'frida-agent', '27042', 'TracerPid', 'gdbus'];
var IND_ROOT  = ['/su', 'su/bin', 'magisk', 'superuser', '/sbin/su', 'xposed',
                 'busybox', 'substrate', '.magisk', '/system/bin/su'];

function needleIsIndicator(s) {
  if (!s) return false;
  var t = s.toLowerCase();
  var all = IND_FRIDA.concat(IND_ROOT);
  for (var i = 0; i < all.length; i++) if (t.indexOf(all[i].toLowerCase()) !== -1) return true;
  return false;
}

function installAntiFrida() {
  var m = Process.findModuleByName(LIB.tamper);
  if (!m) return log('frida', LIB.tamper + ' belum dimuat (watchdog mungkin disabled)');

  // strstr(haystack, needle) -> NULL bila needle = indikator
  var pStrstr = Module.getExportByName('libc.so', 'strstr');
  Interceptor.attach(pStrstr, {
    onEnter: function (a) {
      try {
        var n = a[1].readCString();
        this.hide = needleIsIndicator(n);
        if (this.hide) log('frida', 'strstr hide needle="' + n + '"');
      } catch (e) { this.hide = false; }
    },
    onLeave: function (r) { if (this.hide) r.replace(ptr(0)); }
  });

  // memmem(hay, haylen, needle, nlen) -> NULL bila needle = indikator
  try {
    var pMemmem = Module.getExportByName('libc.so', 'memmem');
    Interceptor.attach(pMemmem, {
      onEnter: function (a) {
        try {
          var nlen = a[3].toInt32();
          var n = nlen > 0 && nlen < 64 ? a[2].readCString() : null;
          this.hide = needleIsIndicator(n);
          if (this.hide) log('frida', 'memmem hide needle="' + n + '"');
        } catch (e) { this.hide = false; }
      },
      onLeave: function (r) { if (this.hide) r.replace(ptr(0)); }
    });
  } catch (e) {}

  // prctl: kalau PT_SET_DUMPABLE dipakai utk deteksi, biarkan; log saja
  try {
    var pPrctl = Module.getExportByName('libc.so', 'prctl');
    Interceptor.attach(pPrctl, { onEnter: function (a) {
      // PR_SET_DUMPABLE=4 -> biarkan dumpable=1
      if (a[0].toInt32() === 4) a[1] = ptr(1);
    }});
  } catch (e) {}

  // triggerCrash -> no-op (entry point saat watchdog mendeteksi anomali)
  var logFn = m.enumerateSymbols().filter(function (s) { return s.name && s.name.indexOf('triggerCrash') !== -1; });
  logFn.forEach(function (s) {
    try {
      Interceptor.replace(s.address, new NativeCallback(function () {
        log('frida', 'triggerCrash() di-suppress @' + s.address);
      }, 'void', []));
    } catch (e) {}
  });
  log('frida', 'anti-frida watchdog hooked (' + logFn.length + ' triggerCrash)');
}

/* ==================================================================
 * 2) ANTI-ROOT (libchecks.so)
 *    - hide file /su, magisk, dll di open/openat/fopen/access/stat
 *    - netralkan JNI checkForSuFilesNative / findSuidSgidFiles / listPortUsing
 * ================================================================== */
function pathIsRoot(p) {
  if (!p) return false;
  var t = p.toLowerCase();
  for (var i = 0; i < IND_ROOT.length; i++) if (t.indexOf(IND_ROOT[i].toLowerCase()) !== -1) return true;
  return false;
}

function installAntiRoot() {
  var pOpen    = Module.getExportByName('libc.so', 'open');
  var pOpenat  = Module.getExportByName('libc.so', 'openat');
  var pFopen   = Module.getExportByName('libc.so', 'fopen');
  var pAccess  = Module.getExportByName('libc.so', 'access');
  var pStat    = Module.getExportByName('libc.so', 'stat');

  function hideOnOpen(name, pathIdx, retType) {
    Interceptor.attach(Module.getExportByName('libc.so', name), {
      onEnter: function (a) { try { this.p = a[pathIdx].readCString(); } catch (e) { this.p = null; } },
      onLeave: function (r) {
        if (pathIsRoot(this.p)) {
          log('root', name + ' hide "' + this.p + '"');
          r.replace(ptr(retType === 'fd' ? -1 : 0)); // fd: -1 ; ptr: NULL
        }
      }
    });
  }
  hideOnOpen('open', 0, 'fd');
  hideOnOpen('openat', 1, 'fd');   // openat(dirfd, path, ...)
  hideOnOpen('fopen', 0, 'ptr');
  hideOnOpen('access', 0, 'fd');
  hideOnOpen('stat', 0, 'fd');

  // Hook fungsi JNI libchecks utk memastikan hasil "aman"
  var checks = Process.findModuleByName(LIB.checks);
  if (checks) {
    // findSuidSgidFiles / checkForSuFilesNative / checkForVncSshTelnet -> kembalikan list kosong / false
    ['checkForSuFilesNative', 'findSuidSgidFiles', 'checkForVncSshTelnet', 'listPortUsing']
      .forEach(function (n) {
        checks.enumerateSymbols().filter(function (s) { return s.name && s.name.indexOf(n) !== -1; })
          .forEach(function (s) {
            try {
              // cegah "curiga": laporkan tidak ada temuan
              Interceptor.attach(s.address, {
                onLeave: function (r) {
                  // jboolean / array: paksa null/false
                  if (s.name.indexOf('checkForSuFilesNative') !== -1 || s.name.indexOf('checkForVnc') !== -1)
                    r.replace(ptr(0));
                }
              });
              log('root', 'hooked ' + s.name);
            } catch (e) {}
          });
      });
  }
  log('root', 'anti-root hooks installed');
}

/* ==================================================================
 * 3) ANTI-TAMPER / ANTI-HOOK (FuncPtrCheck + integrity)
 *    validateFunctionPointer -> selalu return true (valid)
 * ================================================================== */
function installAntiTamper() {
  var checks = Process.findModuleByName(LIB.checks);
  if (checks) {
    checks.enumerateSymbols()
      .filter(function (s) { return s.name && s.name.indexOf('validateFunctionPointer') !== -1; })
      .forEach(function (s) {
        try {
          Interceptor.replace(s.address, new NativeCallback(function () {
            return 1; // true
          }, 'int', ['pointer', 'pointer', 'pointer', 'pointer']));
          log('tamper', 'validateFunctionPointer -> true');
        } catch (e) {}
      });
  }
  // tamperguard: matikan detect dengan force memcmp/memmem dianggap beda bila dibutuhkan
  var tg = Process.findModuleByName(LIB.tamper);
  if (tg) log('tamper', 'libtamperguard present; triggerCrash suppressed via anti-frida section');
}

/* ==================================================================
 * 4) SSL / CERT PINNING
 *    - NSC pakai system certs; ganti TrustManager & HostnameVerifier
 *    - OkHttp CertificatePinner.check -> no-op
 *    - hook native getSSLKey/getSSLKey2 (di libnative-lib / VOS) untuk LOG key
 * ================================================================== */
function installJavaSsl() {
  Java.perform(function () {
    // --- TrustManager generik ---
    safe(function () {
      var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
      var SSLContext = Java.use('javax.net.ssl.SSLContext');
      var TrustManager = Java.registerClass({
        name: 'com.sidiva.TrustAll',
        implements: [X509TrustManager],
        methods: {
          checkClientTrusted: function () {},
          checkServerTrusted: function () {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      var ctx = SSLContext.getInstance('TLS');
      ctx.init(null, [TrustManager.$new()], null);
      Java.use('javax.net.ssl.HttpsURLConnection').setDefaultSSLSocketFactory(ctx.getSocketFactory());
      log('ssl', 'default SSLContext -> trust-all');
    }, 'ssl.trustmanager');

    // --- OkHttp CertificatePinner (jika dipakai) ---
    safe(function () {
      var CP = Java.use('okhttp3.CertificatePinner');
      CP.check.overload('java.lang.String', 'java.util.List').implementation = function (host, pins) {
        try { log('ssl', 'CertificatePinner.check(' + host + ', ' + pins + ') -> bypass'); } catch (e) {}
      };
      log('ssl', 'okhttp3.CertificatePinner.check bypassed');
    }, 'ssl.certpinner');

    // --- OkHostnameVerifier ---
    safe(function () {
      var v = Java.use('okhttp3.internal.tls.OkHostnameVerifier');
      v.verify.overload('java.lang.String', 'javax.net.ssl.SSLSession').implementation = function () { return true; };
      v.verify.overload('java.lang.String', 'java.security.cert.X509Certificate').implementation = function () { return true; };
      log('ssl', 'OkHostnameVerifier -> true');
    }, 'ssl.hostname');
  });
}

// native getSSLKey* -> log nilainya (membuktikan key terbaca)
function hookNativeSecrets() {
  [LIB.nativelib, LIB.vos].forEach(function (libname) {
    var m = Process.findModuleByName(libname);
    if (!m) return;
    m.enumerateExports().forEach(function (e) {
      if (e.type !== 'function') return;
      if (!/getSSLKey|getEnckey|getCLientSecret|getHmacKey|getPubKey|KeySig|HmacUtils_get/.test(e.name)) return;
      try {
        Interceptor.attach(e.address, {
          onLeave: function (r) {
            try {
              var jstr = Java.vm.getEnv().getStringUtfChars(r, null);
              if (jstr) log('secret', e.name.replace(/^.*_/, '') + ' = "' + jstr.readUtf8String() + '"');
            } catch (e2) {}
          }
        });
      } catch (e) {}
    });
  });
}

/* ==================================================================
 * 5) Packer / VOS: hook loadLibrary & llvai/mrxki untuk urutan init
 * ================================================================== */
function installPackerTrace() {
  safe(function () {
    var System = Java.use('java.lang.System');
    System.loadLibrary.implementation = function (name) {
      log('packer', 'System.loadLibrary("' + name + '")');
      var r = this.loadLibrary(name);
      setTimeout(function () {
        if (name === 'nativelib') { installAntiFrida(); installAntiRoot(); installAntiTamper(); hookNativeSecrets(); }
      }, 0);
      return r;
    };
  }, 'packer.loadLibrary');
}

/* ==================================================================
 * boot
 * ================================================================== */
function boot() {
  log('boot', 'SiDIVA bypass aktif');
  installJavaSsl();
  installPackerTrace();
  // lib yang mungkin sudah dimuat saat shell di-load:
  installAntiFrida();
  installAntiRoot();
  installAntiTamper();

  // polling: hook native ketika modul muncul belakangan (payload decrypt)
  var seen = {};
  var timer = setInterval(function () {
    [LIB.checks, LIB.tamper, LIB.vos, LIB.nativelib].forEach(function (n) {
      if (!seen[n] && Process.findModuleByName(n)) {
        seen[n] = true;
        log('boot', 'module muncul: ' + n);
        if (n === LIB.nativelib || n === LIB.vos) hookNativeSecrets();
        if (n === LIB.checks) { installAntiRoot(); installAntiTamper(); }
        if (n === LIB.tamper) installAntiFrida();
      }
    });
    if (Object.keys(seen).length >= 4) clearInterval(timer);
  }, 500);
}

setImmediate(function () {
  if (Java.available) { Java.perform(boot); }
  else { Java.perform(function () {}); boot(); }
});
