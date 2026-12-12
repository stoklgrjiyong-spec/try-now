/*
 * SiDIVA (com.toko.xl) — Universal bypass
 * Target proteksi:
 *   - V-Key DexObfuscator  : libyfokegjkzo.so  (packer, decrypt payload dex)
 *   - V-Key VGuard (RASP)   : libchecks.so     (anti-root, anti-debug, func-ptr hook check)
 *                             libtamperguard.so (native watchdog: frida/maps/ptrace/port -> crash)
 *   - V-Key VOS             : libvosWrapperEx.so (code virtualization)
 *   - SSL/cert pinning      : TrustManager + OkHttp CertificatePinner + native getSSLKey
 *
 * Cara pakai (Frida 17 — flag --no-pause TIDAK ada lagi; resume otomatis):
 *   # frida-server rename + port acak (lihat README), lalu:
 *   adb forward tcp:13337 tcp:13337
 *   frida -H 127.0.0.1:13337 -f com.toko.xl -l bypass.js
 *   # HP/emulator via USB biasa (emulator):
 *   frida -U -f com.toko.xl -l bypass.js
 *   # Kalau perlu tahan watchdog sampai hook siap, pakai --pause lalu %resume:
 *   frida -U -f com.toko.xl -l bypass.js --pause
 *
 * Env opsional (race watchdog):
 *   SIDIVA_HOLD=1   -> thread watchdog ditahan (busy-wait) sampai kamu %resume,
 *                      berguna kalau watchdog menang balapan sebelum hook terpasang.
 *
 * Catatan: kelas com.base.app.* / com.vkey.* baru ada SETELAH llvai() men-decrypt
 * payload (attachBaseContext). Karena itu hook Java di-defer/di-poll.
 */

'use strict';

/* ============================ helper ============================ */
function log(tag, msg) { console.log('[' + tag + '] ' + msg); }
function safe(fn, name) { try { fn(); } catch (e) { log('ERR', name + ': ' + e); } }

// Frida 17 menghapus Module.getExportByName(); kompatibel 16 & 17.
function getExport(mod, name) {
  if (typeof Module.getGlobalExportByName === 'function')
    return Module.getGlobalExportByName(name);   // Frida 17
  return Module.getExportByName(mod, name);       // Frida <=16
}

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
  // HOOK strstr/memmem DINONAKTIFKAN default. Di bionic Android 12+ strstr
  // adalah fungsi panas yang dipanggil RenderThread; meng-attach-nya bisa
  // memicu SIGSEGV (__strchr_chk). Deteksi tamperguard sudah di-nop di 0x17a0
  // + dlsym-guard + connect-guard, jadi tak perlu hook strstr. Aktifkan hanya
  // bila terpaksa: SIDIVA_STRSTR=1.
  var ENABLE_STRSTR = false;
  try { ENABLE_STRSTR = (typeof process !== 'undefined' && process.env && process.env.SIDIVA_STRSTR === '1'); } catch (e) {}
  var m = Process.findModuleByName(LIB.tamper);
  if (!m) log('frida', LIB.tamper + ' belum termuat — memasang hook libc lebih awal');

  if (ENABLE_STRSTR) {
    var strstr = getExport('libc.so', 'strstr');
    var strcasestr = null; try { strcasestr = getExport('libc.so', 'strcasestr'); } catch (e) {}
    var memmem = null; try { memmem = getExport('libc.so', 'memmem'); } catch (e) {}
    function hookSearch(name, p) {
      if (!p) return;
      Interceptor.attach(p, {
        onEnter: function (a) {
          try {
            var n = a[1].readCString();
            this.hide = needleIsIndicator(n);
            if (this.hide) log('frida', name + ' hide needle="' + n + '"');
          } catch (e) { this.hide = false; }
        },
        onLeave: function (r) { if (this.hide) r.replace(ptr(0)); }
      });
    }
    hookSearch('strstr', strstr);
    hookSearch('strcasestr', strcasestr);
    try {
      var pMemmem = memmem || getExport('libc.so', 'memmem');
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
  }

  // prctl: kalau PT_SET_DUMPABLE dipakai utk deteksi, biarkan; log saja
  try {
    var pPrctl = getExport('libc.so', 'prctl');
    Interceptor.attach(pPrctl, { onEnter: function (a) {
      // PR_SET_DUMPABLE=4 -> biarkan dumpable=1
      if (a[0].toInt32() === 4) a[1] = ptr(1);
    }});
  } catch (e) {}

  // triggerCrash -> no-op. m bisa null (lib belum termuat) -> jangan akses.
  var crashFns = (m ? m.enumerateExports() : []).filter(function (s) { return s.name && s.name.indexOf('triggerCrash') !== -1; });
  crashFns.forEach(function (s) {
    try {
      Interceptor.replace(s.address, new NativeCallback(function () {
        log('frida', 'triggerCrash() di-suppress @' + s.address);
      }, 'void', []));
    } catch (e) {}
  });
  log('frida', 'anti-frida: prctl hooked' + (ENABLE_STRSTR ? ' + strstr/memmem' : ' (strstr/memmem OFF)') + (m ? ' (tamperguard termuat)' : ''));
}

/* libtamperguard: JANGAN skip JNI_OnLoad — ia mendaftarkan native
 * NativeForceCrash.startNativeWatchdog() via RegisterNatives. Skip ->
 * UnsatisfiedLinkError -> app mati.
 *
 * Disasm x86_64: JNI_OnLoad(@0x1110) memanggil fungsi deteksi @0x17a0
 * (socket AF_INET + connect 127.0.0.1:27042 = port Frida, lalu crash bila
 * tersambung), baru RegisterNatives (independen). Maka: no-op-kan fungsi
 * deteksi -> natives tetap terdaftar, tak ada crash.
 * Arm64 offset beda; di sana fallback ke hook syscall(connect) — matikan
 * koneksi ke 27042 supaya deteksi menganggap "tidak ada Frida".
 */
var TAMPER_DONE = false;

// Frida mendeteksi dirinya lewat dlsym(frida_agent_main / gum_init_embedded /
// frida_...). Balikan NULL untuk nama-nama itu (offset-free, tahan rebuild).
var DLSYM_HOOKED = false;
function hookDlsym() {
  if (DLSYM_HOOKED) return;
  var p; try { p = getExport('libc.so', 'dlsym'); } catch (e) { return; }
  var BAD = ['frida_agent_main', 'gum_init_embedded', 'gum_js_core_is_available',
             'frida_gadget', 'frida_agent'];
  Interceptor.attach(p, {
    onEnter: function (a) { try { this.name = a[1].readCString(); } catch (e) { this.name = null; } },
    onLeave: function (r) {
      if (!this.name) return;
      for (var i = 0; i < BAD.length; i++) {
        if (this.name.indexOf(BAD[i]) !== -1) {
          log('dlsym', 'hide dlsym("' + this.name + '") -> NULL');
          r.replace(ptr(0)); return;
        }
      }
    }
  });
  DLSYM_HOOKED = true;
  log('dlsym', 'dlsym-guard aktif (sembunyikan symbol frida/gum)');
}

// Guard di level libc syscall() — deteksi tamperguard (0x17a0) memakai
// syscall@plt untuk openat/read/connect (BUKAN libc open/read langsung).
//   - connect ke 127.0.0.1:27042 (port Frida) -> gagalkan
//   - read dari /proc/self/status -> TracerPid=0 ; /proc/self/maps -> buang
//     baris frida/gum (JAGA panjang buffer)
var CONNECT_HOOKED = false;
var PROC_FD = {}; // fd -> 'maps' | 'status'
var SYS = {
  x64:   { read: 0,  close: 3,  connect: 42,  openat: 257 },
  arm64: { read: 63, close: 57, connect: 203, openat: 56  },
  ia32:  { read: 3,  close: 6,  connect: 362, openat: 295 },
  arm:   { read: 3,  close: 6,  connect: 283, openat: 322 }
};
function hookConnectProbe() {
  if (CONNECT_HOOKED) return;
  var p; try { p = getExport('libc.so', 'syscall'); } catch (e) { return; }
  var t = SYS[Process.arch] || SYS.x64;
  Interceptor.attach(p, {
    onEnter: function (a) {
      var nr = a[0].toInt32(); this.nr = nr;
      this.isConn = false; this.isOpen = false; this.kind = null;
      this.rfd = -1; this.buf = null; this.cfd = -1;
      if (nr === t.connect) {
        try { var sa = a[1];
          if (sa && sa.readU16() === 2) {
            var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
            if (port === 27042) { this.isConn = true; log('syscall', 'connect 127.0.0.1:27042 dicegat'); }
          }
        } catch (e) {}
      } else if (nr === t.openat) {
        try { var k = procKind(a[2].readCString()); if (k) { this.isOpen = true; this.kind = k; } } catch (e) {}
      } else if (nr === t.read) {
        var fd = a[1].toInt32();
        if (PROC_FD[fd]) { this.rfd = fd; this.buf = a[2]; this.kind = PROC_FD[fd]; }
      } else if (nr === t.close) {
        this.cfd = a[1].toInt32();
      }
    },
    onLeave: function (r) {
      if (this.isConn) { r.replace(ptr(-111)); return; }
      if (this.isOpen) { if (r.toInt32() > 0) PROC_FD[r.toInt32()] = this.kind; return; }
      if (this.cfd >= 0) { try { delete PROC_FD[this.cfd]; } catch (e) {} return; }
      if (!this.kind || !this.buf) return;
      var n = r.toInt32(); if (n <= 0) return;
      try {
        var bytes = this.buf.readByteArray(n); if (!bytes) return;
        var arr = new Uint8Array(bytes);
        if (this.kind === 'status') {
          var s = ''; for (var i = 0; i < arr.length; i++) s += (arr[i] === 0 ? '\n' : String.fromCharCode(arr[i]));
          var m = /(TracerPid:\s*)(\d+)/.exec(s);
          if (m && m[2] !== '0') {
            var st = m.index + m[1].length;
            for (var d = 0; d < m[2].length; d++) arr[st + d] = (d === 0 ? 0x30 : 0x20);
            this.buf.writeByteArray(arr);
          }
        } else {
          var ls = 0;
          for (var j = 0; j <= arr.length; j++) {
            if (j === arr.length || arr[j] === 0x0a) {
              var seg = ''; for (var k = ls; k < j; k++) seg += String.fromCharCode(arr[k]);
              if (lineIsIndicator(seg)) for (var k2 = ls; k2 < j; k2++) arr[k2] = 0x20;
              ls = j + 1;
            }
          }
          this.buf.writeByteArray(arr);
        }
      } catch (e) {}
    }
  });
  CONNECT_HOOKED = true;
  log('syscall', 'syscall-guard aktif (connect@27042 + scrub /proc maps/status)');
}

function neutralizeTamperJNI() {
  if (TAMPER_DONE) return;
  var mod = Process.findModuleByName(LIB.tamper);
  if (!mod) return;

  // 1) Patch presisi (x64) DENGAN verifikasi signature: nop fungsi deteksi
  //    @0x17a0 (prolog 55 48 89 e5 = push rbp; mov rbp,rsp). Kalau signature
  //    beda (build lain), SKIP -> tak ada SIGSEGV. Deteksi adalah 1-satunya
  //    jalan menuju crash-injector @0x1c4d, jadi menop-nya menghentikan abort.
  if (Process.arch === 'x64') {
    try {
      var p17 = mod.base.add(0x17a0);
      var b = new Uint8Array(p17.readByteArray(4));
      if (b[0] === 0x55 && b[1] === 0x48 && b[2] === 0x89 && b[3] === 0xe5) {
        Interceptor.replace(p17, new NativeCallback(function () { return 0; }, 'int', []));
        log('frida', '[' + LIB.tamper + '] deteksi @0x17a0 di-nop (signature cocok)');
      } else {
        log('frida', '[' + LIB.tamper + '] @0x17a0 bukan prolog (build beda) — skip patch presisi');
      }
    } catch (e) { log('frida', 'patch 0x17a0 err: ' + e); }
  }

  // 1b) Patch presisi arm64 (signature-verified). Struktur arm64:
  //   JNI_OnLoad(0x10e0) -> bl 0x16b8 (DETEKTOR lengkap: socket/connect 27042
  //   inline svc + bl battery) ; lalu RegisterNatives (aman).
  //   Battery: 0x2130, 0x24e4, 0x286c, 0x3084, 0x36bc — juga dipanggil
  //   dispatcher 0x1ae4. Jadi: nop detektor 0x16b8 + semua fungsi battery
  //   (return "bersih") -> tak ada jalur ke crash-injector @0x1a80.
  if (Process.arch === 'arm64') {
    var arm64_targets = [
      [0x16b8, [0xff, 0x03, 0x01, 0xd1]], // sub sp,sp,#0x40  (detektor)
      [0x2130, [0xfd, 0x7b, 0xbe, 0xa9]], // stp x29,x30
      [0x24e4, [0xff, 0x83, 0x02, 0xd1]], // sub sp,sp,#0xa0
      [0x286c, [0xe9, 0x23, 0xb9, 0x6d]], // stp d9,d8
      [0x3084, [0xfd, 0x7b, 0xba, 0xa9]], // stp x29,x30
      [0x36bc, [0x48, 0x00, 0x00, 0xb0]]  // adrp x8
    ];
    arm64_targets.forEach(function (t) {
      try {
        var p = mod.base.add(t[0]);
        var b = new Uint8Array(p.readByteArray(4));
        var sig = t[1];
        if (b[0] === sig[0] && b[1] === sig[1] && b[2] === sig[2] && b[3] === sig[3]) {
          Interceptor.replace(p, new NativeCallback(function () { return 0; }, 'int', []));
          log('frida', '[' + LIB.tamper + ' arm64] @' + t[0].toString(16) + ' di-nop (signature cocok)');
        } else {
          log('frida', '[' + LIB.tamper + ' arm64] @' + t[0].toString(16) + ' signature beda — skip');
        }
      } catch (e) { log('frida', 'arm64 patch @' + t[0].toString(16) + ' err: ' + e); }
    });
  }

  // 2) Defense-in-depth (offset-free, semua build): guard dlsym + connect.
  hookConnectProbe();
  hookDlsym();
  log('frida', '[' + LIB.tamper + '] dlsym-guard + syscall-guard aktif');
  TAMPER_DONE = true;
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

/* Sanitasi /proc/self/maps: deteksi VGuard/tamperguard membaca maps dan
 * mencari baris berisi frida/gum/memfd/magisk/xposed. Kita catat fd yang
 * dibuka utk maps/smaps, lalu scrub baris indikator saat read(). Offset-free.
 */
var MAPS_FDS = {};   // fd -> 'maps' | 'status'
var MAPS_DONE = false;
function procKind(p) {
  if (!p) return null;
  if (/\/proc\/(self|\d+)\/(maps|smaps)$/.test(p)) return 'maps';
  if (/\/proc\/(self|\d+)\/(status|stat)$/.test(p) ||
      /\/proc\/(self|\d+)\/task\/(\d+)\/(status|stat)$/.test(p)) return 'status';
  return null;
}
function lineIsIndicator(line) {
  var t = line.toLowerCase();
  return (t.indexOf('frida') !== -1 || t.indexOf('gum') !== -1 ||
          t.indexOf('memfd:frida') !== -1 || t.indexOf('magisk') !== -1 ||
          t.indexOf('xposed') !== -1 || t.indexOf('linjector') !== -1);
}
function installMapsSanitizer() {
  if (MAPS_DONE) return; MAPS_DONE = true;
  // CATATAN: scrub /proc dilakukan di hook syscall() (hookConnectProbe),
  // karena deteksi memakai syscall@plt, bukan libc open/read. Di sini hanya
  // blok ptrace(PTRACE_TRACEME) anti-debug.
  // ptrace(PTRACE_TRACEME) anti-debug -> pura-pura sukses
  try {
    var pPtrace = getExport('libc.so', 'ptrace');
    Interceptor.attach(pPtrace, {
      onEnter: function (a) {
        if (a[0].toInt32() === 0) {
          log('proc', 'ptrace(PTRACE_TRACEME) diblok');
          this.blk = true;
        }
      },
      onLeave: function (r) { if (this.blk) r.replace(ptr(0)); }
    });
  } catch (e) {}
}



function installAntiRoot() {
  function hideOnOpen(name, pathIdx, retType) {
    Interceptor.attach(getExport('libc.so', name), {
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
    ['checkForSuFilesNative', 'findSuidSgidFiles', 'checkForVncSshTelnet', 'listPortUsing', 'scan_root']
      .forEach(function (n) {
        checks.enumerateExports().filter(function (s) { return s.name && s.name.indexOf(n) !== -1; })
          .forEach(function (s) {
            try {
              // cegah "curiga": laporkan tidak ada temuan
              Interceptor.attach(s.address, {
                onLeave: function (r) {
                  // jboolean -> false; jobject/jarray -> null
                  if (/checkForSuFilesNative|checkForVnc/.test(s.name)) r.replace(ptr(0));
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
    checks.enumerateExports()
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
// Dipanggil AWAL: hanya platform Conscrypt (selalu ada, tak butuh payload).
// Tangkap stacktrace saat app log "PIN ERROR"/"PROB" -> temukan method pin-check.
function hookPinLog() {
  Java.perform(function () {
    try {
      var L = Java.use('android.util.Log');
      // signature Android: println_native(int bufID, int priority, String tag, String msg)
      var ov = L.println_native.overload('int', 'int', 'java.lang.String', 'java.lang.String');
      ov.implementation = function (buf, prio, tag, msg) {
        try {
          var t = '' + tag, m = '' + msg;
          if (/PROB|PIN/i.test(t) || /PIN|pin/i.test(m)) {
            var st = L.getStackTraceString(Java.use('java.lang.Throwable').$new()).split('\n').slice(0, 22).join('\n');
            log('PINLOG', t + ' | ' + m + '\n' + st);
          }
        } catch (e) {}
        return ov.call(this, buf, prio, tag, msg);
      };
      log('PINLOG', 'Log.println_native(int,int,String,String) hooked');
    } catch (e) { log('PINLOG', 'hook err ' + e); }
  });
}

// Cetak Throwable asli yang sampai ke onError RxJava (lokasi pin gagal).
function hookRxOnError() {
  Java.perform(function () {
    ['Xe.g', 'Xe.b', 'D9.d'].forEach(function (cls) {
      try {
        var C = Java.use(cls);
        C.onError.overload('java.lang.Throwable').implementation = function (t) {
          try {
            var st = Java.use('android.util.Log').getStackTraceString(t).split('\n').slice(0, 28).join('\n');
            log('ONERR', cls + '.onError: ' + t + '\n' + st);
          } catch (e) {}
          return this.onError(t);
        };
        log('ONERR', 'hooked ' + cls + '.onError');
      } catch (e) { log('ONERR', 'skip ' + cls + ': ' + e); }
    });
  });
}

function installConscrypt() {
  Java.perform(function () {
    safe(function () {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      // checkTrustedRecursive(...) -> kembalikan list kosong = "tidak ada masalah"
      TMI.checkTrustedRecursive.overloads.forEach(function (o) {
        o.implementation = function () { return Java.use('java.util.ArrayList').$new(); };
      });
      log('ssl', 'conscrypt TrustManagerImpl -> accept-all');
    }, 'ssl.conscrypt');
    safe(function () {
      var H = Java.use('com.android.org.conscrypt.OkHostnameVerifier');
      // signature verify() beda-beda per Android; hook SEMUA overload -> true
      H.verify.overloads.forEach(function (o) { o.implementation = function () { return true; }; });
      log('ssl', 'conscrypt hostname -> true (' + H.verify.overloads.length + ' overload)');
    }, 'ssl.hostname');
  });
}

// OkHttp hanya ada SETELAH payload dex di-decrypt -> hook saat kelas muncul.
// Mengembalikan true bila sudah berhasil (untuk berhenti polling).
function tryHookOkHttp() {
  if (!(Java.available && Java.androidVersion)) return false;
  // OkHttp di-R8: CertificatePinner -> okhttp3.a (method b = check).
  // Cek apakah salah satu varian ada.
  var present = false;
  try { Java.use('okhttp3.a'); present = true; } catch (e) {}
  if (!present) { try { Java.use('okhttp3.CertificatePinner'); present = true; } catch (e) {} }
  if (!present) return false;

  Java.perform(function () {
    // Hook CertificatePinner.check -> no-op. Nama beda: obf (a#b) / normal (CertificatePinner#check).
    [['okhttp3.a', ['b', 'check', 'check$okhttp']],
     ['okhttp3.CertificatePinner', ['check', 'check$okhttp']]].forEach(function (pair) {
      try {
        var CP = Java.use(pair[0]);
        pair[1].forEach(function (mn) {
          try {
            var m = CP[mn];
            if (m && m.overloads) {
              m.overloads.forEach(function (o) { o.implementation = function () { /* pin check dibypass */ }; });
              log('ssl', pair[0] + '#' + mn + ' -> no-op (' + m.overloads.length + ' overload)');
            }
          } catch (e) {}
        });
      } catch (e) {}
    });
    safe(function () {
      var v = Java.use('okhttp3.internal.tls.OkHostnameVerifier');
      v.verify.overloads.forEach(function (o) { o.implementation = function () { return true; }; });
      log('ssl', 'OkHttp OkHostnameVerifier -> true (' + v.verify.overloads.length + ')');
    }, 'ssl.hostname');
  });
  return true;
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
// JANGAN override System.loadLibrary: memanggilnya dari bridge Frida membuat
// pencarian lib pindah ke system classloader -> "Library native-lib not found"
// -> SIGABRT. Cukup pantau modul native lewat polling (lihat boot()).
function installPackerTrace() {
  log('packer', 'loadLibrary tidak di-hook (pakai polling modul)');
}

/* ==================================================================
 * 6) WATCHDOG RACE — libtamperguard.so startNativeWatchdog memakai
 *    pthread_create + pthread_detach, lalu loop scan. Kita tandai
 *    semua thread baru, dan (opsional) TAHAN thread yang berasal dari
 *    modul tamperguard sampai user %resume. Juga trace dlopen agar
 *    timing load lib diketahui (hook native dipasang tepat saat lib load).
 * ================================================================== */
var HOLD_WATCHDOG = false;
try { HOLD_WATCHDOG = (typeof process !== 'undefined' && process.env &&
                      process.env.SIDIVA_HOLD === '1'); } catch (e) {}
var released = !HOLD_WATCHDOG;
var heldThreads = [];

// start-routine pengganti: langsung return (thread valid, tapi tak scan/abort)
var watchdogNoop = null;
function armWatchdogGate() {
  var pCreate = getExport('libc.so', 'pthread_create');
  try {
    watchdogNoop = new NativeCallback(function () { return ptr(0); }, 'pointer', ['pointer']);
  } catch (e) { return; }

  // pthread_create(pthread_t *thr, attr, start_routine, arg)
  Interceptor.attach(pCreate, {
    onEnter: function (a) {
      var start = a[2];
      var lib = null; try { lib = Process.findModuleByAddress(start); } catch (e) {}
      if (lib && lib.name && lib.name.indexOf('tamperguard') !== -1) {
        // GANTI start_routine -> no-op. Thread tetap valid (bs di-detach),
        // tapi body watchdog tak pernah jalan -> tak scan, tak abort.
        log('race', 'watchdog pthread_create start=' + start + ' -> di-noop');
        a[2] = watchdogNoop;
        this.tg = true;
      }
    },
    onLeave: function () {}
  });
  log('race', 'pthread_create gate armed (watchdog threads di-noop)');
}

function installDlopenTrace() {
  ['dlopen', 'android_dlopen_ext'].forEach(function (fn) {
    var p; try { p = getExport(null, fn); } catch (e) { return; }
    Interceptor.attach(p, {
      onEnter: function (a) { try { this.p = a[0].readCString(); } catch (e) { this.p = null; } },
      onLeave: function (r) {
        if (!this.p) return;
        if (/tamperguard|libchecks|vosWrapper|nativelib|native-lib/.test(this.p))
          log('dlopen', fn + '("' + this.p + '") -> ' + r);
        // JNI_OnLoad dipanggil ART SETELAH dlopen kembali -> netralkan tepat di sini
        if (/tamperguard/.test(this.p)) neutralizeTamperJNI();
      }
    });
  });
  // fallback: kalau sudah termuat sebelum hook dlopen terpasang
  neutralizeTamperJNI();
}

// resume watchdog lewat rpc.exports.release() / %resume (tak perlu global).

/* ==================================================================
 * 7) ANTI-KILL / DIAGNOSA: debuggable-mask + trace semua jalur "bunuh diri"
 *    - ApplicationInfo.FLAG_DEBUGGABLE di-mask (VGuard sering cek ini)
 *    - System.exit/Runtime.exit/Process.killProcess di-LOG dengan stacktrace
 *    - uncaught exception handler global utk lihat exception asli
 * ================================================================== */
// Opt-in (default OFF): hook exception/exit bisa memicu CheckJNI abort
// ("obj == null") di HP yang CheckJNI-nya aktif. Aktifkan via SIDIVA_TRACE=1.
var TRACE_ON = false;
try { TRACE_ON = (typeof process !== 'undefined' && process.env && process.env.SIDIVA_TRACE === '1'); } catch (e) {}
function installKillTrace() {
  if (!TRACE_ON) { log('kill', 'trace dimatikan (set SIDIVA_TRACE=1 utk diagnosa)'); return; }
  Java.perform(function () {
    // --- spoof debuggable (isDebuggable() bisa tak ada di beberapa API) ---
    safe(function () {
      var AI = Java.use('android.content.pm.ApplicationInfo');
      var m = AI.isDebuggable.overloads[0];
      m.implementation = function () { return false; };
      log('kill', 'ApplicationInfo.isDebuggable -> false');
    }, 'kill.debuggable');

    // --- trace System.exit / Runtime.exit / killProcess ---
    function traceExit(cls, meth, sigs) {
      safe(function () {
        var C = Java.use(cls);
        sigs.forEach(function (sig) {
          try {
            C[meth].overload.apply(C[meth], sig).implementation = function () {
              var st = Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Throwable').$new());
              log('kill', cls + '.' + meth + '(' + Array.prototype.join.call(arguments, ',') + ')\n' + st.split('\n').slice(0, 14).join('\n'));
              // JANGAN teruskan -> cegah exit. return default.
            };
          } catch (e) {}
        });
      }, 'kill.' + cls + '.' + meth);
    }
    traceExit('java.lang.System', 'exit', [['int']]);
    traceExit('java.lang.Runtime', 'exit', [['int']]);
    traceExit('java.lang.Runtime', 'halt', [['int']]);
    traceExit('android.os.Process', 'killProcess', [['int']]);

    // --- TANGKAP EXCEPTION ASLI yang memicu kill ---
    function dumpThrowable(tag, e) {
      try {
        var s = e ? e.toString() : 'null';
        var st = e ? Java.use('android.util.Log').getStackTraceString(e) : '';
        log('exc', tag + ' -> ' + s + '\n' + st.split('\n').slice(0, 20).join('\n'));
      } catch (x) { log('exc', tag + ' (gagal dump: ' + x + ')'); }
    }

    // 1) jalur final: RuntimeInit$KillApplicationHandler.uncaughtException(Thread, Throwable)
    safe(function () {
      var K = Java.use('com.android.internal.os.RuntimeInit$KillApplicationHandler');
      K.uncaughtException.overload('java.lang.Thread', 'java.lang.Throwable').implementation = function (t, e) {
        dumpThrowable('KillAppHandler', e);
        // jangan panggil aslinya -> cegah killProcess/System.exit
      };
      log('exc', 'hook RuntimeInit$KillApplicationHandler');
    }, 'exc.killapp');

    // 2) jalur awal: ThreadGroup.uncaughtException(Thread, Throwable) (dipanggil sblm so.r)
    safe(function () {
      var TG = Java.use('java.lang.ThreadGroup');
      TG.uncaughtException.overload('java.lang.Thread', 'java.lang.Throwable').implementation = function (t, e) {
        dumpThrowable('ThreadGroup<' + this.getName() + '>', e);
        try { return this.uncaughtException(t, e); } catch (x) {}  // teruskan
      };
      log('exc', 'hook ThreadGroup.uncaughtException');
    }, 'exc.tg');

    // 3) handler app obfuscated (so.r) — hook nanti saat payload termuat
    tryHookSoR();
  });
}

var SOR_DONE = false;
function tryHookSoR() {
  if (SOR_DONE) return true;
  Java.perform(function () {
    var r; try { r = Java.use('so.r'); } catch (e) { return; }
    try {
      r.uncaughtException.overload('java.lang.Thread', 'java.lang.Throwable').implementation = function (t, e) {
        try {
          var st = e ? Java.use('android.util.Log').getStackTraceString(e) : '';
          log('exc', 'so.r -> ' + (e ? e.toString() : 'null') + '\n' + st.split('\n').slice(0, 24).join('\n'));
        } catch (x) {}
        // telan: jangan diteruskan ke RuntimeInit kill
      };
      SOR_DONE = true;
      log('exc', 'hook so.r.uncaughtException');
    } catch (e) {}
  });
  return SOR_DONE;
}


/* ==================================================================
 * boot
 * ================================================================== */
function boot() {
  log('boot', 'SiDIVA bypass aktif');
  installConscrypt();          // platform TLS — aman dipanggil awal
  hookPinLog();                // tangkap stack pin-check saat "PIN ERROR"
  hookRxOnError();             // cetak Throwable asli (lokasi pin gagal)
  installMapsSanitizer();      // blok ptrace anti-debug (scrub /proc di syscall hook)
  installKillTrace();          // opt-in: trace System.exit/uncaught (SIDIVA_TRACE=1)
  installPackerTrace();
  installDlopenTrace();
  armWatchdogGate();
  // lib yang mungkin sudah dimuat saat shell di-load:
  installAntiFrida();
  installAntiRoot();
  installAntiTamper();

  // polling: hook native + OkHttp ketika muncul belakangan (payload decrypt)
  var seen = {};
  var okhttpDone = false;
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
    if (!TAMPER_DONE) neutralizeTamperJNI();   // safety-net kalau dlopen hook terlewat
    if (!SOR_DONE) { try { tryHookSoR(); } catch (e) {} }  // hook handler exception app
    if (!okhttpDone) { try { okhttpDone = tryHookOkHttp(); } catch (e) {} }
    if (Object.keys(seen).length >= 4 && okhttpDone) clearInterval(timer);
  }, 200);

  // hentikan polling setelah 60 dtk walau belum lengkap (jangan bocor)
  setTimeout(function () { clearInterval(timer); }, 60000);
}

setImmediate(function () {
  if (Java.available) { Java.perform(boot); }
  else { Java.perform(function () {}); boot(); }
});

rpc.exports = {
  release: function () { released = true; return 'released'; },
  held: function () { return heldThreads.length; }
};
