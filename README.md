# SiDIVA (`com.toko.xl`) — Bypass anti-tampering / SSL-pinning / anti-Frida

Hasil analisa: `jar` ini adalah packaging **V-Key** berlapis. Kode aplikasi asli
(`com.base.app.*`) + SDK proteksi (`com.vkey.*`) **TIDAK ada di dex**; semuanya
di-decrypt runtime oleh packer native lalu dijalankan sebagai bytecode
virtualisasi (VOS). Yang bisa di-patch statis hanya lapisan shell.

## Peta proteksi (dari binary)

| File | Peran | Titik bypass |
|------|-------|--------------|
| `libyfokegjkzo.so` | **Packer** V-Key DexObfuscator (AES-GCM + zlib). Decrypt `assets/tmp1580…`, `tmp2861…`, `tmp3025…` → `makeInMemoryDexElements`, dlopen `libnativelib.so` | Frida: hook `AAsset_read`/`inflate`/`makeInMemoryDexElements` untuk dump dex |
| `libchecks.so` | **VGuard RASP**: `scan_root`, `checkForSuFilesNative`, `findSuidSgidFiles`, `listPortUsing`, `checkForVncSshTelnet`, `FuncPtrCheck_validateFunctionPointer` (anti-hook) | name-hide `/su`,`magisk`; `validateFunctionPointer -> true` |
| `libtamperguard.so` | **Native watchdog** (`startNativeWatchdog`): scan `/proc/self/maps`, `status` (TracerPid), `/proc/net/tcp` (port 27042), string `frida`/`gum`/`ptrace`, lalu `triggerCrash` | netralkan `strstr`/`memmem` untuk needle indikator + replace `triggerCrash` |
| `libvosWrapperEx.so` | **VOS** (code virtualization) `VosWrapper.execute`, `vsl::AccessController::Check*` | jalankan di VM/emulator; tidak bisa di-rekonstruksi statis |
| `libnative-lib.so` | Native app asli (`com.base.app.*`) — key HMAC/SSL/secret | tidak dimuat sampai payload decrypt |
| `res/8GD.xml` | `network_security_config` → `cleartext=false`, trust **system only**, `debug-overrides` trust **user** | set `android:debuggable=true` → CA user dipercaya |

### SSL / cert pinning ditemukan
- Trust-anchor policy: `system` saja (kecuali `debug-overrides`).
- Dua **SHA-256 pin 32-byte** ter-hardcode di `libnative-lib.so`:
  `5ed0e2a7175fad6ca5cb74835235d08803f71cf3d75ef6e63dfe59ad9b23ec87`
  `908769e8d34477cc2cba0632c88605b22d7294c0840f78596d247c645b1afc0e`
- RSA-2048 public key (DER, 294B) untuk verifikasi signature/JWE.
- Method native terkait: `getSSLKey`, `getSSLKey2`, `RetrofitHelper_getSSLKey`,
  `HmacUtils_get*Key{Sig,Imei,Tms}`, `Constant_getCLientSecret`.

## Membuat APK bypass (repack)

```bash
# 1. decode
apktool d -f sidiva.apk -o sidiva_dec

# 2. set debuggable (membuka trust user-CA via debug-overrides)
#    edit AndroidManifest.xml <application ... android:debuggable="true">
#    (apktool menyimpan manifest sebagai teks)

# 3. TIDAK perlu ubah Application class: shell stub xrwwb.wbsry tetap memanggil
#    llvai() (decrypt payload). Jangan rename ke com.base.app.app.MrApplication.

# 4. build ulang & sign
apktool b sidiva_dec -o sidiva_patched.apk
zipalign -p 4 sidiva_patched.apk sidiva_aligned.apk
apksigner sign --ks my.keystore --ks-pass pass:android \
  --out sidiva_bypass.apk sidiva_aligned.apk
```

Cara cepat hanya "debuggable" (Membuka CA user untuk anti-SSL-pinning):

```bash
./make_debuggable.py sidiva.apk sidiva_debug.apk     # lihat skrip ini
```

> Jika V-Key memverifikasi package-name / signature APK (manifest `signature`),
> generate **keystore baru** akan ditolak oleh `SignatureCheck`. Alternatif:
> jalankan di device yang sudah di-root dan patch dex/manifest **in-place**
> lewat Frida (tanpa resign), atau pakai `objection patchapk --no-res` di atas
> emulator. Untuk banyak kasus, cukup **Frida spawn + bypass.js**.

## Jalankan bypass runtime (disarankan)

```bash
# device/emulator root, frida-server jalan
frida -U -f com.toko.xl -l bypass/README.md/../bypass.js --no-pause
```

`bypass.js` akan:
1. `System.loadLibrary` trace → tahu kapan `libnativelib.so` (payload) dimuat.
2. `strstr`/`memmem` name-hide → watchdog tak menemukan `frida`/`gum`/`/magisk`.
3. `open/openat/fopen/access/stat` hide `/su`,`magisk`, dll → anti-root lolos.
4. `validateFunctionPointer -> true` → anti-hook lolos.
5. `triggerCrash` di-replace no-op → watchdog boleh mendeteksi tapi tak crash.
6. TrustManager trust-all + `CertificatePinner.check` no-op + `OkHostnameVerifier -> true`.
7. Log nilai `getSSLKey`/`getEnckey`/`HmacUtils_get*` untuk membuktikan key terbaca.

## Catatan realistis

- **Kode bisnis (`com.base.app.*`) berjalan di VOS**, jadi bypass perilaku
  (mis. memaksa result) butuh hook pada bridge VOS (`gp.d`, `VosWrapper.execute`,
  `FeatureToggleManager`), bukan pada method Java biasa.
- `libtamperguard.so` adalah **watchdog thread** (`pthread_create`); hook harus
  terpasang **sebelum** watchdog berjalan. `bypass.js` memasangnya saat
  `JNI_OnLoad`/`loadLibrary` terdeteksi + polling 500ms.
- Jika watchdog memakai `dlsym` internal & `memmem` non-libc, tambahkan hook
  pada symbol milik `libtamperguard.so` (sudah disiapkan: replace `triggerCrash`).
- Emulator x86_64 didukung (semua lib punya varian `x86_64`). KVM tersedia di host.

## Menjalankan saat frida-server terdeteksi

Deteksi Frida datang dari 3 vektor: nama proses server (`frida-server`),
port default `27042`, dan string agent di maps/threads proses app.

1. **Rename server + port acak** (server tampak sebagai `fs`, bukan target scan):
   ```bash
   adb push frida-server /data/local/tmp/fs
   adb shell "su -c 'chmod 755 /data/local/tmp/fs'"
   adb shell "su -c '/data/local/tmp/fs -l 127.0.0.1:13337 &'"
   adb forward tcp:13337 tcp:13337
   frida -H 127.0.0.1:13337 -f com.toko.xl -l bypass.js --no-pause
   ```
   (vector string agent di dalam proses ditangani `bypass.js` — hook `strstr`/`memmem`.)

2. **Race watchdog** — `bypass.js` menambahkan `armWatchdogGate()`
   (hook `pthread_create` + `dlopen`): setiap thread yang start_routine-nya
   berasal dari `libtamperguard.so` ditandai; `dlopen` lib V-Key di-trace.
   Kalau watchdog menang balapan, jalankan dengan hold:
   ```bash
   SIDIVA_HOLD=1 frida -H 127.0.0.1:13337 -f com.toko.xl -l bypass.js --pause
   # tunggu log "watchdog thread ditandai ... DITAHAN"
   %resume
   ```
   Log normal: `[race] pthread_create gate armed`, `[dlopen] ...`, dan
   tidak ada `triggerCrash()`. `rpc.exports.release()` / `%resume` membuka gate.
