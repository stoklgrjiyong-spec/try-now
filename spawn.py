#!/usr/bin/env python3
"""
spawn.py — kendalikan Frida spawn pra-siap untuk app ter-pack (SiDIVA).
Menghindari batas tunggu "waiting for app to launch" milik frida CLI:
kita spawn (suspended) -> attach -> load bypass.js -> resume setelah jeda.

Pemakaian:
    pip install frida
    python spawn.py 127.0.0.1:13337 com.toko.xl bypass.js [delay_detik]

Tanpa argumen -> default di bawah. Delay default 3 dtk (biar payload
ter-decrypt dulu sebelum resume; naikkan kalau app masih kecepatan).
"""
import sys, time, frida

DEVICE  = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:13337"
PKG     = sys.argv[2] if len(sys.argv) > 2 else "com.toko.xl"
SCRIPT  = sys.argv[3] if len(sys.argv) > 3 else "bypass.js"
DELAY   = float(sys.argv[4]) if len(sys.argv) > 4 else 3.0

def main():
    mgr = frida.get_device_manager()
    dev = mgr.add_remote_device(DEVICE)
    code = open(SCRIPT, "r", encoding="utf-8").read()

    # 1) bunuh instance lama (kalau ada) supaya tak bentrok
    try:
        dev.kill(PKG)
        time.sleep(0.5)
    except Exception:
        pass

    print("[*] spawn %s ..." % PKG)
    pid = dev.spawn([PKG])
    print("[*] pid =", pid)

    session = dev.attach(pid)
    script = session.create_script(code)
    script.load()
    print("[*] bypass.js loaded; resume dalam %.1fs ..." % DELAY)
    time.sleep(DELAY)

    dev.resume(pid)
    print("[*] resumed. (Ctrl+C untuk keluar)")

    # tangkap pesan script
    def _on_message(msg, data):
        print("[frida]", msg)
    script.on("message", _on_message)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] detach")
        try: session.detach()
        except Exception: pass

if __name__ == "__main__":
    main()
