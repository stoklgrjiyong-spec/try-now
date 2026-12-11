#!/usr/bin/env python3
"""
make_debuggable.py — tambahkan android:debuggable="true" ke AndroidManifest.xml
di dalam APK, tanpa mengubah apa pun selain atribut itu.

Efek: network_security_config paket ini punya <debug-overrides> yang
mempercayai CA user -> cukup untuk bypass SSL-pinning level NSC. Untuk
pinning TrustManager/OkHttp tetap perlu bypass.js (Frida).

CATATAN: patch byte-level di binary XML ARSC. Jika versi Android/AAPT berbeda
menghasilkan manifest yang tidak standar, pakai apktool (lihat README) yang
lebih tahan banting.

Pemakaian:
    make_debuggable.py IN.apk OUT.apk
"""
import sys, struct, zipfile

ATTR_DEBUGGABLE = 0x0101000f  # android:debuggable resource id
NS_ANDROID = "http://schemas.android.com/apk/res/android"

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

def find_application_attr(axml):
    """Return (offset_of_attr_start, attr_size, ns, name, rawValue, type, data)
    untuk atribut pada tag <application>, atau None."""
    # AXML: header(8) + string pool ...
    # kita parse chunk ringan
    total = len(axml)
    o = 8
    # string pool
    if u16(axml, o) != 0x0001:
        raise RuntimeError("bukan string pool pertama")
    sp_size = u32(axml, o + 4)
    # skip string pool untuk ambil pool strings
    str_off = o
    strings = parse_string_pool(axml, str_off, sp_size)
    o += sp_size
    # resmap
    if u16(axml, o) == 0x0180:
        o += u32(axml, o + 4)
    # start of xml elements; walk tags
    while o < total:
        ctype = u16(axml, o)
        csize = u32(axml, o + 4)
        if ctype == 0x0102:  # START_TAG
            line = u32(axml, o + 8)
            ns_i = struct.unpack_from("<i", axml, o + 12)[0]
            name_i = struct.unpack_from("<i", axml, o + 16)[0]
            attr_start = o + 20 + u16(axml, o + 20)  # attrStart offset field? placeholder
            # Actually: after header (16) + line(4)+ns(4)+name(4) = offset 8+?
            # START_TAG chunk: header(8) + lineNumber(4) + ns(4) + name(4) + attributeStart(2)+attributeSize(2)+attributeCount(2)+idIndex(2)+classIndex(2)+styleIndex(2) = 8+4+4+4+12=36 -> attrs at o+36...
            axml_attr_start = o + 8 + 4 + 4 + 4 + u16(axml, o + 20)
            attr_count = u16(axml, o + 24)
            tag_name = strings[name_i] if 0 <= name_i < len(strings) else ""
            if tag_name == "application":
                for a in range(attr_count):
                    ap = axml_attr_start + a * 20
                    a_ns = struct.unpack_from("<i", axml, ap)[0]
                    a_name = struct.unpack_from("<i", axml, ap + 4)[0]
                    a_raw = struct.unpack_from("<i", axml, ap + 8)[0]
                    a_type = axml[ap + 15]
                    a_data = u32(axml, ap + 16)
                    # name index resolve
                    nm = strings[a_name] if 0 <= a_name < len(strings) else ""
                    if nm == "debuggable":
                        return ("exists", ap, a_data)
                return ("absent", axml_attr_start, attr_count, o)
        o += csize
    return None

def parse_string_pool(axml, off, size):
    count = u32(axml, off + 8)
    flags = u32(axml, off + 16)
    strings_start = u32(axml, off + 20)
    utf8 = (flags & 0x100) != 0
    offsets = [u32(axml, off + 28 + i * 4) for i in range(count)]
    out = []
    base = off + strings_start
    for so in offsets:
        p = base + so
        if utf8:
            # skip utf16 len
            p2 = p
            n = axml[p2]; p2 += 1
            if n & 0x80: p2 += 1
            n = axml[p2]; p2 += 1
            if n & 0x80: p2 += 1
            end = axml.index(b"\x00", p2)
            out.append(axml[p2:end].decode("utf-8", "replace"))
        else:
            n = u16(axml, p); p += 2
            if n & 0x8000: n = ((n & 0x7FFF) << 16) | u16(axml, p); p += 2
            out.append(axml[p:p + n * 2].decode("utf-16-le", "replace"))
    return out

def patch(axml):
    # NOTE: menambah atribut baru mengubah ukuran chunk; versi sederhana ini
    # hanya mendukung bila attribut sudah ada (set data=0xFFFFFFFF/true).
    # Jika tidak ada, kita sisipkan dengan menulis ulang chunk (advanced).
    info = find_application_attr(axml)
    if not info:
        raise RuntimeError("tag <application> tidak ditemukan")
    if info[0] == "exists":
        ap, data = info[1], info[2]
        b = bytearray(axml)
        # set typed value: type=INT_BOOLEAN(0x12), data=1
        b[ap + 15] = 0x12
        struct.pack_into("<I", b, ap + 16, 1)
        return bytes(b), True
    else:
        raise RuntimeError("attribut debuggable belum ada; pakai apktool (insert attribute)")

def main():
    if len(sys.argv) != 3:
        print(__doc__); sys.exit(1)
    src, dst = sys.argv[1], sys.argv[2]
    zin = zipfile.ZipFile(src)
    man = zin.read("AndroidManifest.xml")
    new, ok = patch(man)
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for it in zin.infolist():
            data = new if it.filename == "AndroidManifest.xml" else zin.read(it.filename)
            zout.writestr(it, data)
    print("[+] tulis", dst, "(debuggable diset)" if ok else "")
    print("[!] perlu re-sign: java -jar uber-apk-signer.jar -a", dst)

if __name__ == "__main__":
    main()
