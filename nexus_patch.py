#!/usr/bin/env python3
# NexusIOS.dylib - テスト用ファイル
# 使い方: python3 nexus_patch.py NexusIOS.dylib NexusIOS_patched.dylib
import struct, sys

RET1 = bytes.fromhex("20008052c0035fd6")   # mov w0,#1 ; ret
RET0 = bytes.fromhex("00008052c0035fd6")   # mov w0,#0 ; ret

def die(m): sys.exit("[-] " + m)

def main():
    if len(sys.argv) < 3: die("usage: nexus_patch.py <in.dylib> <out.dylib>")
    d = bytearray(open(sys.argv[1], "rb").read())
    if struct.unpack_from("<I", d, 0)[0] != 0xFEEDFACF: die("not a 64bit Mach-O")
    ncmds, _ = struct.unpack_from("<II", d, 16)
    off, seg, sect = 32, {}, {}
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", d, off)
        if cmd == 0x19:
            nm = d[off+8:off+24].split(b"\0")[0].decode()
            vm, vs, fo, fs = struct.unpack_from("<QQQQ", d, off+24)
            seg[nm] = (vm, fo, fs)
            ns = struct.unpack_from("<I", d, off+64)[0]
            p = off + 72
            for _ in range(ns):
                sn = d[p:p+16].split(b"\0")[0].decode()
                a, s = struct.unpack_from("<QQ", d, p+32)
                o = struct.unpack_from("<I", d, p+48)[0]
                sect[sn] = (a, s, o); p += 80
        off += sz

    tv, to, _ = seg["__TEXT"]
    v2o = lambda v: v - tv + to
    def deref(v): return struct.unpack_from("<Q", d, v2o(v))[0] & 0xFFFFFFFFF
    def cstr(v):
        o = v2o(v); return bytes(d[o:d.index(b"\0", o)])

    ca, cs, _ = sect["__objc_classlist"]
    hits = {}
    for i in range(cs // 8):
        cls = deref(ca + i * 8)
        if not cls: continue
        ro = deref(cls + 0x20)
        if cstr(deref(ro + 0x18)) != b"NXLicenseSession": continue
        ml = deref(ro + 0x20)
        if not ml: continue
        mlo = v2o(ml)
        ent = struct.unpack_from("<I", d, mlo)[0] & 0xFFFF
        cnt = struct.unpack_from("<I", d, mlo + 4)[0]
        for j in range(cnt):
            eo = mlo + 8 + j * ent
            if ent == 24:
                sel = cstr(struct.unpack_from("<Q", d, eo)[0] & 0xFFFFFFFFF)
                imp = struct.unpack_from("<Q", d, eo + 16)[0] & 0xFFFFFFFFF
            else:  # relative method list
                sel = cstr(eo + 0 + struct.unpack_from("<i", d, eo)[0])
                imp = (eo + 16 + struct.unpack_from("<i", d, eo + 16)[0]) - to + tv
            if sel in (b"active", b"busy"): hits[sel] = v2o(imp)
        break

    if b"active" not in hits: die("active not found (class walk failed)")
    for name, patch in ((b"active", RET1), (b"busy", RET0)):
        if name in hits:
            d[hits[name]:hits[name]+8] = patch
            print("[+] %-7s -> file offset 0x%X" % (name.decode(), hits[name]))

    open(sys.argv[2], "wb").write(d)
    print("[+] written:", sys.argv[2])

main()