#!/usr/bin/env python3
# nexus_patch.py - NXLicenseSession / crypto チェックを常に true に潰す
# usage: python3 nexus_patch.py NexusIOS.dylib NexusIOS_patched.dylib
import struct, sys

RET1 = bytes.fromhex("20008052c0035fd6")   # mov w0,#1 ; ret
RET0 = bytes.fromhex("00008052c0035fd6")   # mov w0,#0 ; ret

CLASS = b"NXLicenseSession"

# 常に true にするメソッド（この順に探し、見つかったものは全部潰す）
TRUE_SELECTORS = (b"session/heartbeat", b"heartbeat")
# 上のどちらも無いときだけ使うフォールバック（戻り値がオブジェクトの可能性あり）
FALLBACK_SELECTORS = (b"session", b"active", b"isActive")
# 常に false にするメソッド
FALSE_SELECTORS = (b"busy",)

# 常に true にする C 関数
TRUE_SYMBOLS = (b"_crypto_eddsa_check", b"_crypto_verify")

def die(m): sys.exit("[-] " + m)

def main():
    if len(sys.argv) < 3: die("usage: nexus_patch.py <in.dylib> <out.dylib>")
    d = bytearray(open(sys.argv[1], "rb").read())
    if len(d) < 32 or struct.unpack_from("<I", d, 0)[0] != 0xFEEDFACF:
        die("not a 64bit Mach-O")
    ncmds, _ = struct.unpack_from("<II", d, 16)

    seg, sect = {}, {}
    symoff = nsyms = stroff = 0
    off = 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", d, off)
        if cmd == 0x19:                       # LC_SEGMENT_64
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
        elif cmd == 0x2:                      # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", d, off+8)
        off += sz

    if "__TEXT" not in seg: die("no __TEXT segment")
    tv, to, _ = seg["__TEXT"]
    def v2o(v): return v - tv + to
    def deref(v): return struct.unpack_from("<Q", d, v2o(v))[0] & 0xFFFFFFFFF
    def cstr(v):
        o = v2o(v); return bytes(d[o:d.index(b"\0", o)])
    def in_text(o): return to <= o < to + seg["__TEXT"][2]

    patched = []

    def patch(vaddr, data, label):
        o = v2o(vaddr)
        if not in_text(o): die("%s: vaddr 0x%X outside __TEXT" % (label, vaddr))
        if o & 3: die("%s: unaligned vaddr 0x%X" % (label, vaddr))
        if bytes(d[o:o+len(data)]) == data:
            print("[=] %-24s already patched" % label); return
        d[o:o+len(data)] = data
        patched.append(label)
        print("[+] %-24s -> file offset 0x%X" % (label, o))

    # ---- ObjC メソッド ----
    if "__objc_classlist" in sect:
        ca, cs, _ = sect["__objc_classlist"]
        hits = {}
        for i in range(cs // 8):
            cls = deref(ca + i * 8)
            if not cls: continue
            try: ro = deref(cls + 0x20)
            except struct.error: continue
            if cstr(deref(ro + 0x18)) != CLASS: continue
            ml = deref(ro + 0x20)
            if not ml: continue
            mlo = v2o(ml)
            raw = struct.unpack_from("<I", d, mlo)[0]
            relative = bool(raw & 0x80000000)
            ent = raw & 0xFFFF
            if not ent: continue
            cnt = struct.unpack_from("<I", d, mlo + 4)[0]
            for j in range(cnt):
                eo = mlo + 8 + j * ent
                try:
                    if relative:            # 12 byte entries: name/types/imp (int32)
                        sel = cstr((eo - to + tv) + struct.unpack_from("<i", d, eo)[0])
                        imp = (eo - to + tv) + 8 + struct.unpack_from("<i", d, eo + 8)[0]
                    else:                   # 24 byte entries: name(8)/types(8)/imp(8)
                        sel = cstr(struct.unpack_from("<Q", d, eo)[0] & 0xFFFFFFFFF)
                        imp = struct.unpack_from("<Q", d, eo + 16)[0] & 0xFFFFFFFFF
                except struct.error: continue
                hits[sel] = imp

        found_true = [s for s in TRUE_SELECTORS if s in hits]
        if not found_true:
            print("[!] session/heartbeat も heartbeat も無し -> フォールバック")
            found_true = [s for s in FALLBACK_SELECTORS if s in hits]
        for s in found_true: patch(hits[s], RET1, s.decode())
        for s in FALSE_SELECTORS:
            if s in hits: patch(hits[s], RET0, s.decode())
        if not found_true and not any(s in hits for s in FALSE_SELECTORS):
            print("[!] %s に該当メソッドが見つからず" % CLASS.decode())
    else:
        print("[!] __objc_classlist なし (ObjC 側スキップ)")

    # ---- C 関数 (_crypto_eddsa_check / _crypto_verify) ----
    if symoff and nsyms:
        found = set()
        for i in range(nsyms):
            eo = symoff + i * 16
            n_strx = struct.unpack_from("<I", d, eo)[0]
            n_type = d[eo+4]
            n_value = struct.unpack_from("<Q", d, eo+8)[0]
            if (n_type & 0x0E) != 0x0E: continue      # N_SECT のみ
            name = bytes(d[stroff+n_strx:d.index(b"\0", stroff+n_strx)])
            if name in TRUE_SYMBOLS and name not in found:
                found.add(name); patch(n_value, RET1, name.decode())
        for s in TRUE_SYMBOLS:
            if s not in found: print("[!] シンボル %s が見つからず" % s.decode())
    else:
        print("[!] LC_SYMTAB なし (strip 済み？ シンボル側スキップ)")

    if not patched: die("何もパッチできなかった")
    open(sys.argv[2], "wb").write(d)
    print("[+] written: %s (%d site%s)" % (sys.argv[2], len(patched), "" if len(patched) == 1 else "s"))

main()
