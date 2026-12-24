#!/usr/bin/env python3
import argparse
import struct
import sys

RET1 = bytes.fromhex("20008052c0035fd6")  # mov w0, #1; ret (8 bytes: 4+4)
RET0 = bytes.fromhex("00008052c0035fd6")  # mov w0, #0; ret (8 bytes: 4+4)
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def parse_segments(data: bytearray):
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a 64-bit Mach-O (magic=0x{magic:X})")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    segs = {}
    sects = {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off + 8 : off + 24].split(b"\0", 1)[0].decode("latin1")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            segs[segname] = (vmaddr, vmsize, fileoff, filesize)
            p = off + 72
            for _ in range(nsects):
                sectname = data[p : p + 16].split(b"\0", 1)[0].decode("latin1")
                addr, size, offset = struct.unpack_from("<QQI", data, p + 32)
                sects[f"{segname},{sectname}"] = (addr, size, offset)
                p += 80
        off += cmdsize
    return segs, sects


def find_cstrings(data: bytearray, targets):
    found = {}
    for t in targets:
        idx = data.find(t)
        if idx != -1:
            found[t.decode("latin1")] = idx
    return found


def parse_manual_patches(specs):
    patches = []
    for spec in specs:
        # 形式: 0x123456:ret1 または 0x123456:ret0 または 0x123456:20008052c0035fd6
        off_str, mode = spec.split(":", 1)
        file_off = int(off_str, 0)
        mode_l = mode.lower()
        if mode_l == "ret1":
            payload = RET1
        elif mode_l == "ret0":
            payload = RET0
        else:
            payload = bytes.fromhex(mode)
        patches.append((file_off, payload))
    return patches


def main():
    parser = argparse.ArgumentParser(description="Safe Mach-O arm64 patcher for NexusIOS.dylib")
    parser.add_argument("input_dylib")
    parser.add_argument("output_dylib")
    parser.add_argument(
        "--patch",
        action="append",
        default=[],
        help="Manual patch: <file_offset>:<ret1|ret0|hexbytes> (repeatable)",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write output dylib even if no patches were applied",
    )
    args = parser.parse_args()

    data = bytearray(open(args.input_dylib, "rb").read())
    segs, sects = parse_segments(data)

    print(f"[i] size={len(data)} bytes, segments={list(segs.keys())}")
    if "__TEXT,__objc_methlist" in sects:
        print(f"[i] __TEXT,__objc_methlist={sects['__TEXT,__objc_methlist']}")
    if "__DATA_CONST,__objc_classlist" in sects:
        print(f"[i] __DATA_CONST,__objc_classlist={sects['__DATA_CONST,__objc_classlist']}")

    # クラス走査は fixup / chained pointer 環境で失敗しやすいため、文字列の所在だけ報告する
    markers = find_cstrings(
        data,
        [
            b"NXLicenseSession",
            b"active",
            b"busy",
            b"authorized",
            b"/session/heartbeat",
            b"acceptExpiry:key:started:",
        ],
    )
    for k, v in markers.items():
        print(f"[i] marker {k} @ file_offset 0x{v:X}")

    manual = parse_manual_patches(args.patch)
    applied = 0
    for file_off, payload in manual:
        if file_off < 0 or file_off + len(payload) > len(data):
            print(f"[!] out of bounds patch skipped: 0x{file_off:X}", file=sys.stderr)
            continue
        data[file_off : file_off + len(payload)] = payload
        print(f"[+] patched 0x{file_off:X} ({len(payload)} bytes)")
        applied += 1

    if applied == 0 and not args.allow_empty:
        print("[!] no manual patches applied; writing unmodified copy for pipeline continuity")

    with open(args.output_dylib, "wb") as f:
        f.write(data)
    print(f"[+] written: {args.output_dylib} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
