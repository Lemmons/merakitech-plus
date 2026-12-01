#!/usr/bin/env python3
"""check_no_vendor_key.py — maintainer-local leak check before pushing NFC work (docs/nfc-plan.md §9.4).

    python3 tools/check_no_vendor_key.py --stock /path/to/a/local/copy/of/demo_v9

Derives the CoffeeSense payload key from a LOCAL stock program with the documented method (nfc-plan §6.2: the ELF
symbols `key` and `iv`, structure-checked exactly like the helper) — in memory only — and searches the working tree
(tracked and untracked, not ignored), bin/ and build/ for it: raw bytes, hex (lower/upper, also with separators), Base64
at all three alignments, and C-array / escaped-string forms.

It prints ONLY "clean" or the paths that contain a form of the key, never the key or anything derived from it, and
exits 0 / 1 (2 = the stock program did not pass the structure check). The stock program itself is never part of the
repository; keep it outside the tree. This tool holds the method, not the key.
"""
import base64
import pathlib
import struct
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def derive(d):
    """nfc-plan §6.2 — returns the 16 bytes or None"""
    if len(d) < 52 or d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 1 or struct.unpack_from("<H", d, 18)[0] != 40:
        return None
    shoff, = struct.unpack_from("<I", d, 32)
    shes, shn = struct.unpack_from("<HH", d, 46)
    if shes != 40 or not 2 <= shn <= 128 or shoff + shn * 40 > len(d):
        return None
    S = [struct.unpack_from("<10I", d, shoff + i * 40) for i in range(shn)]
    tabs = [s for s in S if s[1] == 2]
    if len(tabs) != 1:
        return None
    st = tabs[0]
    if st[9] != 16 or st[6] >= shn or st[4] + st[5] > len(d):
        return None
    strt = S[st[6]]
    found, funcs = {}, set()
    for i in range(st[5] // 16):
        n, v, sz, info, _o, ndx = struct.unpack_from("<IIIBBH", d, st[4] + i * 16)
        if n >= strt[5]:
            continue
        end = d.find(b"\0", strt[4] + n, strt[4] + strt[5])
        if end < 0:
            continue
        name = d[strt[4] + n:end]
        if info & 15 == 2 and name in (b"decrypt_aes", b"app_nfc_thread"):
            funcs.add(name)
        if info & 15 == 1 and name in (b"key", b"iv"):
            if sz != 16 or (name in found and found[name][0] != v):
                return None
            found[name] = (v, ndx)
    if set(found) != {b"key", b"iv"} or len(funcs) != 2 or found[b"iv"][0] != found[b"key"][0] + 16:
        return None
    raw = []
    for nm in (b"key", b"iv"):
        v, ndx = found[nm]
        if not 0 < ndx < shn or S[ndx][1] != 1:
            return None
        addr, off, size = S[ndx][3], S[ndx][4], S[ndx][5]
        if not addr <= v <= addr + size - 16 or off + size > len(d):
            return None
        raw.append(d[off + v - addr:off + v - addr + 16])
    if raw[0] != raw[1] or len(set(raw[0])) == 1:
        return None
    return raw[0]


def forms(k):
    hx = k.hex()
    out = [k, hx.encode(), hx.upper().encode()]
    for sep in (" ", ":", "-", ", "):
        out += [sep.join(hx[i:i + 2] for i in range(0, 32, 2)).encode(), sep.join(hx[i:i + 2] for i in range(0, 32, 2)).upper().encode()]
    for a in (0, 1, 2):
        out.append(base64.b64encode(b"\0" * a + k)[((a + 2) // 3) * 4:((a + 16) // 3) * 4])
    for fmt in ("0x%02x", "0x%02X"):
        for sep in (",", ", "):
            out.append(sep.join(fmt % b for b in k).encode())
    out.append("".join("\\x%02x" % b for b in k).encode())
    out.append("".join("\\x%02X" % b for b in k).encode())
    out.append(",".join(str(b) for b in k).encode())
    out.append(", ".join(str(b) for b in k).encode())
    return [f for f in out if f]


def files():
    r = subprocess.run(["git", "ls-files", "-z", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True)
    paths = {ROOT / p for p in r.stdout.decode().split("\0") if p}
    for d in ("bin", "build"):
        if (ROOT / d).is_dir():
            paths |= {p for p in (ROOT / d).rglob("*") if p.is_file()}
    return sorted(p for p in paths if p.is_file())


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--stock":
        print(__doc__.strip().splitlines()[2].strip())
        return 2
    k = derive(pathlib.Path(sys.argv[2]).read_bytes())
    if k is None:
        print("the stock program did not pass the structure check (nfc-plan §6.2)")
        return 2
    fs = forms(k)
    del k
    hits = []
    for p in files():
        try:
            b = p.read_bytes()
        except OSError:
            continue
        if any(f in b for f in fs):
            hits.append(p.relative_to(ROOT).as_posix())
    if hits:
        for h in hits:
            print(h)
        return 1
    print("clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
