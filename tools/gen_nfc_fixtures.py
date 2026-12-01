#!/usr/bin/env python3
"""gen_nfc_fixtures.py — CoffeeSense test tags for tests/test_nfc.py (docs/nfc-plan.md §9.1, §9.4).

    python3 tools/gen_nfc_fixtures.py            (re)write tests/fixtures/nfc/
    python3 tools/gen_nfc_fixtures.py --check    exit 1 if tests/fixtures/nfc/ differs from what this script generates

Every fixture is generated here from a plaintext JSON and encrypted with a TEST key that is published right below.
The real CoffeeSense key is never used, never stored and never needed by this script: the helper looks the real key up
at run time on the owner's machine (nfc-plan §6). tests/hygiene.py checks that every ciphertext under
tests/fixtures/nfc/ decrypts under one of the published test keys, which proves no fixture was made with the real one.
Real tag dumps and real exports are never committed (CONTRIBUTING safety rules).

Layout of a fixture <name>:
  <name>.json  the plaintext exactly as encrypted (bytes; one case is deliberately not valid UTF-8)
  <name>.mct   MIFARE Classic Tool dump: sector 0 = UID/BCC/SAK/ATQA, payload from block 4 on (trailers skipped),
               zero-filled after it, every trailer = key A FFFFFFFFFFFF, access bits FF078069, key B FFFFFFFFFFFF
  cases.json   per fixture: the expected `merakiplus_nfc decode` event (uid "00000000"; pid = CRC-32 of the 320 bytes)

Pure Python AES-128 (no third-party library); --check also verifies it against FIPS-197 appendix C.1.
"""
import base64
import json
import pathlib
import sys
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXDIR = ROOT / "tests" / "fixtures" / "nfc"

# ---- the PUBLISHED test keys (not secret; anyone may use them to make test tags) --------------------------------------
TEST_KEY = b"MERAKIPLUS-TEST!"      # what the test stock binary / nfc.key carries
WRONG_KEY = b"MERAKIPLUS-WRONG"     # a second, different test key: a tag made with it must not decode
PUBLIC_TEST_KEYS = (TEST_KEY, WRONG_KEY)
UID = bytes.fromhex("3B9C11F0")


# ---- AES-128 (FIPS-197), CBC with PKCS#7 ------------------------------------------------------------------------------
def _gmul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return p


def _sbox():
    sb = [0] * 256
    for x in range(256):
        inv = 0
        if x:
            r, b, e = 1, x, 254
            while e:
                if e & 1:
                    r = _gmul(r, b)
                b = _gmul(b, b)
                e >>= 1
            inv = r
        s = inv
        for k in range(1, 5):
            s ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
        sb[x] = s ^ 0x63
    isb = [0] * 256
    for i, v in enumerate(sb):
        isb[v] = i
    return sb, isb


SB, ISB = _sbox()


def _expand(key):
    w = list(key)
    rc = 1
    for i in range(16, 176, 4):
        t = w[i - 4:i]
        if i % 16 == 0:
            t = [SB[t[1]] ^ rc, SB[t[2]], SB[t[3]], SB[t[0]]]
            rc = _gmul(rc, 2)
        w += [w[i - 16 + j] ^ t[j] for j in range(4)]
    return w


def aes_encrypt_block(key, blk):
    rk = _expand(key)
    s = [blk[i] ^ rk[i] for i in range(16)]
    for r in range(1, 11):
        s = [SB[v] for v in s]
        s = [s[((c + row) % 4) * 4 + row] for c in range(4) for row in range(4)]
        if r < 10:
            m = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                m += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3], a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                      a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3), _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
            s = m
        s = [s[i] ^ rk[r * 16 + i] for i in range(16)]
    return bytes(s)


def aes_decrypt_block(key, blk):
    rk = _expand(key)
    s = [blk[i] ^ rk[160 + i] for i in range(16)]
    for r in range(9, -1, -1):
        t = [0] * 16
        for c in range(4):
            for row in range(4):
                t[((c + row) % 4) * 4 + row] = s[c * 4 + row]
        s = [ISB[t[i]] ^ rk[r * 16 + i] for i in range(16)]
        if r:
            m = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                m += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                      _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                      _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                      _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
            s = m
    return bytes(s)


def cbc_encrypt(key, pt):
    """CoffeeSense: AES-128-CBC, IV = the key bytes, PKCS#7."""
    pad = 16 - len(pt) % 16
    pt += bytes([pad]) * pad
    prev, out = key, b""
    for i in range(0, len(pt), 16):
        prev = aes_encrypt_block(key, bytes(a ^ b for a, b in zip(pt[i:i + 16], prev)))
        out += prev
    return out


def cbc_decrypt(key, ct):
    prev, out = key, b""
    for i in range(0, len(ct) - len(ct) % 16, 16):
        out += bytes(a ^ b for a, b in zip(aes_decrypt_block(key, ct[i:i + 16]), prev))
        prev = ct[i:i + 16]
    return out


# ---- MIFARE Classic dump ----------------------------------------------------------------------------------------------
DATA_BLOCKS = [b for b in range(4, 64) if b % 4 != 3]
WINDOW = [b for b in range(4, 30) if b % 4 != 3]          # what stock (and Meraki+) reads: 20 blocks = 320 bytes


def mct(payload, uid=UID, sak=0x08):
    blocks = [bytes(16)] * 64
    bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
    blocks[0] = uid + bytes([bcc, sak, 0x04, 0x00]) + bytes(8)
    data = payload + bytes(-len(payload) % 16)
    for i in range(0, len(data), 16):
        blocks[DATA_BLOCKS[i // 16]] = data[i:i + 16]
    trailer = bytes.fromhex("FFFFFFFFFFFF" "FF078069" "FFFFFFFFFFFF")
    for s in range(16):
        blocks[s * 4 + 3] = trailer
    lines = []
    for s in range(16):
        lines.append(f"+Sector: {s}")
        lines += [blocks[s * 4 + k].hex().upper() for k in range(4)]
    return ("\n".join(lines) + "\n").encode()


def window_bytes(mct_text):
    """the 320 bytes a reader gets from blocks 4..29 of a .mct dump"""
    blk, sec, ln = {}, -1, 0
    for line in mct_text.decode().splitlines():
        if line.startswith("+Sector:"):
            sec, ln = int(line[8:]), 0
            continue
        blk[sec * 4 + ln] = bytes.fromhex(line.replace("-", "0"))
        ln += 1
    return b"".join(blk.get(b, bytes(16)) for b in WINDOW)


# ---- the cases ----------------------------------------------------------------------------------------------------------
BASE = {"gs": 12, "pw": 18, "bt": 93, "bw": 36, "n1": "Example Coffee", "n2": "Example Roaster", "el": "1200", "pr": "3",
        "ct": "1", "rl": "3", "bgn": "1.1.1", "o1": "Colombia", "o2": "", "o3": "", "f1": "Cocoa", "f2": "", "f3": ""}
NORM = {"gs": 12, "pw": 180, "bt": 93, "bw": 36, "n1": "Example Coffee", "n2": "Example Roaster", "o1": "Colombia", "o2": "",
        "o3": "", "f1": "Cocoa", "f2": "", "f3": "", "el": "1200", "pr": "3", "ct": "1", "rl": "3", "bgn": "1.1.1"}


def js(d):
    return json.dumps(d, separators=(",", ":"), ensure_ascii=False).encode()


def raw_obj(**over):
    """the plaintext with some members replaced by RAW JSON text (to write escapes, invalid UTF-8, nested values)"""
    parts = []
    for k, v in BASE.items():
        parts.append(b'"' + k.encode() + b'":' + (over[k] if k in over else json.dumps(v, ensure_ascii=False).encode()))
    return b"{" + b",".join(parts) + b"}"


def with_(d=None, **kw):
    r = dict(BASE if d is None else d)
    r.update(kw)
    return r


def norm(**kw):
    r = dict(NORM)
    for k, v in kw.items():
        if v is None:
            r.pop(k, None)
        else:
            r[k] = v
    return r


def cs(**kw):
    return {"kind": "cs", "cs": norm(**kw)}


def err(e):
    return {"kind": "classic", "err": e}


def _sized(n):
    """a valid 17-member plaintext of exactly n bytes (pads n1)"""
    d = with_(n1="")
    base = len(js(d))
    d["n1"] = "X" * (n - base)
    assert len(js(d)) == n
    return d


SHORT = {k: ("" if isinstance(v, str) else v) for k, v in BASE.items()}
CASES = [
    # name, plaintext (bytes) or payload override, key, expected decode event (without uid/pid)
    ("example", js(BASE), TEST_KEY, cs()),
    ("shuffled", js(dict(reversed(list(BASE.items())))), TEST_KEY, cs()),
    ("uppercase_names", js({k.upper(): v for k, v in BASE.items()}), TEST_KEY, cs()),
    ("trailing_garbage", js(BASE) + b"  xyz{\"a\":", TEST_KEY, cs()),
    ("leading_whitespace", b" \n\t" + js(BASE), TEST_KEY, cs()),
    ("missing_field", js({k: v for k, v in BASE.items() if k != "f3"}), TEST_KEY, err("fields")),
    ("number_as_string", js(with_(bt="93")), TEST_KEY, cs(bt=None)),
    ("fractional", raw_obj(gs=b"12.7", pw=b"18.85", bt=b"93.9", bw=b"36.6"), TEST_KEY, cs(gs=12, pw=188, bt=93, bw=36)),
    ("empty_text", js(with_(n1="00", n2="", pr="00", o1="00")), TEST_KEY, cs(n1="", n2="", pr="", o1="")),
    ("non_string_text", raw_obj(n1=b"5", o1=b"null", f1=b"true", el=b"1200"), TEST_KEY, cs(n1="", o1="", f1="", el="")),
    ("long_text", js(with_(SHORT, n1="A" * 80)), TEST_KEY,
     cs(n1="A" * 64, **{k: ("" if isinstance(v, str) else None) for k, v in BASE.items() if k not in ("n1", "gs", "pw", "bt", "bw")})),
    ("unicode_escapes", raw_obj(n1=b'"Caf\\u00e9 \\ud83d\\ude00"', o1="\"Ethiopia ÆØÅ\"".encode()), TEST_KEY,
     cs(n1="Café \U0001F600", o1="Ethiopia ÆØÅ")),
    ("control_text", raw_obj(f1=b'"  Cocoa\\t\\tnotes \\u0001 "'), TEST_KEY, cs(f1="Cocoa notes")),
    ("text_escape", raw_obj(n1=b'"a\\"b\\\\c"'), TEST_KEY, cs(n1='a"b\\c')),
    ("bad_codes", js(with_(el="12a0", pr="8", ct="2", rl="0")), TEST_KEY, cs(el="", pr="", ct="", rl="")),
    ("bgn_hostile", js(with_(bgn="../1.1")), TEST_KEY, cs(bgn="")),
    ("bgn_two_part", js(with_(bgn="9.4")), TEST_KEY, cs(bgn="9.4")),
    ("nested_value", raw_obj(o1=b'{"a":1}'), TEST_KEY, err("decode")),
    ("invalid_utf8", raw_obj(n1=b'"\xff\xfeX"'), TEST_KEY, cs(n1="")),
    ("negative", raw_obj(pw=b"-18"), TEST_KEY, cs(pw=None)),
    ("exponent", raw_obj(bw=b"3.6e1"), TEST_KEY, cs(bw=36)),
    ("out_of_range", raw_obj(gs=b"101", pw=b"31.0", bt=b"85", bw=b"100"), TEST_KEY, cs(gs=101, pw=310, bt=85, bw=100)),
    ("boundary_low", raw_obj(gs=b"0", pw=b"1.0", bt=b"90", bw=b"10"), TEST_KEY, cs(gs=0, pw=10, bt=90, bw=10)),
    ("boundary_high", raw_obj(gs=b"100", pw=b"30.9", bt=b"101", bw=b"99"), TEST_KEY, cs(gs=100, pw=309, bt=101, bw=99)),
    ("max_239", js(_sized(239)), TEST_KEY, cs(n1=_sized(239)["n1"][:64])),
    # 240 bytes of JSON encode to 344 characters, but the block the window loses is pure PKCS#7 padding, which stock does
    # not check either: the tag still decodes. Beyond 240 bytes the JSON itself is cut and the tag fails.
    ("exact_240", js(_sized(240)), TEST_KEY, cs(n1=_sized(240)["n1"][:64])),
    ("truncated_250", js(_sized(250)), TEST_KEY, err("decode")),
    ("wrong_key", js(BASE), WRONG_KEY, err("decode")),
    ("blank", ("payload", b""), None, err("decode")),
    ("bad_base64", ("payload", b"Zm9v!!!!" * 4), None, err("b64")),
    ("short_cipher", ("payload", base64.b64encode(bytes(range(8)))), None, err("b64")),
]


def build():
    out = {}
    manifest = {}
    for name, pt, key, exp in CASES:
        if isinstance(pt, tuple):
            payload, plain = pt[1], None
        else:
            plain = pt
            payload = base64.b64encode(cbc_encrypt(key, pt))
        m = mct(payload)
        if plain is not None:
            out[f"{name}.json"] = plain
        out[f"{name}.mct"] = m
        ev = {"ev": "tag", "uid": "00000000", **exp}
        if exp["kind"] == "cs":
            ev["pid"] = f"{zlib.crc32(window_bytes(m)) & 0xFFFFFFFF:08x}"
        manifest[name] = {"key": None if key is None else ("test" if key == TEST_KEY else "wrong"),
                          "payload_len": len(payload), "expect": ev}
    out["cases.json"] = (json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode()
    return out


def selfcheck():
    k = bytes(range(16))
    assert aes_encrypt_block(k, bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert aes_decrypt_block(k, bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")).hex() == "00112233445566778899aabbccddeeff"
    assert len(js(BASE)) == 192 and len(base64.b64encode(cbc_encrypt(TEST_KEY, js(BASE)))) == 280   # the reference's numbers
    assert len(base64.b64encode(cbc_encrypt(TEST_KEY, js(_sized(239))))) == 320
    assert len(base64.b64encode(cbc_encrypt(TEST_KEY, js(_sized(240))))) == 344
    assert len(base64.b64encode(cbc_encrypt(TEST_KEY, js(_sized(250))))) == 344


def main():
    selfcheck()
    files = build()
    if "--check" in sys.argv[1:]:
        bad = [n for n, b in files.items() if not (FIXDIR / n).is_file() or (FIXDIR / n).read_bytes() != b]
        extra = [p.name for p in FIXDIR.iterdir() if p.name not in files] if FIXDIR.is_dir() else []
        if bad or extra:
            print("tests/fixtures/nfc/ differs from tools/gen_nfc_fixtures.py: " + ", ".join(bad + extra))
            return 1
        print(f"nfc fixtures: {len(CASES)} cases, {len(files)} files OK")
        return 0
    FIXDIR.mkdir(parents=True, exist_ok=True)
    for n, b in files.items():
        (FIXDIR / n).write_bytes(b)
    print(f"wrote {len(files)} files to {FIXDIR.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
