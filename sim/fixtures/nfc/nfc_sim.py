#!/usr/bin/env python3
"""Full-chain stand-in for merakiplus_nfc in the SIM (scenario coffeesense_full_chain; docs/nfc-plan.md §9.2).

The UI starts this file as its NFC helper (ui_env MERAKIPLUS_NFC_BIN). It builds a mock root inside the sandbox — a
synthetic stock program that carries the published TEST key (tests/test_nfc.py mk_elf), gpio0 = 1, an empty /proc —
and runs the real helper's fake-reader TEST build (build/merakiplus_nfc_fake) with the UI's socket as stdin/stdout.
So the chain is the shipped code end to end: key lookup by symbol name -> chip model -> MIFARE READ of the .mct fixture
-> Base64 / AES / JSON -> event -> the UI's parser -> single-word frames on mcu_sim. No real key is involved.

MERAKIPLUS_NFC_SIM_TAGS: "<s>:<fixture.mct|-> ..." — seconds after start at which a tag is put on the reader / lifted.
"""
import os
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
FAKE = REPO / "build" / "merakiplus_nfc_fake"
FIX = REPO / "tests" / "fixtures" / "nfc"
sys.path.insert(0, str(REPO / "tests"))
import test_nfc  # noqa: E402  (mk_elf: a synthetic ELF with the TEST key)


def main():
    box = pathlib.Path(os.environ.get("MERAKIPLUS_SIM_ROOT", "/nonexistent"))
    if not FAKE.is_file() or not box.is_dir():
        sys.stderr.write(f"nfc_sim: {FAKE} or the sandbox is missing (./build.sh host)\n")
        return 2
    root = box / "nfc_root"
    for d in ("customer", "proc", "sys/class/gpio/gpio0", "new_customer/merakiplus"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "customer/demo_v9").write_bytes(test_nfc.mk_elf())
    (root / "sys/class/gpio/gpio0/value").write_text("1\n")
    slot = box / "nfc_slot"
    slot.write_text("")
    env = dict(os.environ, MERAKIPLUS_NFC_ROOT=str(root), MERAKIPLUS_NFC_TAG=str(slot))
    plan = []
    for item in os.environ.get("MERAKIPLUS_NFC_SIM_TAGS", "").split():
        s, _, f = item.partition(":")
        plan.append((float(s), "" if f == "-" else str(FIX / f)))
    child = subprocess.Popen([str(FAKE)], env=env)          # stdin/stdout = the UI's socket (inherited)
    t0 = time.monotonic()
    while child.poll() is None:
        while plan and time.monotonic() - t0 >= plan[0][0]:
            slot.write_text(plan.pop(0)[1])
        time.sleep(0.05)
    return child.returncode


if __name__ == "__main__":
    sys.exit(main())
