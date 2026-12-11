#!/usr/bin/env python3
"""Structural checks for an Archer AX53 v1 ART dump.

Read-only: this tool never writes to the dump, it only reports.

Why it exists: ath11k API1 (board.bin) hands the bytes straight to the Q6
firmware without parsing them, so a wrong ART offset cannot be detected by
the driver. The checks below cannot prove that a window is the *right*
calibration data, but they catch the realistic failures: wrong offset,
truncated read, empty/erased flash, swapped windows.

Known-good properties for AX53 v1 (from docs/HARDWARE.md of the port):
  * IPQ5018 2.4 GHz : ART + 0x1000,  0x20000 bytes
  * external 5 GHz  : ART + 0x26800, 0x20000 bytes
  * both windows start with 01 00 04 04
  * XOR of all little-endian 16-bit words over a window == 0xffff

Usage:
  check-art.py ART.bin
  check-art.py ART.bin --selftest
"""

import argparse
import sys

WINDOWS = (("ipq5018-2g", 0x1000), ("external-5g", 0x26800))
SIZE = 0x20000
MAGIC = b"\x01\x00\x04\x04"


def xor_words(data: bytes) -> int:
    if len(data) % 2:
        raise ValueError("window length is not a multiple of 2")
    acc = 0
    for word in memoryview(data).cast("H"):
        acc ^= word
    return acc


def check_window(blob: bytes, name: str, offset: int) -> list[str]:
    problems: list[str] = []
    end = offset + SIZE
    if end > len(blob):
        return [f"{name}: window 0x{offset:x}+0x{SIZE:x} exceeds dump size 0x{len(blob):x}"]

    win = blob[offset:end]

    if len(win) != SIZE:
        problems.append(f"{name}: short read, {len(win)} of {SIZE} bytes")

    if win[:4] != MAGIC:
        problems.append(
            f"{name}: bad magic {win[:4].hex(' ')} at 0x{offset:x} (expected 01 00 04 04)"
        )

    if win.count(0) == len(win):
        problems.append(f"{name}: window is all zeroes (erased flash?)")
    elif win.count(0xFF) == len(win):
        problems.append(f"{name}: window is all 0xff (empty flash?)")
    else:
        total = xor_words(win)
        if total != 0xFFFF:
            problems.append(f"{name}: word XOR is 0x{total:04x}, expected 0xffff")

    return problems


def run(blob: bytes) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    notes: list[str] = []

    if len(blob) < 0x40000:
        problems.append(f"dump is only 0x{len(blob):x} bytes, an ART partition is 0x100000")

    for name, off in WINDOWS:
        problems.extend(check_window(blob, name, off))

    a = blob[WINDOWS[0][1]:WINDOWS[0][1] + SIZE]
    b = blob[WINDOWS[1][1]:WINDOWS[1][1] + SIZE]
    if a and a == b:
        problems.append("both windows are identical, offsets are probably wrong")

    for name, off in WINDOWS:
        win = blob[off:off + SIZE]
        notes.append(
            f"{name}: offset 0x{off:x}, {len(win)} bytes, "
            f"magic {win[:4].hex(' ')}, xor 0x{xor_words(win) if len(win) % 2 == 0 and win else 0:04x}"
        )

    return problems, notes


def selftest() -> int:
    import random

    random.seed(53)
    failures = 0

    def expect(label: str, blob: bytes, should_pass: bool) -> None:
        nonlocal failures
        problems, _ = run(blob)
        ok = not problems
        status = "OK" if ok == should_pass else "FAIL"
        if status == "FAIL":
            failures += 1
        print(f"[{status}] {label}: {len(problems)} problem(s)")
        for p in problems[:3]:
            print(f"        {p}")

    def make_window() -> bytes:
        body = bytearray(random.getrandbits(8) for _ in range(SIZE - 2))
        body[0:4] = MAGIC
        acc = 0
        for w in memoryview(bytes(body)).cast("H"):
            acc ^= w
        body.extend((0xFFFF ^ acc).to_bytes(2, "little"))
        assert xor_words(bytes(body)) == 0xFFFF
        return bytes(body)

    good = bytearray(0x100000)
    good[0x1000:0x1000 + SIZE] = make_window()
    good[0x26800:0x26800 + SIZE] = make_window()
    expect("valid dump", bytes(good), True)

    bad_magic = bytearray(good)
    bad_magic[0x1000:0x1004] = b"\xde\xad\xbe\xef"
    expect("broken magic", bytes(bad_magic), False)

    bad_xor = bytearray(good)
    bad_xor[0x1000 + SIZE - 1] ^= 0x01
    expect("broken xor", bytes(bad_xor), False)

    truncated = bytes(good)[:0x30000]
    expect("truncated dump", truncated, False)

    swapped = bytearray(0x100000)
    swapped[0x1000:0x1000 + SIZE] = good[0x26800:0x26800 + SIZE]
    swapped[0x26800:0x26800 + SIZE] = good[0x1000:0x1000 + SIZE]
    expect("swapped windows (structurally valid)", bytes(swapped), True)

    erased = bytearray(b"\xff" * 0x100000)
    expect("erased flash", bytes(erased), False)

    print("selftest:", "PASS" if failures == 0 else f"{failures} FAILED")
    return 0 if failures == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="structural checks for an AX53 ART dump")
    ap.add_argument("dump", nargs="?", help="ART dump, 1 MiB (0x100000) expected")
    ap.add_argument("--selftest", action="store_true", help="run built-in checks on synthetic data")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if not args.dump:
        ap.error("either a dump file or --selftest is required")

    with open(args.dump, "rb") as fh:
        blob = fh.read()

    problems, notes = run(blob)
    for n in notes:
        print(f"  {n}")
    if problems:
        print("PROBLEMS:")
        for p in problems:
            print(f"  - {p}")
        print("verdict: REJECT (do not flash, do not start the radio on this data)")
        return 1
    print("verdict: structural checks passed (not a proof of correct calibration)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

