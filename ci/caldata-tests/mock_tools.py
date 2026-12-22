#!/usr/bin/env python3
"""Minimal mock implementations of dd/hexdump for shell-logic tests.

These mocks are NOT BusyBox and do not test BusyBox option parsing or MTD
char-device semantics. They exist only so the candidate shell script can be
executed with synthetic data on a host without dd/hexdump (e.g. Windows
MinGit) while still exercising the exact candidate shell control flow.

Commands:
  mock_tools.py dd if=... of=... bs=... skip=... count=...
  mock_tools.py hexdump -v -n 4 -e FORMAT FILE

Environment controls (test-only):
  MOCK_DD_MODE=fail           -> exit 1 without writing
  MOCK_DD_MODE=partial_fail   -> write a few bytes, then exit 1
  MOCK_DD_MODE=truncate       -> write only MOCK_DD_TRUNCATE bytes, exit 0
  MOCK_DD_MODE=short_read     -> read fewer blocks (simulated short target)
  MOCK_DD_BARRIER_DIR=dir     -> touch ready.<id>, wait for go file
  MOCK_DD_ID=id               -> barrier id
  MOCK_HEXDUMP_FAIL=1         -> exit 1 without output
"""

import os
import pathlib
import sys
import time


def parse_kv(args):
    out = {}
    for a in args:
        if "=" in a:
            k, v = a.split("=", 1)
            out[k] = v
    return out


def do_dd(args):
    kv = parse_kv(args)
    src = pathlib.Path(kv.get("if", ""))
    dst = pathlib.Path(kv.get("of", ""))
    bs = int(kv.get("bs", "512"))
    skip = int(kv.get("skip", "0"))
    count = int(kv.get("count", "0"))
    mode = os.environ.get("MOCK_DD_MODE", "ok")

    barrier = os.environ.get("MOCK_DD_BARRIER_DIR")
    if barrier:
        bdir = pathlib.Path(barrier)
        bdir.mkdir(parents=True, exist_ok=True)
        ident = os.environ.get("MOCK_DD_ID", str(os.getpid()))
        (bdir / ("ready." + ident)).write_text("ready\n", encoding="ascii")
        go = bdir / "go"
        # Deterministic barrier: wait for the driver to release all processes.
        deadline = time.time() + 30
        while not go.exists():
            if time.time() > deadline:
                print("mock dd: barrier timeout", file=sys.stderr)
                return 1
            time.sleep(0.01)

    if mode == "fail":
        print("mock dd: simulated failure", file=sys.stderr)
        return 1

    try:
        data = src.read_bytes()
    except OSError as exc:
        print(f"mock dd: cannot read source: {exc}", file=sys.stderr)
        return 1

    start = skip * bs
    length = count * bs
    if mode == "short_read":
        length = max(0, min(length, 123))
    chunk = data[start:start + length]
    if mode == "truncate":
        n = int(os.environ.get("MOCK_DD_TRUNCATE", "123"))
        chunk = chunk[:n]
    if mode == "partial_fail":
        chunk = chunk[:min(len(chunk), 100)]
        try:
            dst.write_bytes(chunk)
        except OSError:
            pass
        print("mock dd: simulated partial write failure", file=sys.stderr)
        return 1

    try:
        dst.write_bytes(chunk)
    except OSError as exc:
        print(f"mock dd: cannot write target: {exc}", file=sys.stderr)
        return 1
    return 0


def do_hexdump(args):
    if os.environ.get("MOCK_HEXDUMP_FAIL") == "1":
        return 1
    if "MOCK_HEXDUMP_OUTPUT" in os.environ:
        print(os.environ["MOCK_HEXDUMP_OUTPUT"])
        return 0
    files = [a for a in args if not a.startswith("-") and not a.startswith("1/")]
    # FORMAT argument may be `1/1 "%02x"`; last non-option is file.
    if not files:
        print("mock hexdump: missing file", file=sys.stderr)
        return 1
    path = pathlib.Path(files[-1])
    n = 4
    for i, a in enumerate(args):
        if a == "-n" and i + 1 < len(args):
            n = int(args[i + 1], 0)
    try:
        data = path.read_bytes()[:n]
    except OSError as exc:
        print(f"mock hexdump: cannot read: {exc}", file=sys.stderr)
        return 1
    # The candidate asks for 1/1 "%02x" (byte-by-byte, no separators).
    print("".join(f"{b:02x}" for b in data))
    return 0


def main():
    if len(sys.argv) < 2:
        print("usage: mock_tools.py dd|hexdump ...", file=sys.stderr)
        return 2
    cmd = sys.argv[1]
    if cmd == "dd":
        return do_dd(sys.argv[2:])
    if cmd == "hexdump":
        return do_hexdump(sys.argv[2:])
    print(f"unknown mock command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
