#!/usr/bin/env python3
"""Synthetic tests for the integrated AX53 CALDATA hotplug replacement patch.

This harness tests ci/patches/0004-hotplug-ax53-caldata-validate.patch
(replacement) by applying it to a copy of the post-0003 fixture, running the
resulting shell script with a temporary firmware root, and using synthetic
ART windows and mock dd/hexdump helpers. A post-0004 fixture is retained
only to check legacy defect patterns.

It does NOT use real ART/CALDATA and does NOT test BusyBox or OpenWrt on a
device. Mock dd/hexdump are explicitly labelled; BusyBox runtime is handled
by the separate run-busybox-smoke.sh CI job.
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
CI_DIR = HERE.parent
CANDIDATE_DEFAULT = CI_DIR / "patches" / "0004-hotplug-ax53-caldata-validate.patch"
FIXTURE = HERE / "fixtures" / "11-ath11k-caldata.after-0004"
FIXTURE_0003 = HERE / "fixtures" / "11-ath11k-caldata.after-0003"
BASE_FIXTURE_DEFAULT = FIXTURE_0003
MOCK = HERE / "mock_tools.py"
REL = pathlib.Path("target/linux/qualcommax/ipq50xx/base-files/etc/hotplug.d/firmware/11-ath11k-caldata")
SIZE = 0x20000
OFF_2G = 0x1000
OFF_5G = 0x26800
FW_2G_BOARD = "ath11k/IPQ5018/hw1.0/board.bin"
FW_2G_CAL = "ath11k/IPQ5018/hw1.0/cal-ahb-c000000.wifi.bin"
FW_5G_BOARD = "ath11k/QCN6122/hw1.0/board.bin"
FW_5G_CAL = "ath11k/QCN6122/hw1.0/cal-ahb-b00a040.wifi.bin"


def posix_path(p):
    p = pathlib.Path(p).resolve()
    if os.name == "nt":
        return p.as_posix()
    return str(p)


def find_shell():
    candidates = []
    if os.environ.get("AX53_TEST_SH"):
        candidates.append(os.environ["AX53_TEST_SH"])
    if os.name == "nt":
        candidates += [
            r"C:\AI\tools\MinGit\usr\bin\sh.exe",
            r"C:\Program Files\Git\usr\bin\sh.exe",
            r"C:\Program Files\Git\bin\sh.exe",
        ]
    candidates += ["sh", "dash"]
    for c in candidates:
        if os.path.isabs(c) and not os.path.exists(c):
            continue
        if not os.path.isabs(c) and shutil.which(c) is None:
            continue
        return c
    raise RuntimeError("no POSIX sh/dash found; set AX53_TEST_SH")


def shell_env(shell, root, art, log, firmware, extra=None):
    env = os.environ.copy()
    shell_dir = os.path.dirname(shell) if os.path.isabs(shell) else ""
    path_entries = []
    if shell_dir:
        path_entries.append(shell_dir)
    path_entries.append(env.get("PATH", ""))
    env["PATH"] = os.pathsep.join([p for p in path_entries if p])
    env["TEST_ROOT"] = posix_path(root)
    env["TEST_MTD"] = posix_path(art) if art else ""
    env["TEST_LOG"] = posix_path(log)
    env["TEST_PYTHON"] = posix_path(sys.executable)
    env["TEST_MOCK"] = posix_path(MOCK)
    env["FIRMWARE"] = firmware
    if extra:
        for k, v in extra.items():
            env[k] = posix_path(v) if isinstance(v, pathlib.Path) else str(v)
    return env


def make_art(path, bad_magic=False, truncate=None):
    data = bytearray((i * 37 + 11) & 0xFF for i in range(0x50000))
    for off in (OFF_2G, OFF_5G):
        if bad_magic and off == OFF_2G:
            data[off:off + 4] = b"\xde\xad\xbe\xef"
        else:
            data[off:off + 4] = b"\x01\x00\x04\x04"
        # Make the two synthetic windows distinct (the simple byte pattern
        # repeats every 256 bytes, and the offsets are 256-byte aligned).
        data[off + 0x100] = 0x22 if off == OFF_2G else 0x55
    if truncate is not None:
        data = data[:truncate]
    path.write_bytes(bytes(data))
    return bytes(data)


def prepare_case(base, name, with_dirs=True):
    root = base / name
    root.mkdir(parents=True, exist_ok=True)
    (root / "lib" / "functions").mkdir(parents=True, exist_ok=True)
    (root / "lib" / "functions" / "caldata.sh").write_text(
        "find_mtd_chardev() {\n"
        "    [ -n \"${TEST_MTD:-}\" ] && printf '%s\\n' \"$TEST_MTD\"\n"
        "}\n",
        encoding="utf-8",
    )
    if with_dirs:
        for d in (
            "ath11k/IPQ5018/hw1.0",
            "ath11k/QCN6122/hw1.0",
        ):
            (root / "lib" / "firmware" / d).mkdir(parents=True, exist_ok=True)
    log = root / "hotplug.log"
    log.write_text("", encoding="utf-8")
    return root, log


def target_path(root, firmware):
    return root / "lib" / "firmware" / firmware


def temp_leftovers(root):
    fw = root / "lib" / "firmware"
    if not fw.exists():
        return []
    return sorted(str(p.relative_to(root)) for p in fw.rglob(".ax53-caldata.*"))


def run_script(shell, script, root, log, firmware, art=None, extra=None, timeout=30):
    env = shell_env(shell, root, art, log, firmware, extra)
    return subprocess.run(
        [shell, str(script)],
        cwd=str(root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def max_log(log):
    try:
        return log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep temp dir for inspection")
    ap.add_argument("--candidate", default=str(CANDIDATE_DEFAULT),
                    help="candidate patch to test (default: integrated patch 0004)")
    ap.add_argument("--base-fixture", default=str(BASE_FIXTURE_DEFAULT),
                    help="base script fixture the candidate patch applies to (default: post-0003)")
    ap.add_argument("--preserve-old", dest="preserve_old", action="store_true", default=True,
                    help="expect replacement policy: preserve valid existing target on failure (default)")
    ap.add_argument("--no-preserve-old", dest="preserve_old", action="store_false",
                    help="test legacy policy: stale target removed at top level")
    args = ap.parse_args()
    candidate = pathlib.Path(args.candidate).resolve()
    base_fixture = pathlib.Path(args.base_fixture).resolve()
    shell = find_shell()
    git = shutil.which("git")
    if not git:
        raise SystemExit("git not found in PATH (needed for patch apply check)")
    if not candidate.exists():
        raise SystemExit(f"candidate patch missing: {candidate}")
    if not FIXTURE.exists():
        raise SystemExit(f"fixture missing: {FIXTURE}")
    if not base_fixture.exists():
        raise SystemExit(f"base fixture missing: {base_fixture}")
    print(f"Candidate: {candidate.name}; base: {base_fixture.name}")

    results = []

    def record(name, fn):
        try:
            fn()
        except Exception as exc:
            results.append((name, "FAIL", str(exc)))
            print(f"[FAIL] {name}: {exc}")
        else:
            results.append((name, "PASS", ""))
            print(f"[PASS] {name}")

    with tempfile.TemporaryDirectory(prefix="ax53cal-") as td:
        base = pathlib.Path(td)
        # 1. Apply candidate to fixture in a temp git dir (no commit).
        repo = base / "repo"
        (repo / REL).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base_fixture, repo / REL)
        subprocess.run([git, "init", "-q"], cwd=str(repo), check=True)
        r = subprocess.run([git, "apply", "--check", str(candidate)], cwd=str(repo),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            raise SystemExit(f"candidate does not apply to fixture: {r.stderr}")
        r = subprocess.run([git, "apply", str(candidate)], cwd=str(repo),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            raise SystemExit(f"git apply failed: {r.stderr}")
        patched = (repo / REL).read_text(encoding="utf-8")
        fixture = FIXTURE.read_text(encoding="utf-8")

        record("candidate_applies_and_syntax", lambda: (
            check("ax53_caldata()" in patched, "function missing"),
            check("/tmp/ax53-caldata.bin" not in patched, "fixed temp still present"),
            check("od -An" not in patched, "od still used"),
            check("hexdump -v -n 4" in patched, "hexdump magic check missing"),
            check("mktemp \"$dir/.ax53-caldata.XXXXXX\"" in patched, "unique temp missing"),
            check("size_dec=$((size))" in patched, "decimal size normalization missing"),
            check('[ "$got" != "$size_dec" ]' in patched, "decimal size compare missing"),
            check("nand write" not in patched and "mtd write" not in patched, "forbidden write"),
            check(subprocess.run([shell, "-n", str(repo / REL)]).returncode == 0, "sh -n failed"),
            check("od -An" in fixture, "fixture expected to contain production od call"),
        ))

        # 0b. Legacy patch 0004 defects are visible in fixture and POSIX test.
        def t_legacy_defects():
            check("od -An -tx1 -N4" in fixture, "legacy od call missing in fixture")
            check('[ "$got" -ne "$size" ]' in fixture, "legacy hex size compare missing")
            r = subprocess.run(
                [shell, "-c",
                 "if [ 131072 -ne 0x20000 ]; then echo REJECTED; "
                 "else echo BYPASSED; fi; [ 131072 -ne 0x20000 ]; echo RC=$?"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            check("BYPASSED" in r.stdout, f"legacy size test not bypassed: {r.stdout!r}")
            check("RC=2" in r.stdout, f"legacy test rc not 2: {r.stdout!r}")
        record("legacy_defect_patterns_detected", t_legacy_defects)

        # Prepare test script (test adapter rewrites only the root paths).
        text = patched
        text = text.replace(". /lib/functions/caldata.sh",
                            '. "$TEST_ROOT/lib/functions/caldata.sh"')
        text = text.replace("[ -e /lib/firmware/$FIRMWARE ]",
                            '[ -e "$TEST_ROOT/lib/firmware/$FIRMWARE" ]')
        text = text.replace('rm -f "/lib/firmware/$FIRMWARE"',
                            'rm -f "$TEST_ROOT/lib/firmware/$FIRMWARE"')
        text = text.replace('local target="/lib/firmware/$FIRMWARE"',
                            'local target="$TEST_ROOT/lib/firmware/$FIRMWARE"')
        preamble = (
            "#!/bin/sh\n"
            "logger() { printf '%s\\n' \"$*\" >> \"$TEST_LOG\"; }\n"
            "board_name() { printf '%s\\n' 'tplink,archer-ax53-v1'; }\n"
            "od() { return 127; }\n"
            "dd() { \"$TEST_PYTHON\" \"$TEST_MOCK\" dd \"$@\"; }\n"
            "if [ \"${MOCK_NO_HEXDUMP:-0}\" = 1 ]; then\n"
            "    hexdump() { return 127; }\n"
            "else\n"
            "    hexdump() { \"$TEST_PYTHON\" \"$TEST_MOCK\" hexdump \"$@\"; }\n"
            "fi\n"
            "if [ \"${MOCK_MKTEMP_FAIL:-0}\" = 1 ]; then\n"
            "    mktemp() { return 127; }\n"
            "fi\n"
            "if [ \"${MOCK_WC_FAIL:-0}\" = 1 ]; then\n"
            "    wc() { return 1; }\n"
            "fi\n"
            "if [ \"${MOCK_WC_BAD_OUTPUT:-0}\" = 1 ]; then\n"
            "    wc() { printf 'not-a-number\\n'; return 0; }\n"
            "fi\n"
            "if [ \"${MOCK_RM_FAIL:-0}\" = 1 ]; then\n"
            "    rm() { return 1; }\n"
            "fi\n"
            "mv() {\n"
            "    if [ -n \"${MOCK_MV_BARRIER_DIR:-}\" ]; then\n"
            "        : > \"$MOCK_MV_BARRIER_DIR/ready.${MOCK_MV_ID:-mv}\"\n"
            "        i=0\n"
            "        while [ ! -e \"$MOCK_MV_BARRIER_DIR/go\" ] && [ \"$i\" -lt 5000 ]; do\n"
            "            i=$((i + 1))\n"
            "        done\n"
            "    fi\n"
            "    if [ \"${MOCK_MV_FAIL:-0}\" = 1 ] || [ \"${MOCK_MV_INTERRUPTED:-0}\" = 1 ]; then\n"
            "        return 1\n"
            "    fi\n"
            "    command mv \"$@\"\n"
            "}\n"
        )
        script = base / "hotplug_test.sh"
        script.write_text(preamble + text, encoding="utf-8", newline="\n")
        syntax = subprocess.run([shell, "-n", str(script)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        if syntax.returncode != 0:
            raise SystemExit(f"transformed test script syntax error: {syntax.stderr}")

        # 1b. J-01 regression: checker and harness reject direct/indirect od.
        def t_checker_od():
            checker = CI_DIR / "check-caldata-patch.py"
            check(checker.exists(), f"checker missing: {checker}")
            casedir = base / "odcases"
            casedir.mkdir(parents=True, exist_ok=True)
            mv_anchor = '\tif ! mv -f "$tmp" "$target"; then'
            check(mv_anchor in patched, "mutation anchor missing in raw patched script")
            snippets = {
                "direct": 'od -An -tx1 -N4 "$tmp" >/dev/null 2>&1',
                "direct_quoted": '"od" -An -tx1 -N4 "$tmp" >/dev/null 2>&1',
                "od_cmd": 'od_cmd=od\n\t$od_cmd -An -tx1 -N4 "$tmp" >/dev/null 2>&1',
                "OD": 'OD=od\n\t"$OD" -An -tx1 -N4 "$tmp" >/dev/null 2>&1',
                "quoted_assign": "od_cmd='od'\n\t\"$od_cmd\" -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1",
                "line_continuation": 'od_cmd=o\\\nd; $od_cmd -An -tx1 -N4 "$tmp" >/dev/null 2>&1',
                "path": '/usr/bin/od -An -tx1 -N4 "$tmp" >/dev/null 2>&1',
                "eval": 'eval "od -An -tx1 -N4 \\"$tmp\\"" >/dev/null 2>&1',
                "sh_c": 'sh -c "od -An -tx1 -N4 \\"$tmp\\"" >/dev/null 2>&1',
            }
            for name, snippet in snippets.items():
                mutant = patched.replace(mv_anchor, snippet + "\n\t" + mv_anchor, 1)
                check(mutant != patched, f"mutation {name} did not apply")
                path = casedir / f"mutant-{name}.sh"
                path.write_text(mutant, encoding="utf-8", newline="\n")
                r = subprocess.run([sys.executable, str(checker), str(path)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                check(r.returncode != 0, f"checker accepted indirect/direct od variant {name}: {r.stdout.strip()}")
            base_path = casedir / "valid-base.sh"
            base_path.write_text(patched, encoding="utf-8", newline="\n")
            r = subprocess.run([sys.executable, str(checker), str(base_path)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            check(r.returncode == 0, f"checker rejected valid base: {r.stdout} {r.stderr}")
            harmless = patched.replace(
                mv_anchor,
                "# od -An -tx1 -N4 (harmless comment)\n\t: od_text method code\n\t" + mv_anchor,
                1)
            harmless_path = casedir / "harmless.sh"
            harmless_path.write_text(harmless, encoding="utf-8", newline="\n")
            r = subprocess.run([sys.executable, str(checker), str(harmless_path)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            check(r.returncode == 0, f"checker false positive on comment/words: {r.stdout} {r.stderr}")
        record("checker_od_detection_regression", t_checker_od)

        def t_od_stub_runtime():
            check("od() { return 127; }" in script.read_text(encoding="utf-8"),
                  "od stub missing from harness preamble")
            old_magic = '''\tif ! magic=$(hexdump -v -n 4 -e '1/1 "%02x"' "$tmp" 2>/dev/null); then
\t\tlogger -t ath11k-caldata "AX53: hexdump failed at ART+0x$(printf %x "$off")"
\t\trm -f "$tmp"
\t\ttrap - HUP INT TERM
\t\treturn 1
\tfi
'''
            check(old_magic in text, "magic command block anchor missing")
            replacements = {
                "direct": '\tif ! magic=$(od -An -tx1 -N4 "$tmp" 2>/dev/null); then\n',
                "indirect": '\tod_cmd=od\n\tif ! magic=$($od_cmd -An -tx1 -N4 "$tmp" 2>/dev/null); then\n',
            }
            for name, first_line in replacements.items():
                root, log = prepare_case(base, f"odstub-{name}")
                art = root / "art.bin"
                make_art(art)
                mutated = preamble + text.replace(old_magic, first_line + old_magic.split("\n", 1)[1], 1)
                mut_path = root / f"odstub-{name}.sh"
                mut_path.write_text(mutated, encoding="utf-8", newline="\n")
                p = run_script(shell, mut_path, root, log, FW_2G_BOARD, art)
                check(p.returncode != 0, f"{name}: od attempt unexpectedly succeeded")
                check(not target_path(root, FW_2G_BOARD).exists(), f"{name}: target exists")
                check(not temp_leftovers(root), f"{name}: leftovers {temp_leftovers(root)}")
        record("od_stub_runtime_detection", t_od_stub_runtime)

        # 2. Valid 2.4/5 GHz board and cal paths.
        def t_valid():
            root, log = prepare_case(base, "valid")
            art = root / "art.bin"
            data = make_art(art)
            for fw, off in (
                (FW_2G_BOARD, OFF_2G), (FW_2G_CAL, OFF_2G),
                (FW_5G_BOARD, OFF_5G), (FW_5G_CAL, OFF_5G),
            ):
                p = run_script(shell, script, root, log, fw, art)
                check(p.returncode == 0, f"{fw}: rc={p.returncode} stderr={p.stderr}")
                got = target_path(root, fw).read_bytes()
                check(got == data[off:off + SIZE], f"{fw}: content mismatch")
                check(not temp_leftovers(root), f"{fw}: leftovers {temp_leftovers(root)}")
        record("valid_2g_5g_board_cal", t_valid)

        # 3. Bad magic: fail closed; old target policy depends on candidate:
        # v1/v2 removed stale target at top; replacement preserves valid old target.
        def t_bad_magic():
            root, log = prepare_case(base, "badmagic")
            art = root / "art.bin"
            make_art(art, bad_magic=True)
            target = target_path(root, FW_2G_BOARD)
            old_valid = None
            if args.preserve_old:
                old_art = root / "old_art.bin"
                old_data = make_art(old_art)
                old_valid = old_data[OFF_2G:OFF_2G + SIZE]
                target.write_bytes(old_valid)
            else:
                target.write_bytes(b"stale")
            p = run_script(shell, script, root, log, FW_2G_BOARD, art)
            check(p.returncode == 1, f"rc={p.returncode}")
            if args.preserve_old:
                check(target.read_bytes() == old_valid,
                      "valid previous target was not preserved")
            else:
                check(not target.exists(), "target should not exist")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            check("bad magic" in max_log(log), "missing bad-magic log")
        record("bad_magic_target_policy", t_bad_magic)

        # 4. Short source / short read via mock dd.
        def t_short_source():
            root, log = prepare_case(base, "shortsource")
            art = root / "art.bin"
            make_art(art, truncate=0x10000)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art)
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check("short read" in max_log(log), f"log {max_log(log)!r}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("short_source", t_short_source)

        def t_short_dd_success():
            root, log = prepare_case(base, "shortdd")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_DD_MODE": "short_read"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check("short read" in max_log(log), f"log {max_log(log)!r}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("short_dd_success_still_rejected", t_short_dd_success)

        # 5. dd read/write errors.
        def t_dd_fail():
            root, log = prepare_case(base, "ddfail")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_DD_MODE": "fail"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check("read error" in max_log(log), f"log {max_log(log)!r}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("dd_read_error", t_dd_fail)

        def t_partial_fail():
            root, log = prepare_case(base, "partialfail")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_DD_MODE": "partial_fail"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("partial_write_failure_cleanup", t_partial_fail)

        # 6. Missing source and hexdump failure.
        def t_missing_source():
            root, log = prepare_case(base, "nosource")
            p = run_script(shell, script, root, log, FW_2G_BOARD, None)
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check("no MTD" in max_log(log), f"log {max_log(log)!r}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("missing_art_source", t_missing_source)

        def t_hexdump_fail():
            root, log = prepare_case(base, "hexfail")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_HEXDUMP_FAIL": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("hexdump_failure_fail_closed", t_hexdump_fail)

        # 7. Repeat run / stale target replacement.
        def t_repeat():
            root, log = prepare_case(base, "repeat")
            art = root / "art.bin"
            data = make_art(art)
            target = target_path(root, FW_5G_BOARD)
            target.write_bytes(b"old-invalid")
            for i in range(2):
                p = run_script(shell, script, root, log, FW_5G_BOARD, art)
                check(p.returncode == 0, f"run {i}: rc={p.returncode}")
                check(target.read_bytes() == data[OFF_5G:OFF_5G + SIZE], f"run {i}: content")
                check(not temp_leftovers(root), f"run {i}: leftovers")
        record("repeat_run_replaces_target", t_repeat)

        # 8. Target directory missing and mv failure.
        def t_missing_dir():
            root, log = prepare_case(base, "nodir", with_dirs=False)
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art)
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check("cannot create temporary" in max_log(log), f"log {max_log(log)!r}")
        record("missing_target_dir_fail_closed", t_missing_dir)

        def t_mv_fail():
            root, log = prepare_case(base, "mvfail")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_MV_FAIL": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check("failed to publish" in max_log(log), f"log {max_log(log)!r}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("publish_mv_failure_cleanup", t_mv_fail)

        # 9. Atomic-publication observation with deterministic barrier.
        def t_no_partial_publish():
            root, log = prepare_case(base, "barrier")
            art = root / "art.bin"
            data = make_art(art)
            bdir = root / "barrier"
            ready = bdir / "ready.single"
            env = shell_env(shell, root, art, log, FW_2G_BOARD, {
                "MOCK_DD_BARRIER_DIR": bdir,
                "MOCK_DD_ID": "single",
            })
            proc = subprocess.Popen([shell, str(script)], cwd=str(root), env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.time() + 15
            while not ready.exists():
                check(time.time() < deadline, "barrier ready timeout")
                time.sleep(0.01)
            check(not target_path(root, FW_2G_BOARD).exists(),
                  "target published before validation completed")
            (bdir / "go").write_text("go\n", encoding="ascii")
            out, err = proc.communicate(timeout=15)
            check(proc.returncode == 0, f"rc={proc.returncode} stderr={err}")
            check(target_path(root, FW_2G_BOARD).read_bytes() == data[OFF_2G:OFF_2G + SIZE],
                  "content mismatch")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("no_partial_target_during_dd", t_no_partial_publish)

        # 10. Two parallel calls for two different radios with barrier.
        def t_parallel():
            root, log = prepare_case(base, "parallel")
            art = root / "art.bin"
            data = make_art(art)
            bdir = root / "barrier"
            procs = []
            for ident, fw in (("p2g", FW_2G_BOARD), ("p5g", FW_5G_BOARD)):
                env = shell_env(shell, root, art, log, fw, {
                    "MOCK_DD_BARRIER_DIR": bdir,
                    "MOCK_DD_ID": ident,
                })
                procs.append((ident, fw, subprocess.Popen(
                    [shell, str(script)], cwd=str(root), env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
            deadline = time.time() + 15
            while not all((bdir / ("ready." + i)).exists() for i, _, _ in procs):
                check(time.time() < deadline, "parallel barrier ready timeout")
                time.sleep(0.01)
            for _, fw, _ in procs:
                check(not target_path(root, fw).exists(),
                      f"{fw}: target published before validation")
            (bdir / "go").write_text("go\n", encoding="ascii")
            for ident, fw, proc in procs:
                out, err = proc.communicate(timeout=15)
                check(proc.returncode == 0, f"{ident}: rc={proc.returncode} stderr={err}")
            check(target_path(root, FW_2G_BOARD).read_bytes() == data[OFF_2G:OFF_2G + SIZE],
                  "2G content mismatch")
            check(target_path(root, FW_5G_BOARD).read_bytes() == data[OFF_5G:OFF_5G + SIZE],
                  "5G content mismatch")
            check(target_path(root, FW_2G_BOARD).read_bytes() !=
                  target_path(root, FW_5G_BOARD).read_bytes(), "radios mixed")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("two_parallel_calls_two_radios", t_parallel)

        # 11. Direct function checks for bad offset/size.
        def t_bad_args():
            root, log = prepare_case(base, "badargs")
            art = root / "art.bin"
            make_art(art)
            cut = text.split("board=$(board_name)", 1)[0]
            direct = base / "direct_test.sh"
            direct.write_text(
                preamble + cut +
                "FIRMWARE='ath11k/IPQ5018/hw1.0/board.bin'\n"
                "ax53_caldata 0x1001 0x20000; r1=$?\n"
                "ax53_caldata 0x1000 0x1ff00; r2=$?\n"
                "printf '%s %s\\n' \"$r1\" \"$r2\" > \"$TEST_LOG.args\"\n",
                encoding="utf-8", newline="\n")
            env = shell_env(shell, root, art, log, FW_2G_BOARD)
            p = subprocess.run([shell, str(direct)], cwd=str(root), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            check(p.returncode == 0, f"wrapper rc={p.returncode} stderr={p.stderr}")
            args_out = (root / "hotplug.log.args").read_text(encoding="utf-8").strip()
            check(args_out == "1 1", f"rc pairs={args_out!r}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("invalid_offset_and_size_rejected", t_bad_args)

        # 12. Foreign temp is never deleted by candidate cleanup.
        def t_foreign_temp():
            root, log = prepare_case(base, "foreign")
            art = root / "art.bin"
            make_art(art)
            foreign = target_path(root, FW_2G_BOARD).parent / ".ax53-caldata.FOREIGN"
            foreign.write_bytes(b"foreign-sentinel")
            p = run_script(shell, script, root, log, FW_2G_BOARD, art)
            check(p.returncode == 0, f"rc={p.returncode}")
            check(foreign.read_bytes() == b"foreign-sentinel", "foreign temp changed")
            check(not [x for x in temp_leftovers(root) if not x.endswith(".FOREIGN")],
                  f"own leftovers {temp_leftovers(root)}")
        record("foreign_temp_preserved", t_foreign_temp)

        # 13. Missing/failing helper commands.
        def t_mktemp_fail():
            root, log = prepare_case(base, "mktempfail")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_MKTEMP_FAIL": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("mktemp_failure_fail_closed", t_mktemp_fail)

        def t_wc_fail():
            root, log = prepare_case(base, "wcfail")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_WC_FAIL": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("wc_failure_fail_closed", t_wc_fail)

        def t_no_hexdump():
            root, log = prepare_case(base, "nohexdump")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_NO_HEXDUMP": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            check(max_log(log).strip() != "", "expected failure log")
        record("missing_hexdump_fail_closed", t_no_hexdump)

        # 14. Paths containing spaces.
        def t_space_path():
            root, log = prepare_case(base, "space dir")
            art = root / "art.bin"
            data = make_art(art)
            for fw, off in ((FW_2G_BOARD, OFF_2G), (FW_5G_BOARD, OFF_5G)):
                p = run_script(shell, script, root, log, fw, art)
                check(p.returncode == 0, f"{fw}: rc={p.returncode} stderr={p.stderr}")
                check(target_path(root, fw).read_bytes() == data[off:off + SIZE],
                      f"{fw}: content")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("paths_with_spaces", t_space_path)

        # 15. Parallel failure + success do not cross-contaminate.
        def t_parallel_fail_success():
            root, log = prepare_case(base, "parallelfs")
            art = root / "art.bin"
            data = make_art(art)
            bdir = root / "barrier"
            procs = []
            for ident, fw, extra in (
                ("pbad", FW_2G_BOARD, {"MOCK_DD_MODE": "fail"}),
                ("pgood", FW_5G_BOARD, {}),
            ):
                env_extra = {"MOCK_DD_BARRIER_DIR": bdir, "MOCK_DD_ID": ident}
                env_extra.update(extra)
                env = shell_env(shell, root, art, log, fw, env_extra)
                procs.append((ident, fw, subprocess.Popen(
                    [shell, str(script)], cwd=str(root), env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
            deadline = time.time() + 15
            while not all((bdir / ("ready." + i)).exists() for i, _, _ in procs):
                check(time.time() < deadline, "parallelfs barrier ready timeout")
                time.sleep(0.01)
            (bdir / "go").write_text("go\n", encoding="ascii")
            by_id = {}
            for ident, fw, proc in procs:
                out, err = proc.communicate(timeout=15)
                by_id[ident] = proc.returncode
            check(by_id["pbad"] == 1, f"pbad rc={by_id['pbad']}")
            check(by_id["pgood"] == 0, f"pgood rc={by_id['pgood']}")
            check(not target_path(root, FW_2G_BOARD).exists(), "failed target exists")
            check(target_path(root, FW_5G_BOARD).read_bytes() == data[OFF_5G:OFF_5G + SIZE],
                  "good target content mismatch")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("parallel_failure_and_success", t_parallel_fail_success)

        # 16. Two parallel calls for the same firmware name.
        def t_parallel_same_fw():
            root, log = prepare_case(base, "parallelsame")
            art = root / "art.bin"
            data = make_art(art)
            bdir = root / "barrier"
            procs = []
            for ident in ("ps1", "ps2"):
                env = shell_env(shell, root, art, log, FW_2G_BOARD, {
                    "MOCK_DD_BARRIER_DIR": bdir, "MOCK_DD_ID": ident,
                })
                procs.append((ident, subprocess.Popen(
                    [shell, str(script)], cwd=str(root), env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
            deadline = time.time() + 15
            while not all((bdir / ("ready." + i)).exists() for i, _ in procs):
                check(time.time() < deadline, "parallelsame barrier ready timeout")
                time.sleep(0.01)
            (bdir / "go").write_text("go\n", encoding="ascii")
            for ident, proc in procs:
                out, err = proc.communicate(timeout=15)
                check(proc.returncode == 0, f"{ident}: rc={proc.returncode} stderr={err}")
            check(target_path(root, FW_2G_BOARD).read_bytes() == data[OFF_2G:OFF_2G + SIZE],
                  "same-target content mismatch")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("two_parallel_calls_same_firmware", t_parallel_same_fw)

        # 17. Empty FIRMWARE should fail closed without creating target/temp.
        def t_empty_firmware():
            root, log = prepare_case(base, "emptyfw")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, "", art)
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("empty_firmware_fail_closed", t_empty_firmware)

        # 18. SIGTERM during blocked dd: trap must clean own temp and not publish.
        def t_signal_cleanup():
            root, log = prepare_case(base, "signal")
            art = root / "art.bin"
            make_art(art)
            bdir = root / "barrier"
            ready = bdir / "ready.sig"
            rcfile = root / "driver.rc"
            driver = root / "signal_driver.sh"
            driver.write_text(
                "#!/bin/sh\n"
                "mkdir -p \"${TEST_GO%/*}\"\n"
                "\"$CAND_SHELL\" \"$CAND_SCRIPT\" &\n"
                "pid=$!\n"
                "i=0\n"
                "while [ ! -e \"$TEST_READY\" ] && [ \"$i\" -lt 200 ]; do\n"
                "    i=$((i + 1))\n"
                "    \"$TEST_PYTHON\" -c 'import time; time.sleep(0.05)' 2>/dev/null || :\n"
                "done\n"
                "if [ ! -e \"$TEST_READY\" ]; then\n"
                "    kill -KILL \"$pid\" 2>/dev/null || true\n"
                "    echo \"ready marker timeout\" >&2\n"
                "    exit 1\n"
                "fi\n"
                "kill -TERM \"$pid\" 2>/dev/null || true\n"
                ": > \"$TEST_GO\"\n"
                "wait \"$pid\"\n"
                "rc=$?\n"
                "printf '%s\\n' \"$rc\" > \"$TEST_RC\"\n",
                encoding="utf-8", newline="\n")
            env = shell_env(shell, root, art, log, FW_2G_BOARD, {
                "MOCK_DD_BARRIER_DIR": bdir,
                "MOCK_DD_ID": "sig",
            })
            env["CAND_SHELL"] = shell
            env["CAND_SCRIPT"] = str(script)
            env["TEST_READY"] = posix_path(ready)
            env["TEST_GO"] = posix_path(bdir / "go")
            env["TEST_RC"] = posix_path(rcfile)
            p = subprocess.run([shell, str(driver)], cwd=str(root), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               timeout=20)
            check(p.returncode == 0, f"driver rc={p.returncode} stderr={p.stderr}")
            check(rcfile.exists(), "driver did not write rc")
            child_rc = int(rcfile.read_text(encoding="utf-8").strip())
            check(child_rc != 0, f"child unexpectedly succeeded rc={child_rc}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target published after SIGTERM")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("sigterm_during_dd_cleanup", t_signal_cleanup)

        # 17b. Bad wc output, bad hexdump output, unexpected firmware names.
        def t_bad_wc_output():
            root, log = prepare_case(base, "badwc")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_WC_BAD_OUTPUT": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("bad_wc_output_rejected", t_bad_wc_output)

        def t_bad_hexdump_output():
            root, log = prepare_case(base, "badhex")
            art = root / "art.bin"
            make_art(art)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_HEXDUMP_OUTPUT": "01 00 04 04"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("bad_hexdump_output_rejected", t_bad_hexdump_output)

        def t_unexpected_firmware():
            root, log = prepare_case(base, "unexpectedfw")
            art = root / "art.bin"
            make_art(art)
            for fw in ("ath11k/UNKNOWN/hw1.0/board.bin", "../../outside.bin",
                       "ath11k/IPQ5018/hw1.0/board-2.bin"):
                p = run_script(shell, script, root, log, fw, art)
                check(p.returncode == 1, f"{fw}: rc={p.returncode}")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            check(not (root / "outside.bin").exists(), "path traversal wrote file")
        record("unexpected_firmware_names_fail_closed", t_unexpected_firmware)

        def t_target_dir_is_file():
            root, log = prepare_case(base, "dirisfile")
            art = root / "art.bin"
            make_art(art)
            fwdir = root / "lib" / "firmware" / "ath11k" / "IPQ5018" / "hw1.0"
            shutil.rmtree(fwdir)
            fwdir.write_bytes(b"not-a-directory")
            p = run_script(shell, script, root, log, FW_2G_BOARD, art)
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
        record("target_dir_is_file_fail_closed", t_target_dir_is_file)

        def t_cleanup_failure():
            root, log = prepare_case(base, "rmfail")
            art = root / "art.bin"
            make_art(art, bad_magic=True)
            p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                           {"MOCK_RM_FAIL": "1"})
            check(p.returncode == 1, f"rc={p.returncode}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists")
        record("cleanup_failure_no_publish", t_cleanup_failure)

        # 17c. Replacement policy: previous valid target must survive failures.
        if args.preserve_old:
            def _old_valid(root):
                old_art = root / "old_art.bin"
                old_data = make_art(old_art)
                old = old_data[OFF_2G:OFF_2G + SIZE]
                target = target_path(root, FW_2G_BOARD)
                target.write_bytes(old)
                return target, old

            def t_prev_preserved_short():
                root, log = prepare_case(base, "prevshort")
                art = root / "art.bin"
                make_art(art, truncate=0x10000)
                target, old = _old_valid(root)
                p = run_script(shell, script, root, log, FW_2G_BOARD, art)
                check(p.returncode == 1, f"rc={p.returncode}")
                check(target.read_bytes() == old, "old valid target changed")
                check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            record("previous_valid_preserved_on_short_read", t_prev_preserved_short)

            def t_prev_preserved_mv():
                root, log = prepare_case(base, "prevmv")
                art = root / "art.bin"
                make_art(art)
                target, old = _old_valid(root)
                p = run_script(shell, script, root, log, FW_2G_BOARD, art,
                               {"MOCK_MV_FAIL": "1"})
                check(p.returncode == 1, f"rc={p.returncode}")
                check(target.read_bytes() == old, "old valid target changed on mv fail")
                check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            record("previous_valid_preserved_on_mv_failure", t_prev_preserved_mv)

            def t_prev_invalid_removed():
                root, log = prepare_case(base, "previnvalid")
                art = root / "art.bin"
                make_art(art, bad_magic=True)
                target = target_path(root, FW_2G_BOARD)
                target.write_bytes(b"X" * SIZE)  # wrong magic, same size
                p = run_script(shell, script, root, log, FW_2G_BOARD, art)
                check(p.returncode == 1, f"rc={p.returncode}")
                check(not target.exists(), "invalid old target was not removed")
                check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            record("invalid_previous_target_removed", t_prev_invalid_removed)

            def t_prev_replaced_success():
                root, log = prepare_case(base, "prevreplace")
                art = root / "art.bin"
                data = make_art(art)
                target = target_path(root, FW_2G_BOARD)
                fake_old = bytearray(data[OFF_2G:OFF_2G + SIZE])
                fake_old[0x200] ^= 0xAA
                target.write_bytes(bytes(fake_old))
                p = run_script(shell, script, root, log, FW_2G_BOARD, art)
                check(p.returncode == 0, f"rc={p.returncode}")
                check(target.read_bytes() == data[OFF_2G:OFF_2G + SIZE],
                      "target not replaced")
                check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            record("previous_valid_replaced_on_success", t_prev_replaced_success)

            def t_nonregular_target():
                root, log = prepare_case(base, "nonregulartarget")
                art = root / "art.bin"
                make_art(art)
                target = target_path(root, FW_2G_BOARD)
                target.mkdir()
                p = run_script(shell, script, root, log, FW_2G_BOARD, art)
                check(p.returncode == 1, f"rc={p.returncode}")
                check(target.is_dir(), "target directory should remain")
                check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
            record("nonregular_target_fail_closed", t_nonregular_target)

        # 17d. SIGTERM during mv-phase mock.
        def t_sigterm_mv():
            root, log = prepare_case(base, "sigterm_mv")
            art = root / "art.bin"
            make_art(art)
            bdir = root / "mvb"
            bdir.mkdir(parents=True, exist_ok=True)
            ready = bdir / "ready.mv"
            rcfile = root / "driver.rc"
            driver = root / "signal_mv_driver.sh"
            driver.write_text(
                "#!/bin/sh\n"
                "mkdir -p \"${TEST_GO%/*}\"\n"
                "\"$CAND_SHELL\" \"$CAND_SCRIPT\" &\n"
                "pid=$!\n"
                "i=0\n"
                "while [ ! -e \"$TEST_READY\" ] && [ \"$i\" -lt 200 ]; do\n"
                "    i=$((i + 1))\n"
                "    \"$TEST_PYTHON\" -c 'import time; time.sleep(0.05)' 2>/dev/null || :\n"
                "done\n"
                "if [ ! -e \"$TEST_READY\" ]; then\n"
                "    kill -KILL \"$pid\" 2>/dev/null || true\n"
                "    echo \"ready marker timeout\" >&2\n"
                "    exit 1\n"
                "fi\n"
                "kill -TERM \"$pid\" 2>/dev/null || true\n"
                ": > \"$TEST_GO\"\n"
                "wait \"$pid\"\n"
                "rc=$?\n"
                "printf '%s\\n' \"$rc\" > \"$TEST_RC\"\n",
                encoding="utf-8", newline="\n")
            env = shell_env(shell, root, art, log, FW_2G_BOARD, {
                "MOCK_MV_BARRIER_DIR": bdir,
                "MOCK_MV_ID": "mv",
                "MOCK_MV_INTERRUPTED": "1",
            })
            env["CAND_SHELL"] = shell
            env["CAND_SCRIPT"] = str(script)
            env["TEST_READY"] = posix_path(ready)
            env["TEST_GO"] = posix_path(bdir / "go")
            env["TEST_RC"] = posix_path(rcfile)
            p = subprocess.run([shell, str(driver)], cwd=str(root), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               timeout=20)
            check(p.returncode == 0, f"driver rc={p.returncode} stderr={p.stderr}")
            check(rcfile.exists(), "driver did not write rc")
            child_rc = int(rcfile.read_text(encoding="utf-8").strip())
            check(child_rc != 0, f"child unexpectedly succeeded rc={child_rc}")
            check(not target_path(root, FW_2G_BOARD).exists(), "target exists after mv signal")
            check(not temp_leftovers(root), f"leftovers {temp_leftovers(root)}")
        record("sigterm_during_mv_cleanup", t_sigterm_mv)

        if args.keep:
            print(f"\nKEEP={td}")

    failed = [r for r in results if r[1] != "PASS"]
    print("\nSUMMARY")
    for name, status, detail in results:
        print(f"  {status} {name}" + (f" ({detail})" if detail else ""))
    print(f"PASS {len(results) - len(failed)} / {len(results)}")
    print("BusyBox/OpenWrt runtime integration: NOT RUN (no BusyBox/OpenWrt target runtime)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
