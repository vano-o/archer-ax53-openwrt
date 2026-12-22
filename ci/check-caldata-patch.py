#!/usr/bin/env python3
"""Enhanced static checker for AX53 CALDATA hotplug patch/final script.

Accepts either a unified diff patch (production 0004 replacement) or a raw
final `11-ath11k-caldata` shell script. It checks structure and semantics
intended to prevent regressions of the two confirmed patch-0004 defects and
the CALDATA hotplug hardening requirements:

  * no `od`; use BusyBox-default `hexdump` with the expected format;
  * decimal normalization of `size` and decimal size comparison;
  * explicit exit-status checks for wc/hexdump/dd/mktemp/mv;
  * unique mktemp template inside the target directory, no fixed /tmp temp;
  * cleanup/trap and no early deletion of an existing target;
  * magic/offsets/size remain 01000404 / 0x1000,0x26800 / 0x20000;
  * no ART/MTD write commands and no invented XOR/checksum checks;
  * only the intended hotplug file is modified (for diff input).

It does not prove runtime behavior on BusyBox/OpenWrt/AX53.
"""

import argparse
import re
import sys
from pathlib import Path

EXPECTED_TARGET = "target/linux/qualcommax/ipq50xx/base-files/etc/hotplug.d/firmware/11-ath11k-caldata"
EXPECTED_CALLS = {
    ("0x1000", "0x20000"),
    ("0x26800", "0x20000"),
}
EXPECTED_MAGIC = "01000404"


def split_input(text):
    """Return (code_text, changed_files) from raw script or unified diff."""
    lines = text.splitlines()
    is_diff = any(l.startswith("+++ ") for l in lines) and any(l.startswith("--- ") for l in lines)
    if not is_diff:
        return text, []
    files = []
    added = []
    for line in lines:
        if line.startswith("+++ "):
            p = line[4:].strip()
            if p.startswith("b/"):
                p = p[2:]
            files.append(p)
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return "\n".join(added), files


def _shell_strip_comments_continuations(text):
    """Remove shell comments and join backslash-newline continuations."""
    out = []
    i = 0
    n = len(text)
    quote = None
    while i < n:
        c = text[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            if i + 1 < n:
                out.append(c)
                out.append(text[i + 1])
                i += 2
                continue
            out.append(c)
            i += 1
            continue
        if quote == '"':
            out.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            out.append(c)
            i += 1
            continue
        # shell comment starts at a word boundary
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;&|()"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _shell_tokens(text):
    """Small POSIX-ish shell tokenizer: returns [('word', v)|('sep', c)|('nl', '')]."""
    tokens = []
    for line in text.splitlines():
        cur = []
        in_word = False
        quote = None
        i = 0
        n = len(line)
        while i < n:
            c = line[i]
            if quote:
                if c == quote:
                    quote = None
                    i += 1
                    continue
                if c == "\\" and quote == '"' and i + 1 < n:
                    cur.append(line[i + 1])
                    i += 2
                    continue
                cur.append(c)
                i += 1
                continue
            if c in "'\"":
                quote = c
                in_word = True
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                cur.append(line[i + 1])
                i += 2
                in_word = True
                continue
            if c.isspace():
                if in_word:
                    tokens.append(("word", "".join(cur)))
                    cur = []
                    in_word = False
                i += 1
                continue
            if c in ";|&(){}":
                if in_word:
                    tokens.append(("word", "".join(cur)))
                    cur = []
                    in_word = False
                tokens.append(("sep", c))
                i += 1
                continue
            cur.append(c)
            i += 1
            in_word = True
        if in_word:
            tokens.append(("word", "".join(cur)))
        tokens.append(("nl", ""))
    return tokens


def _is_od_command_word(word):
    if word == "od":
        return True
    if "/" in word and word.rsplit("/", 1)[1] == "od":
        return True
    return False


def find_od_errors(text):
    """Detect direct and simple indirect od invocation in shell code.

    Static analysis is intentionally best-effort: it catches direct od,
    quoted/path od, simple variable aliases (od_cmd=od; $od_cmd ...),
    line-continuation/quote concatenation, command prefixes (command/env/
    exec/busybox/xargs/sudo), and eval/sh -c dynamic execution. Arbitrary
    runtime construction (e.g. printf-generated command strings) cannot be
    proven impossible statically.
    """
    errors = []
    scan = _shell_strip_comments_continuations(text)
    tokens = _shell_tokens(scan)
    assigned_od_vars = set()
    prefix_commands = {"command", "env", "exec", "nohup", "busybox", "xargs", "sudo"}
    assign_builtins = {"local", "export", "readonly", "declare"}
    command_keywords = {"if", "then", "elif", "else", "do", "while", "until", "!"}
    shell_words = {"sh", "ash", "dash", "bash"}

    command_pos = True
    prefix_pending = False
    assign_next = False
    i = 0
    while i < len(tokens):
        kind, val = tokens[i]
        if kind in ("sep", "nl"):
            command_pos = True
            prefix_pending = False
            assign_next = False
            i += 1
            continue

        word = val
        if command_pos:
            if word in command_keywords:
                command_pos = True
                i += 1
                continue
            if word in assign_builtins:
                assign_next = True
                command_pos = True
                i += 1
                continue
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", word, re.S)
            if m:
                name, value = m.group(1), m.group(2)
                if _is_od_command_word(value):
                    assigned_od_vars.add(name)
                if prefix_pending:
                    # e.g. env VAR=... od
                    i += 1
                    continue
                i += 1
                continue
            if word in prefix_commands:
                prefix_pending = True
                command_pos = True
                i += 1
                continue
            if prefix_pending and word.startswith("-"):
                i += 1
                continue
            if _is_od_command_word(word):
                errors.append(
                    f"od invocation is forbidden (missing in default BusyBox): {word!r}"
                )
                command_pos = False
                prefix_pending = False
                i += 1
                continue
            if word == "eval":
                errors.append("dynamic shell eval is forbidden in CALDATA hotplug")
            if word in shell_words:
                # look ahead for -c
                j = i + 1
                while j < len(tokens) and tokens[j][0] == "word" and tokens[j][1].startswith("-"):
                    if tokens[j][1] == "-c":
                        errors.append("shell -c dynamic execution is forbidden in CALDATA hotplug")
                        break
                    j += 1
            command_pos = False
            prefix_pending = False
            assign_next = False
            i += 1
            continue
        # not in command position: ignore arguments/strings; assignments
        # after local/export/etc are handled in command_pos branch due to
        # assign_next logic (kept simple and conservative).
        i += 1

    # References to a variable assigned literal od/path ending /od.
    for var in sorted(assigned_od_vars):
        pat = r"\$(?:" + re.escape(var) + r"|\{" + re.escape(var) + r"\})(?![A-Za-z0-9_])"
        if re.search(pat, scan):
            errors.append(
                f"indirect od invocation via variable ${var} is forbidden"
            )
    # Also catch assignment used immediately through nested command substitution
    # or quotes even if token scanner split it; assignment itself is only flagged
    # when referenced.
    return errors


def check_text(text):
    added, files = split_input(text)
    errors = []

    def need(cond, msg):
        if not cond:
            errors.append(msg)

    # Only the intended file may be changed in a patch.
    if files:
        for f in files:
            if f != EXPECTED_TARGET:
                errors.append(f"unexpected changed file in patch: {f}")
        need(EXPECTED_TARGET in files, "patch does not modify expected AX53 hotplug file")

    # Remove full-line shell comments for command checks.
    code_lines = []
    for line in added.splitlines():
        s = line.lstrip()
        if s.startswith("#"):
            continue
        code_lines.append(line)
    code = "\n".join(code_lines)

    need("ax53_caldata()" in code, "missing ax53_caldata function")
    need('target="/lib/firmware/$FIRMWARE"' in code, "missing target firmware path")
    need('dir="${target%/*}"' in code, "missing target directory derivation")
    need('find_mtd_chardev "0:art"' in code, 'missing find_mtd_chardev "0:art"')

    # Calls: exact offsets/sizes and fail-closed exit.
    calls = re.findall(r"\bax53_caldata\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)", code)
    need(set(calls) == EXPECTED_CALLS and len(calls) == 2,
         f"unexpected ax53_caldata offset/size calls: {calls}")
    need(bool(re.search(r"ax53_caldata\s+0x1000\s+0x20000\s*\|\|\s*exit\s+1", code)),
         "missing/incorrect 2.4GHz call || exit 1")
    need(bool(re.search(r"ax53_caldata\s+0x26800\s+0x20000\s*\|\|\s*exit\s+1", code)),
         "missing/incorrect 5GHz call || exit 1")

    # D1: no direct or simple indirect od; hexdump invocation and status check.
    for od_err in find_od_errors(added):
        errors.append(od_err)
    need(bool(re.search(r"hexdump\s+-v\s+-n\s+4\s+-e\s+['\"]1/1 \"%02x\"['\"]", code)),
         "missing BusyBox-compatible hexdump invocation")
    need(bool(re.search(r"if\s+!\s+magic=\$\(hexdump\s+-v\s+-n\s+4\s+-e\s+['\"]1/1 \"%02x\"['\"]", code)),
         "missing explicit hexdump exit-status check")
    need(bool(re.search(r"magic\s*=\s*\$\(hexdump", code)) or "hexdump" in code,
         "missing hexdump output capture")

    # D2: decimal size normalization and decimal comparison.
    need(bool(re.search(r"size_dec=\$\(\(\s*\$?size\s*\)\)", code)),
         "missing size_dec=$((size)) decimal normalization")
    need(not re.search(r"\[\s*[^\]]*\s-(?:eq|ne|gt|ge|lt|le)\s+['\"]?\$size\b", code),
         "hex/raw $size used in test arithmetic comparison (obsolete defect)")
    need(bool(re.search(r'\$size_dec["\']?\s*-gt\s+0', code)),
         "missing positive decimal size check")
    need(bool(re.search(r"size_dec\s*%\s*512", code)),
         "missing 512-byte size alignment check")
    need(bool(re.search(r"count=\$\(\(\s*size_dec\s*/\s*512\s*\)\)", code)),
         "dd count must use decimal size_dec/512")
    need(bool(re.search(r'\[\s*"\$got"\s*(?:!=|-ne)\s*"\$size_dec"\s*\]', code)),
         "got/size comparison must use decimal $size_dec")
    unchecked_wc = []
    unchecked_hexdump = []
    for line in code.splitlines():
        if "wc -c" in line:
            if not (re.search(r"if\s+!\s+got=\$\(wc\s+-c", line) or
                    re.search(r"got=\$\(wc\s+-c[^\n]*\)\s*\|\|", line)):
                unchecked_wc.append(line.strip())
        if re.search(r'\bhexdump\s+-', line):
            if not (re.search(r"if\s+!\s+magic=\$\(hexdump\s+-v\s+-n\s+4\s+-e", line) or
                    re.search(r"magic=\$\(hexdump[^\n]*\)\s*\|\|", line)):
                unchecked_hexdump.append(line.strip())
    need(not unchecked_wc, f"unchecked wc -c command(s): {unchecked_wc[:2]}")
    need(not unchecked_hexdump, f"unchecked hexdump command(s): {unchecked_hexdump[:2]}")

    # Unique temp inside target dir, no fixed /tmp temp.
    need("/tmp/ax53-caldata" not in code, "fixed /tmp/ax53-caldata.bin path is forbidden")
    need('local tmp=""' in code or "tmp=''" in code or 'tmp=""' in code,
         "temporary variable must be initialized empty")
    need(not re.search(r"local\s+tmp\s*=\s*/", code), "local tmp must not be a fixed path")
    need(bool(re.search(r'mktemp\s+["\']?\$dir/\.ax53-caldata\.XXXXXX["\']?', code)),
         "mktemp template must be inside target dir with XXXXXX")
    need(not re.search(r"mktemp\s+[^\n]*?/tmp", code),
         "mktemp must not create temp under /tmp")

    # Cleanup and trap.
    need(bool(re.search(r'if\s+!\s+dd\s+if="\$mtd"\s+of="\$tmp"', code)),
         "dd read command/status check missing")
    need(bool(re.search(r"dd\s+if=\"\$mtd\"\s+of=\"\$tmp\"\s+bs=512", code)) and
         bool(re.search(r"skip=\$\(\(\s*off\s*/\s*512\s*\)\)", code)),
         "ART read offset/bs must remain 512-based")
    need(bool(re.search(r'rm\s+-f\s+"\$tmp"', code)), "missing temp cleanup rm -f $tmp")
    need(bool(re.search(r"trap\s+['\"][^\n]*rm[^\n]*\$tmp", code)),
         "missing signal trap cleanup for $tmp")
    need("rm -f \"$target\"" in code or "ax53_target_valid" in code,
         "replacement should validate/remove only invalid existing target")
    need(not re.search(r'rm\s+-f\s+["\']?/lib/firmware/\$FIRMWARE', code),
         "early unconditional removal of existing target is forbidden")

    # Publish status + ordering after validation.
    need(bool(re.search(r'if\s+!\s+mv\s+-f\s+"\$tmp"\s+"\$target"', code)) or
         bool(re.search(r'mv\s+-f\s+"\$tmp"\s+"\$target"[^\n]*\|\|', code)),
         "missing checked publication mv -f $tmp $target")
    need(not re.search(r'mv\s+-f\s+"\$tmp"\s+["\']?/tmp', code),
         "publication must not target /tmp")
    # Ordering: validation tokens before mv, mktemp before dd.
    idx = {}
    for tok in ("mktemp", "dd if=\"$mtd\"", "wc -c", "hexdump", "$magic", "mv -f \"$tmp\" \"$target\""):
        idx[tok] = code.find(tok)
    for tok in ("mktemp", "dd if=\"$mtd\"", "wc -c", "hexdump", "$magic"):
        need(idx[tok] != -1 and idx[tok] < idx["mv -f \"$tmp\" \"$target\""],
             f"{tok} must occur before publication mv")
    need(idx["mktemp"] != -1 and idx["dd if=\"$mtd\""] != -1 and
         idx["mktemp"] < idx["dd if=\"$mtd\""],
         "mktemp must occur before dd")

    # Magic value must remain expected; catch changed magic literals compared to $magic.
    need(bool(re.search(r'\$magic[^\n]*(?:!=|=)[^\n]*"\s*01000404\s*"', code)) or
         bool(re.search(r'"01000404"\s*\][^\n]*\$magic', code)) or
         bool(re.search(r'\$magic[^\n]*!= "01000404"', code)),
         "expected magic 01000404 comparison missing")
    magic_literals = set(re.findall(r'\$magic[^\n]*(?:!=|=)[^\n]*"([0-9a-fA-F]{8})"', code))
    magic_literals |= set(re.findall(r'"([0-9a-fA-F]{8})"[^\n]*\$magic', code))
    for lit in magic_literals:
        if lit.lower() != EXPECTED_MAGIC:
            errors.append(f"unexpected magic literal compared with $magic: {lit}")

    # No ART/MTD writes.
    for pat, msg in (
        (r"\b(?:mtd|nand|ubi)\s+(?:write|erase)\b", "forbidden MTD/NAND/UBI write command"),
        (r"\bflash_erase\b", "forbidden flash_erase command"),
        (r"\bdd\b[^\n]*\bof=[\"']?(?:\$mtd|/dev/mtd)", "forbidden dd write to MTD"),
    ):
        need(not re.search(pat, code, re.IGNORECASE), msg)

    # No invented checksum/XOR validation.
    need(not re.search(r"\b(?:xor\w*|sha1sum|sha256sum|md5sum|cksum)\b", code, re.IGNORECASE),
         "unproven XOR/checksum validation must not be added")

    # Remove old unvalidated caldata_extract calls for AX53 offsets when in a patch.
    if files:
        removed = "\n".join(line[1:] for line in text.splitlines()
                            if line.startswith("-") and not line.startswith("---"))
        for off in ("0x1000", "0x26800"):
            need(f'caldata_extract "0:art" {off} 0x20000' in removed,
                 f"old AX53 caldata_extract {off} not removed")

    return errors


FIXTURE = """+++ b/target/linux/qualcommax/ipq50xx/base-files/etc/hotplug.d/firmware/11-ath11k-caldata
+if [ -e /lib/firmware/$FIRMWARE ]; then
+\tcase "$(board_name)" in
+\ttplink,archer-ax53-v1)
+\t\t# keep an existing target until the new validated file is ready
+\t\t;;
+\t*)
+\t\texit 0
+\t\t;;
+\tesac
+fi
+ax53_target_valid() {
+\tlocal target=$1
+\tlocal size_dec=$2
+\tlocal got magic
+\t[ -f "$target" ] || return 1
+\tif ! got=$(wc -c < "$target" 2>/dev/null); then
+\t\treturn 1
+\tfi
+\t[ "$got" = "$size_dec" ] || return 1
+\tif ! magic=$(hexdump -v -n 4 -e '1/1 "%02x"' "$target" 2>/dev/null); then
+\t\treturn 1
+\tfi
+\t[ "$magic" = "01000404" ]
+}
+ax53_caldata() {
+\tlocal off=$1
+\tlocal size=$2
+\tlocal target="/lib/firmware/$FIRMWARE"
+\tlocal dir="${target%/*}"
+\tlocal size_dec=$((size))
+\tlocal tmp=""
+\tlocal mtd got magic
+\t[ $((off % 512)) -eq 0 ] || {
+\t\tlogger -t ath11k-caldata "AX53: offset not 512-byte aligned"
+\t\treturn 1
+\t}
+\t[ "$size_dec" -gt 0 ] && [ $((size_dec % 512)) -eq 0 ] || {
+\t\tlogger -t ath11k-caldata "AX53: invalid window size"
+\t\treturn 1
+\t}
+\tif [ -e "$target" ] && [ ! -f "$target" ]; then
+\t\tlogger -t ath11k-caldata "AX53: target is not a regular file"
+\t\treturn 1
+\tfi
+\tif [ -f "$target" ]; then
+\t\tif ! ax53_target_valid "$target" "$size_dec"; then
+\t\t\tlogger -t ath11k-caldata "AX53: removing invalid existing $FIRMWARE"
+\t\t\trm -f "$target" || {
+\t\t\t\tlogger -t ath11k-caldata "AX53: cannot remove invalid existing $FIRMWARE"
+\t\t\t\treturn 1
+\t\t\t}
+\t\tfi
+\tfi
+\tmtd=$(find_mtd_chardev "0:art")
+\tif [ -z "$mtd" ]; then
+\t\tlogger -t ath11k-caldata "AX53: no MTD char device for 0:art"
+\t\treturn 1
+\tfi
+\ttmp=$(mktemp "$dir/.ax53-caldata.XXXXXX") || {
+\t\tlogger -t ath11k-caldata "AX53: cannot create temporary file"
+\t\treturn 1
+\t}
+\ttrap '[ -n "$tmp" ] && rm -f "$tmp"' HUP INT TERM
+\tif ! dd if="$mtd" of="$tmp" bs=512 skip=$((off / 512)) count=$((size_dec / 512)) 2>/dev/null; then
+\t\tlogger -t ath11k-caldata "AX53: read error"
+\t\trm -f "$tmp"
+\t\ttrap - HUP INT TERM
+\t\treturn 1
+\tfi
+\tif ! got=$(wc -c < "$tmp" 2>/dev/null); then
+\t\tlogger -t ath11k-caldata "AX53: cannot read size"
+\t\trm -f "$tmp"
+\t\ttrap - HUP INT TERM
+\t\treturn 1
+\tfi
+\tif [ "$got" != "$size_dec" ]; then
+\t\tlogger -t ath11k-caldata "AX53: short read"
+\t\trm -f "$tmp"
+\t\ttrap - HUP INT TERM
+\t\treturn 1
+\tfi
+\tif ! magic=$(hexdump -v -n 4 -e '1/1 "%02x"' "$tmp" 2>/dev/null); then
+\t\tlogger -t ath11k-caldata "AX53: hexdump failed"
+\t\trm -f "$tmp"
+\t\ttrap - HUP INT TERM
+\t\treturn 1
+\tfi
+\tif [ "$magic" != "01000404" ]; then
+\t\tlogger -t ath11k-caldata "AX53: bad magic"
+\t\trm -f "$tmp"
+\t\ttrap - HUP INT TERM
+\t\treturn 1
+\tfi
+\tif ! mv -f "$tmp" "$target"; then
+\t\tlogger -t ath11k-caldata "AX53: failed to publish"
+\t\trm -f "$tmp"
+\t\ttrap - HUP INT TERM
+\t\treturn 1
+\tfi
+\ttmp=""
+\ttrap - HUP INT TERM
+\treturn 0
+}
+ax53_caldata 0x1000 0x20000 || exit 1
+ax53_caldata 0x26800 0x20000 || exit 1
--- a/target/linux/qualcommax/ipq50xx/base-files/etc/hotplug.d/firmware/11-ath11k-caldata
-caldata_extract "0:art" 0x1000 0x20000
-caldata_extract "0:art" 0x26800 0x20000
"""


def selftest():
    def expect(label, text, should_pass):
        errs = check_text(text)
        ok = (not errs) == should_pass
        print(f"selftest {label}: {'PASS' if ok else 'FAIL'}"
              + ("" if ok else f" errors={errs[:3]}"))
        return ok

    cases = []
    cases.append(expect("valid", FIXTURE, True))
    cases.append(expect("old-od-defect",
                        FIXTURE.replace(
                            "+\tif ! magic=$(hexdump -v -n 4 -e '1/1 \"%02x\"' \"$tmp\" 2>/dev/null); then\n",
                            "+\tmagic=$(od -An -tx1 -N4 \"$tmp\" | tr -d ' \\n')\n+\tif [ \"$magic\" != \"01000404\" ]; then\n"),
                        False))
    cases.append(expect("direct-od-appended", FIXTURE + "+od -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1\n", False))
    cases.append(expect("quoted-od-command", FIXTURE + "+'od' -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1\n", False))
    cases.append(expect("od_cmd-alias", FIXTURE + "+od_cmd=od\n+$od_cmd -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1\n", False))
    cases.append(expect("OD-alias-quoted", FIXTURE + "+OD='od'\n+\"$OD\" -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1\n", False))
    cases.append(expect("od_cmd-line-continuation",
                        FIXTURE + "+od_cmd=o\\\n+d; $od_cmd -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1\n",
                        False))
    cases.append(expect("od-path", FIXTURE + "+/usr/bin/od -An -tx1 -N4 \"$tmp\" >/dev/null 2>&1\n", False))
    cases.append(expect("eval-od", FIXTURE + "+eval \"od -An -tx1 -N4 \\\"$tmp\\\"\" >/dev/null 2>&1\n", False))
    cases.append(expect("sh-c-od", FIXTURE + "+sh -c \"od -An -tx1 -N4 \\\"$tmp\\\"\" >/dev/null 2>&1\n", False))
    cases.append(expect("harmless-comment-and-words",
                        FIXTURE + "+# od -An -tx1 -N4 (comment only)\n+: ordinary od_text method code\n",
                        True))
    cases.append(expect("old-hex-size-defect",
                        FIXTURE.replace('+\tif [ "$got" != "$size_dec" ]; then',
                                        '+\tif [ "$got" -ne "$size" ]; then'),
                        False))
    cases.append(expect("missing-size-dec",
                        FIXTURE.replace("+\tlocal size_dec=$((size))\n", ""),
                        False))
    cases.append(expect("missing-wc-status",
                        FIXTURE.replace("+\tif ! got=$(wc -c < \"$tmp\" 2>/dev/null); then\n",
                                        "+\tgot=$(wc -c < \"$tmp\" 2>/dev/null)\n+\tif false; then\n"),
                        False))
    cases.append(expect("missing-hexdump-status",
                        FIXTURE.replace("+\tif ! magic=$(hexdump -v -n 4 -e '1/1 \"%02x\"' \"$tmp\" 2>/dev/null); then\n",
                                        "+\tmagic=$(hexdump -v -n 4 -e '1/1 \"%02x\"' \"$tmp\" 2>/dev/null)\n+\tif false; then\n"),
                        False))
    cases.append(expect("fixed-temp",
                        FIXTURE.replace('+\ttmp=$(mktemp "$dir/.ax53-caldata.XXXXXX") || {\n',
                                        '+\tlocal tmp=/tmp/ax53-caldata.bin\n+\trm -f "$tmp"\n+\tif false; then\n'),
                        False))
    cases.append(expect("no-cleanup",
                        FIXTURE.replace("+\t\trm -f \"$tmp\"\n", "")
                              .replace("+\ttrap '[ -n \"$tmp\" ] && rm -f \"$tmp\"' HUP INT TERM\n", ""),
                        False))
    cases.append(expect("no-mv-status",
                        FIXTURE.replace("+\tif ! mv -f \"$tmp\" \"$target\"; then\n",
                                        "+\tmv -f \"$tmp\" \"$target\"\n+\tif false; then\n"),
                        False))
    cases.append(expect("art-write", FIXTURE + "+nand write 0x0 0x0 0x0\n", False))
    cases.append(expect("wrong-offset",
                        FIXTURE.replace("ax53_caldata 0x1000 0x20000", "ax53_caldata 0x2000 0x20000"),
                        False))
    cases.append(expect("wrong-size",
                        FIXTURE.replace("ax53_caldata 0x1000 0x20000", "ax53_caldata 0x1000 0x10000"),
                        False))
    cases.append(expect("wrong-magic",
                        FIXTURE.replace("01000404", "01000405"),
                        False))
    cases.append(expect("invented-xor", FIXTURE + "+xor_check() { xor_words; }\n", False))
    cases.append(expect("early-target-rm",
                        FIXTURE.replace("+\t\t# keep an existing target until the new validated file is ready\n",
                                        "+\t\trm -f \"/lib/firmware/$FIRMWARE\"\n"),
                        False))
    cases.append(expect("wrong-file",
                        FIXTURE.replace("+++ b/target/linux/qualcommax/ipq50xx/base-files/etc/hotplug.d/firmware/11-ath11k-caldata",
                                        "+++ b/target/linux/other"),
                        False))
    all_ok = all(cases)
    print("selftest:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("patch", nargs="?")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.patch:
        ap.error("patch or script path is required (or use --selftest)")
    text = Path(args.patch).read_text(encoding="utf-8", errors="replace")
    errors = check_text(text)
    if errors:
        for e in errors:
            print("FAIL:", e)
        print("RESULT: FAIL")
        return 1
    print("caldata patch static checks: PASS")
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
