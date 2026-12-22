#!/bin/sh
# AX53 CALDATA BusyBox runtime smoke test (to be run in a Linux CI job).
#
# This script is intentionally not run on the Windows authoring host: it
# requires a real BusyBox 1.38.0 binary. It builds a temporary target root,
# applies the candidate/replacement patch to the post-0003 fixture, and runs
# the resulting hotplug script with PATH containing ONLY symlinks to the
# supplied BusyBox binary (no GNU coreutils fallback).
#
# Usage:
#   run-busybox-smoke.sh /path/to/busybox candidate.patch fixture.after-0003
#
# Expected output: "BUSYBOX RUNTIME SMOKE: PASS" and exit 0.

set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: $0 /path/to/busybox candidate.patch base_fixture" >&2
    exit 2
fi

BUSYBOX=$1
PATCH=$2
BASE=$3

[ -x "$BUSYBOX" ] || { echo "BusyBox binary not executable: $BUSYBOX" >&2; exit 2; }
[ -f "$PATCH" ] || { echo "patch not found: $PATCH" >&2; exit 2; }
[ -f "$BASE" ] || { echo "base fixture not found: $BASE" >&2; exit 2; }

WORK=$(mktemp -d) || { echo "mktemp -d failed" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

BIN="$WORK/bin"
mkdir -p "$BIN"
for app in sh hexdump mktemp dd wc mv rm logger printf cat; do
    ln -s "$BUSYBOX" "$BIN/$app"
done

# Verify symlinks were created; actual applet availability is exercised by
# the valid/negative cases below (no unverified --help assumption).
for app in sh hexdump mktemp dd wc mv rm logger printf; do
    [ -x "$BIN/$app" ] || { echo "BusyBox applet link missing: $app" >&2; exit 1; }
done

REL="target/linux/qualcommax/ipq50xx/base-files/etc/hotplug.d/firmware/11-ath11k-caldata"
REPO="$WORK/repo"
mkdir -p "$(dirname "$REPO/$REL")"
cp "$BASE" "$REPO/$REL"
(
    cd "$REPO"
    git init -q
    git apply --check "$PATCH"
    git apply "$PATCH"
)
SRC="$REPO/$REL"
"$BIN/sh" -n "$SRC" || { echo "BusyBox sh -n failed" >&2; exit 1; }

ROOT="$WORK/space root"
mkdir -p "$ROOT/lib/functions" "$ROOT/lib/firmware/ath11k/IPQ5018/hw1.0" \
         "$ROOT/lib/firmware/ath11k/QCN6122/hw1.0"
cat > "$ROOT/lib/functions/caldata.sh" <<'EOF'
find_mtd_chardev() {
    [ -n "${TEST_MTD:-}" ] && printf '%s\n' "$TEST_MTD"
}
EOF

cat > "$ROOT/pre.sh" <<'EOF'
#!/bin/sh
logger() { printf '%s\n' "$*" >> "$TEST_LOG"; }
board_name() { printf '%s\n' 'tplink,archer-ax53-v1'; }
EOF

sed \
  -e 's#^\. /lib/functions/caldata.sh$#. "$TEST_ROOT/lib/functions/caldata.sh"#' \
  -e 's#\[ -e /lib/firmware/\$FIRMWARE \]#[ -e "$TEST_ROOT/lib/firmware/$FIRMWARE" ]#' \
  -e 's#rm -f "/lib/firmware/\$FIRMWARE"#rm -f "$TEST_ROOT/lib/firmware/$FIRMWARE"#' \
  -e 's#local target="/lib/firmware/\$FIRMWARE"#local target="$TEST_ROOT/lib/firmware/$FIRMWARE"#' \
  "$SRC" > "$ROOT/body.sh"
cat "$ROOT/pre.sh" "$ROOT/body.sh" > "$ROOT/run.sh"
chmod +x "$ROOT/run.sh"
"$BIN/sh" -n "$ROOT/run.sh" || { echo "transformed script sh -n failed" >&2; exit 1; }

# Synthetic ART: 0x50000 zero bytes with magic at 0x1000 and 0x26800.
ART="$ROOT/art.bin"
"$BIN/dd" if=/dev/zero of="$ART" bs=1024 count=320 2>/dev/null
printf '\001\000\004\004' | "$BIN/dd" of="$ART" bs=1 seek=$((0x1000)) conv=notrunc 2>/dev/null
printf '\001\000\004\004' | "$BIN/dd" of="$ART" bs=1 seek=$((0x26800)) conv=notrunc 2>/dev/null
printf '\125' | "$BIN/dd" of="$ART" bs=1 seek=$((0x26800 + 0x100)) conv=notrunc 2>/dev/null

ART_BAD="$ROOT/art_bad.bin"
cp "$ART" "$ART_BAD"
printf '\005' | "$BIN/dd" of="$ART_BAD" bs=1 seek=$((0x1000)) conv=notrunc 2>/dev/null

ART_SHORT="$ROOT/art_short.bin"
"$BIN/dd" if="$ART" of="$ART_SHORT" bs=1024 count=64 2>/dev/null

run_case() {
    fw=$1
    art=$2
    log="$ROOT/log.txt"
    : > "$log"
    if env -i PATH="$BIN" TEST_ROOT="$ROOT" TEST_MTD="$art" TEST_LOG="$log" \
        FIRMWARE="$fw" "$BIN/sh" "$ROOT/run.sh" >/dev/null 2>&1; then
        rc=0
    else
        rc=$?
    fi
}

target_for() { printf '%s\n' "$ROOT/lib/firmware/$1"; }

# 1. Valid 2G and 5G board/cal files.
for spec in \
    "ath11k/IPQ5018/hw1.0/board.bin" \
    "ath11k/IPQ5018/hw1.0/cal-ahb-c000000.wifi.bin" \
    "ath11k/QCN6122/hw1.0/board.bin" \
    "ath11k/QCN6122/hw1.0/cal-ahb-b00a040.wifi.bin"
do
    rm -f "$(target_for "$spec")"
    run_case "$spec" "$ART"
    [ "$rc" -eq 0 ] || { echo "valid case failed: $spec rc=$rc" >&2; exit 1; }
    t=$(target_for "$spec")
    [ -f "$t" ] || { echo "target missing: $spec" >&2; exit 1; }
    size=$("$BIN/wc" -c < "$t")
    [ "$size" -eq $((0x20000)) ] || { echo "wrong size $spec: $size" >&2; exit 1; }
    magic=$("$BIN/hexdump" -v -n 4 -e '1/1 "%02x"' "$t")
    [ "$magic" = "01000404" ] || { echo "wrong magic $spec: $magic" >&2; exit 1; }
done

# 2. Bad magic -> fail, no target.
rm -f "$(target_for "ath11k/IPQ5018/hw1.0/board.bin")"
run_case "ath11k/IPQ5018/hw1.0/board.bin" "$ART_BAD"
[ "$rc" -ne 0 ] || { echo "bad magic was accepted" >&2; exit 1; }
[ ! -e "$(target_for "ath11k/IPQ5018/hw1.0/board.bin")" ] || { echo "bad magic published" >&2; exit 1; }

# 3. Short source -> fail, no target.
rm -f "$(target_for "ath11k/IPQ5018/hw1.0/board.bin")"
run_case "ath11k/IPQ5018/hw1.0/board.bin" "$ART_SHORT"
[ "$rc" -ne 0 ] || { echo "short source accepted" >&2; exit 1; }
[ ! -e "$(target_for "ath11k/IPQ5018/hw1.0/board.bin")" ] || { echo "short source published" >&2; exit 1; }

# 4. Missing MTD -> fail, no target.
rm -f "$(target_for "ath11k/IPQ5018/hw1.0/board.bin")"
run_case "ath11k/IPQ5018/hw1.0/board.bin" ""
[ "$rc" -ne 0 ] || { echo "missing MTD accepted" >&2; exit 1; }
[ ! -e "$(target_for "ath11k/IPQ5018/hw1.0/board.bin")" ] || { echo "missing MTD published" >&2; exit 1; }

# 5. Repeat valid run replaces stale target.
t=$(target_for "ath11k/IPQ5018/hw1.0/board.bin")
printf 'stale' > "$t"
run_case "ath11k/IPQ5018/hw1.0/board.bin" "$ART"
[ "$rc" -eq 0 ] || { echo "repeat valid failed rc=$rc" >&2; exit 1; }
[ "$("$BIN/wc" -c < "$t")" -eq $((0x20000)) ] || { echo "repeat did not replace" >&2; exit 1; }

# 6. Ensure no leftover hidden temp files.
if find "$ROOT/lib/firmware" -name '.ax53-caldata.*' | grep -q .; then
    echo "leftover temporary files found" >&2
    exit 1
fi

echo "BUSYBOX RUNTIME SMOKE: PASS"
exit 0
