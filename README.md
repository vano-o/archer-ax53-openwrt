# Archer AX53 v1 — experimental OpenWrt build recipes

Build recipes and static checks for an **experimental, community port** of
OpenWrt to the TP-Link Archer AX53 v1 (IPQ5018). This repository contains no
firmware binaries, no calibration data and no device backups. It is not
official OpenWrt support and it is **not a flashable release**.

The recipes target one concrete goal: turn the AX53 into a Wi-Fi repeater for
a network whose router stays the only DHCP/NAT/DNS server. Variant A uses one
5 GHz radio for both the uplink STA and the local AP; variant B uses a 5 GHz
uplink STA and a 2.4 GHz AP.

## What is here

| Path | Purpose |
| --- | --- |
| `ci/patches/0001…0004` | AX53 DTS, image profile, stability series, caldata extraction |
| `ci/seed.config` | Build seed: target, device, initramfs, relayd, wpad, ath11k firmware |
| `ci/overlay/` | Common UCI: one DHCP server, no NAT, relayd on `lan`+`wwan` |
| `ci/variants/a/` | 5 GHz STA → 5 GHz AP on the same channel |
| `ci/variants/b/` | 5 GHz STA → 2.4 GHz AP |
| `ci/variants/staging/` | First-boot config on `192.168.2.1/24` (no STA, no relayd) |
| `ci/validate-config.py` | Static UCI invariants check (stdlib only) |
| `ci/check-art.py` | Read-only structural check of an AX53 ART dump |
| `ci/check-fit.py` | Read-only FIT parser: config node, image references, embedded hashes |
| `ci/check-ubi.py` | Read-only UBI image check: EC/VID CRCs, volume table, bounds |
| `.github/workflows/ax53-build.yml` | Manual GitHub Actions build at a pinned OpenWrt commit |

## Build

The workflow is manual (`workflow_dispatch`) and uses a standard
`ubuntu-latest` runner. It:

1. checks out OpenWrt at `3ab520425b127d66617bfeb1e2805b4f20109f95`;
2. applies patches `0001`–`0004`, checking each one first;
3. runs `make defconfig` and asserts the AX53 device symbol is selected;
4. builds the image set and an initramfs FIT;
5. re-checks the package manifest and image sizes.

Artifacts are **reference artifacts**. They are useful to inspect the FIT,
the manifest and the initramfs, but the NAND image must not be written to a
device on the strength of a CI artifact alone.

Local read-only checks that work on Windows/Linux without dumpimage:

```sh
python3 ci/check-fit.py openwrt-...-initramfs-uImage.itb --expect-config config@mp02.1
python3 ci/check-ubi.py openwrt-...-squashfs-factory.ubi --expect kernel,rootfs
python3 ci/check-art.py ART.bin
```

`check-fit.py` verifies the FDT structure, the expected configuration node,
image references and every embedded CRC32/SHA1/SHA256 value. `check-ubi.py`
verifies erase-counter/VID header CRCs, the volume table and the image bounds.
Neither tool proves that the image boots.

## Hardware facts used by the recipes

- SoC: IPQ5018, 256 MiB RAM, 128 MiB NAND.
- 2.4 GHz: internal IPQ5018 radio.
- 5 GHz: external QCN6102-family radio, driven through the QCN6122-compatible
  binding and firmware family.
- Calibration is per-device and lives in `0:ART`:
  - IPQ5018 2.4 GHz window at `ART + 0x1000`, `0x20000` bytes;
  - external 5 GHz window at `ART + 0x26800`, `0x20000` bytes;
  - both windows start with `01 00 04 04`; XOR of little-endian 16-bit words
    over a window is `0xffff`.
- The firmware package has no `board-2.bin`, so ath11k uses the API1
  `board.bin` path and the hotplug script extracts the two ART windows.
  The script fails closed: it reads into `/tmp`, checks size/read/magic and
  only then installs the file.

No ART image, MAC address, board data or `caldata` file is part of this
repository. Each device must use its own calibration.

## Repeater topology

```
clients ── Wi-Fi ── AX53 (AP + relayd) ── Wi-Fi 5 GHz STA ── Keenetic Giga
                                                              │
                                                   DHCP / NAT / DNS / WAN
```

- Keenetic remains the only DHCP server and the only NAT router.
- AX53 has no DHCP server, no DNS listener and no masquerade in variants A/B.
- `relayd` forwards between `lan` and `wwan`; it is not a transparent L2
  bridge and has no IPv6 support.
- Variant A needs the AP and STA BSS on the same channel and beacon interval
  (channel 44 / HE80 in the example, matching a Keenetic 5 GHz network).
- The management address is deliberately outside the Keenetic DHCP pool.

All SSIDs and keys in the variants are placeholders. Replace them locally;
never commit real credentials.

## Safety boundaries

- **Do not flash** an image from this repository. The device profile includes
  a guard that refuses generic `sysupgrade`; installation needs a
  device-specific NAND procedure with verified backups.
- On the stock bootloader, recovery is an **HTTP page at `192.168.0.1`**
  (`Firmware Upgrade`, `action="testurl"`), not an automatic TFTP pull. The
  page validates the stock image's product/support list. TP-Link's AX-series
  procedure says to hold WPS (or Reset on some models) while powering on; the
  AX53 has a protruding WPS/Wi-Fi button and a recessed Reset button. This
  entry sequence has **not** been verified on the unit used for this port.
- NAND writes are safe only after: a full dump of the device's own NAND with a
  verified hash and a second read, a RAM-only initramfs boot, both radios
  working, and a proven path back to stock.
- The bootloader command set includes `nand read/write/erase`, `tftpput`,
  `tftpboot` and `ubi`, and the board uses A/B `rootfs`/`rootfs_1` slots.
  A retained stock slot does not guarantee automatic fallback after a kernel
  starts and hangs.
- Never publish ART, NAND dumps, MAC addresses, credentials or packet captures.

## Known limits

See [`docs/KNOWN-LIMITS.md`](docs/KNOWN-LIMITS.md).

## Credits and licensing

The AX53 port was published by Jick238 as
`experimental-openwrt-archer-ax53`; that repository was removed from GitHub in
December 2026. Patches `0001`–`0002` are vendored here from that work, with
upstream authorship and descriptions retained. Patches `0003`–`0004` add the
AX53 caldata extraction and its validation.

OpenWrt and the Linux kernel are licensed under GPL-2.0-only; see `LICENSE`.
Other components retain their own licenses and copyrights. This repository
is an independent build recipe collection and is not endorsed by TP-Link or
the OpenWrt project.
