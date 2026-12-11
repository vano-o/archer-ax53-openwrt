# Known limits

This list is deliberately pessimistic. Most items are unresolved, not
"probably fine".

## Hardware coverage

- The port was exercised on one physical **AX53 EU v1.0** unit. An AX53
  **RU v1.0** has the same model string in the stock support list, but the
  bootloader version, secure-boot fuses, ART contents, regional data and UBI
  geometry were never compared byte-for-byte.
- The external radio is documented as QCN6102; the binding and firmware
  family are shared with QCN6122. The binding name alone does not identify
  the silicon.
- LAN jack mapping against the enclosure labels is not fully validated.
- Button and LED mappings beyond what the DTS describes are not validated.

## Boot and storage

- The device profile refuses generic `sysupgrade` on purpose. Installation
  requires a device-specific NAND procedure that recreates the active UBI
  volumes; the exact commands and volume sizes were not published.
- A/B `rootfs`/`rootfs_1` slots exist, but a retained stock slot does **not**
  guarantee automatic fallback after a kernel starts and hangs.
- Warm reboot has not had a controlled acceptance test.
- Whether secure boot / signed-kernel enforcement is fused on a given unit is
  unknown. The bootloader contains authentication strings, but their presence
  does not prove enforcement.
- The stock recovery is an HTTP page in the bootloader. Its end-to-end
  behaviour (accept, write, reboot, restore) has not been proven on this
  hardware. Recovery does not restore a damaged bootloader or ART.
- UBI resize/volume recreation is the highest-risk part of any installation.
  A mistake there can make the stock slot unbootable even if ART is intact.

## Radios and memory

- 256 MiB physical RAM; Linux sees about 178.9 MiB after firmware/WCSS
  reservations. Both radios plus relayd plus a build with LuCI are tight.
- The stability series reduces ath11k RX/TX/monitor pools and changes
  wake-CE balancing. These are experimental memory measures, not upstream
  defaults.
- 5 GHz STA + AP concurrency on the same radio is the core of variant A.
  It is the intended design, but it has not been validated on this device.
- Variant A requires the AP and STA BSS on the same channel and beacon
  interval. A channel change on the upstream router forces a coordinated
  change on the repeater.
- 2.4 GHz in variant B is co-channel with the example upstream network and is
  usually crowded; HE20 is intentional.
- `relayd` is not a transparent L2 bridge: IPv6 is unsupported and some
  multicast/broadcast behaviour differs from a real bridge.

## Calibration

- Calibration must come from the same physical device. The hotplug script
  checks structure, not provenance: two valid-looking windows could still be
  swapped or belong to another board.
- The script fails closed when the ART read is short or the magic is wrong.
  That protects NAND, but it also means Wi-Fi will not come up if the offsets
  are wrong for a future hardware revision.
- The hotplug script must run before the driver probes. A race there would
  surface as a missing `board.bin`, not as a clean error.

## Build

- The pinned OpenWrt commit is a moving target for upstream changes; the
  patches are only tested against that exact revision.
- The GitHub Actions build produces reference artifacts. It does not test
  boot, radios, relayd or recovery.
- No binary release is provided. Do not treat a successful CI run as evidence
  that an image is safe to flash.

## Reporting

When reporting a problem, include the exact OpenWrt commit, the patch series
hash, the device variant (EU/RU), the bootloader version, and the relevant
kernel/ath11k log lines. Never include ART, MAC addresses, keys or full NAND
dumps.
