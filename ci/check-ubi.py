#!/usr/bin/env python3
"""Read-only structural checker for an AX53 factory UBI image (stdlib only).

Checks the erase-counter and VID headers, CRC32 values, the UBI volume table and
per-LEB data CRCs. It does not replace U-Boot or ubinfo on a device, but it
catches truncated, shifted or overflowing images before anyone attempts a
flash.

Defaults match the AX53 NAND geometry used by the OpenWrt profile:
PEB 128 KiB, LEB 126976 bytes, VID header at 0x800, data at 0x1000.

Usage:
  check-ubi.py factory.ubi
  check-ubi.py factory.ubi --expect kernel,ubi_rootfs --max-bytes 44040192
"""

import argparse
import struct
import sys
import zlib
from pathlib import Path

UBI_EC_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"
LAYOUT_VOLUME_ID = 0x7FFFEFFF
UBI_MAX_VOLUMES = 128
VTBL_RECORD_SIZE = 172
VTBL_RECORD_CRC_LEN = 168


def crc32_ubi(data):
    # Linux crc32(UBI_CRC32_INIT=0xffffffff, data) without final xor.
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def parse_ec(blob):
    if len(blob) < 64 or blob[:4] != UBI_EC_MAGIC:
        return None
    version = blob[4]
    ec, vid_off, data_off, image_seq = struct.unpack_from(">QIII", blob, 8)
    stored = struct.unpack_from(">I", blob, 60)[0]
    return {
        "version": version,
        "ec": ec,
        "vid_off": vid_off,
        "data_off": data_off,
        "image_seq": image_seq,
        "crc_ok": crc32_ubi(blob[:60]) == stored,
    }


def parse_vid(blob):
    if len(blob) < 64 or blob[:4] != UBI_VID_MAGIC:
        return None
    version, vol_type, copy_flag, compat = blob[4], blob[5], blob[6], blob[7]
    vol_id, lnum = struct.unpack_from(">II", blob, 8)
    data_size, used_ebs, data_pad, data_crc = struct.unpack_from(">IIII", blob, 20)
    sqnum = struct.unpack_from(">Q", blob, 40)[0]
    stored = struct.unpack_from(">I", blob, 60)[0]
    return {
        "version": version,
        "vol_type": vol_type,
        "copy_flag": copy_flag,
        "compat": compat,
        "vol_id": vol_id,
        "lnum": lnum,
        "data_size": data_size,
        "used_ebs": used_ebs,
        "data_pad": data_pad,
        "data_crc": data_crc,
        "sqnum": sqnum,
        "crc_ok": crc32_ubi(blob[:60]) == stored,
    }


def parse_vtbl(blob):
    records = []
    for i in range(UBI_MAX_VOLUMES):
        rec = blob[i * VTBL_RECORD_SIZE:(i + 1) * VTBL_RECORD_SIZE]
        if len(rec) < VTBL_RECORD_SIZE:
            break
        reserved, align, data_pad = struct.unpack_from(">III", rec, 0)
        vol_type, upd_marker, name_len = struct.unpack_from(">BBH", rec, 12)
        if reserved == 0 and name_len == 0 and vol_type == 0:
            continue
        name = rec[16:16 + min(name_len, 127)].decode("utf-8", "replace")
        flags = rec[144]
        stored = struct.unpack_from(">I", rec, 168)[0]
        records.append({
            "vol_id": i,
            "name": name,
            "reserved_pebs": reserved,
            "alignment": align,
            "data_pad": data_pad,
            "vol_type": vol_type,
            "name_len": name_len,
            "flags": flags,
            "crc_ok": crc32_ubi(rec[:VTBL_RECORD_CRC_LEN]) == stored,
        })
    return records


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--peb-size", type=lambda x: int(x, 0), default=128 * 1024)
    ap.add_argument("--leb-size", type=lambda x: int(x, 0), default=126976)
    ap.add_argument("--expect", default="kernel,rootfs")
    ap.add_argument("--max-bytes", type=lambda x: int(x, 0), default=43008 * 1024)
    ap.add_argument("--partition-bytes", type=lambda x: int(x, 0), default=43008 * 1024)
    args = ap.parse_args()

    path = Path(args.image)
    data = path.read_bytes()
    errors = []
    warn = []
    peb = args.peb_size
    print(f"file: {path.name} ({len(data)} bytes)")
    if args.max_bytes and len(data) > args.max_bytes:
        errors.append(f"image {len(data)} bytes exceeds limit {args.max_bytes}")
    if len(data) % peb:
        errors.append(f"size is not a multiple of PEB {peb}")
    npeb = len(data) // peb
    print(f"PEBs: {npeb} x {peb} (remaining {len(data) % peb} bytes)")

    seqs = set()
    ec_bad = vid_bad = vid_missing = empty = 0
    per_vol = {}
    vtbl_blobs = {}
    for i in range(npeb):
        base = i * peb
        block = data[base:base + peb]
        ec = parse_ec(block)
        if ec is None:
            if block.count(0xFF) == len(block):
                empty += 1
            else:
                ec_bad += 1
            continue
        if not ec["crc_ok"]:
            ec_bad += 1
            continue
        seqs.add(ec["image_seq"])
        voff = ec["vid_off"]
        if voff + 64 > peb:
            errors.append(f"PEB {i}: vid_hdr_offset {voff} out of range")
            continue
        vid = parse_vid(block[voff:voff + 64])
        if vid is None:
            vid_missing += 1
            continue
        if not vid["crc_ok"]:
            vid_bad += 1
            continue
        if vid["vol_id"] == LAYOUT_VOLUME_ID:
            if vid["lnum"] in (0, 1) and ec["data_off"] + 128 * VTBL_RECORD_SIZE <= peb:
                vtbl_blobs[vid["lnum"]] = block[ec["data_off"]:ec["data_off"] + 128 * VTBL_RECORD_SIZE]
            continue
        if ec["data_off"] > peb or vid["data_size"] > args.leb_size or ec["data_off"] + vid["data_size"] > peb:
            errors.append(f"PEB {i}: data range out of bounds (offset {ec['data_off']}, size {vid['data_size']})")
            continue
        per_vol.setdefault(vid["vol_id"], {"pebs": [], "crc_ok": 0, "crc_bad": 0, "lnums": set(), "data_bytes": 0})
        v = per_vol[vid["vol_id"]]
        v["pebs"].append(i)
        v["lnums"].add(vid["lnum"])
        if vid["data_size"] == 0:
            continue
        payload = block[ec["data_off"]:ec["data_off"] + vid["data_size"]]
        v["data_bytes"] += vid["data_size"]
        if crc32_ubi(payload) == vid["data_crc"]:
            v["crc_ok"] += 1
        else:
            v["crc_bad"] += 1

    if empty:
        warn.append(f"{empty} empty (0xFF) PEBs")
    if ec_bad:
        errors.append(f"{ec_bad} PEBs with bad EC header/CRC")
    if vid_missing:
        errors.append(f"{vid_missing} PEBs without VID header")
    if vid_bad:
        errors.append(f"{vid_bad} PEBs with bad VID CRC")
    if len(seqs) > 1:
        errors.append(f"inconsistent image_seq values: {sorted(hex(s) for s in seqs)}")
    print(f"image_seq: {', '.join(hex(s) for s in sorted(seqs)) or '-'}; EC bad={ec_bad} VID bad={vid_bad} missing={vid_missing} empty={empty}")

    if not vtbl_blobs:
        errors.append("UBI volume table not found")
        records = []
    else:
        blob = vtbl_blobs.get(0) or next(iter(vtbl_blobs.values()))
        records = parse_vtbl(blob)
        if not records:
            errors.append("UBI volume table is empty or unreadable")
        for r in records:
            print(f"volume {r['vol_id']}: name={r['name']!r} reserved_pebs={r['reserved_pebs']} "
                  f"vol_type={r['vol_type']} flags={r['flags']} vtbl_crc={'ok' if r['crc_ok'] else 'BAD'}")
            if not r["crc_ok"]:
                errors.append(f"volume table record {r['vol_id']} CRC mismatch")
        names = [r["name"] for r in records]
        for want in [x for x in args.expect.split(",") if x]:
            if want not in names:
                errors.append(f"expected volume {want!r} not found (present: {names})")
        total_reserved = sum(r["reserved_pebs"] for r in records if r["vol_id"] in per_vol or r["reserved_pebs"] > 0)
        part_pebs = args.partition_bytes // peb
        if total_reserved > part_pebs:
            errors.append(f"volumes reserve {total_reserved} PEBs, partition has only {part_pebs}")

    for vol_id, info in sorted(per_vol.items()):
        rec = next((r for r in records if r["vol_id"] == vol_id), None)
        name = rec["name"] if rec else f"vol{vol_id}"
        if info["data_bytes"] == 0:
            print(f"data volume {vol_id} ({name}): pebs={len(info['pebs'])} lnums={min(info['lnums'])}..{max(info['lnums'])} "
                  f"dynamic (no per-LEB data CRC)")
        else:
            print(f"data volume {vol_id} ({name}): pebs={len(info['pebs'])} lnums={min(info['lnums'])}..{max(info['lnums'])} "
                  f"data_crc_ok={info['crc_ok']} bad={info['crc_bad']} bytes={info['data_bytes']}")
        if info["crc_bad"]:
            errors.append(f"volume {vol_id} ({name}): {info['crc_bad']} LEB data CRC failures")
        if rec and len(info["pebs"]) != rec["reserved_pebs"]:
            warn.append(f"volume {vol_id} ({name}): {len(info['pebs'])} data PEBs vs reserved_pebs={rec['reserved_pebs']}")

    for w in warn:
        print(f"[WARN] {w}")
    for e in errors:
        print(f"[FAIL] {e}")
    print("RESULT:", "PASS" if not errors else "FAIL")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
