#!/usr/bin/env python3
"""Read-only FIT (Flattened Image Tree) checker for AX53 build artifacts.

Parses the FDT structure directly (stdlib only) so it runs on Windows without
dumpimage or dtc. It verifies:
  * FDT header and structure;
  * the expected configuration node (default config@mp02.1 on AX53);
  * that kernel/fdt/ramdisk references resolve to existing image nodes;
  * embedded SHA1/SHA256/CRC32 hash values against the image data;
  * basic type/compression/size sanity for the kernel image.

Usage:
  check-fit.py path/to/initramfs-uImage.itb
  check-fit.py path/to/image.itb --expect-config config@mp02.1
"""

import argparse
import hashlib
import struct
import sys
import zlib
from pathlib import Path

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9


class Node:
    def __init__(self, name, parent=None):
        self.name = name
        self.parent = parent
        self.props = {}
        self.children = []

    def child(self, name):
        for c in self.children:
            if c.name == name:
                return c
        return None

    def path(self):
        parts = []
        n = self
        while n is not None:
            parts.append(n.name or "/")
            n = n.parent
        return "/" + "/".join(reversed(parts[:-1])) if len(parts) > 1 else "/"


def be32(buf, off):
    return struct.unpack_from(">I", buf, off)[0]


def cstr(buf, off):
    end = buf.index(b"\0", off)
    return buf[off:end].decode("utf-8", "replace")


def parse_fdt(blob):
    if len(blob) < 40 or be32(blob, 0) != FDT_MAGIC:
        raise ValueError("not an FDT/FIT blob (bad magic)")
    (magic, totalsize, off_struct, off_strings, off_mem, version,
     last_comp, cpuid, size_strings, size_struct) = struct.unpack_from(">10I", blob, 0)
    if totalsize > len(blob):
        raise ValueError(f"totalsize {totalsize} exceeds file size {len(blob)}")
    if off_struct + size_struct > len(blob) or off_strings + size_strings > len(blob):
        raise ValueError("FDT offsets exceed file size")
    strings = blob[off_strings:off_strings + size_strings]
    pos = off_struct
    end = off_struct + size_struct
    root = None
    stack = []
    while pos + 4 <= end:
        tok = be32(blob, pos)
        pos += 4
        if tok == FDT_BEGIN_NODE:
            name_end = blob.index(b"\0", pos)
            name = blob[pos:name_end].decode("utf-8", "replace")
            pos = (name_end + 1 + 3) & ~3
            node = Node(name, stack[-1] if stack else None)
            if stack:
                stack[-1].children.append(node)
            else:
                root = node
            stack.append(node)
        elif tok == FDT_END_NODE:
            if not stack:
                raise ValueError("unbalanced FDT_END_NODE")
            stack.pop()
        elif tok == FDT_PROP:
            if not stack or pos + 8 > end:
                raise ValueError("property outside node")
            length = be32(blob, pos)
            nameoff = be32(blob, pos + 4)
            pos += 8
            value = blob[pos:pos + length]
            if len(value) != length:
                raise ValueError("truncated property")
            pos = (pos + length + 3) & ~3
            pname = cstr(strings, nameoff)
            stack[-1].props[pname] = value
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            break
        else:
            raise ValueError(f"unknown FDT token {tok:#x} at {pos - 4:#x}")
    if root is None:
        raise ValueError("empty FDT")
    return root, totalsize


def prop_str(node, name, default=""):
    v = node.props.get(name)
    if v is None:
        return default
    return v.split(b"\0", 1)[0].decode("utf-8", "replace")


def prop_int(node, name, default=None):
    v = node.props.get(name)
    if v is None or len(v) != 4:
        return default
    return struct.unpack(">I", v)[0]


def image_data(blob, node):
    if "data" in node.props:
        return node.props["data"]
    size = prop_int(node, "data-size")
    pos = prop_int(node, "data-position")
    if size is not None and pos is not None:
        return blob[pos:pos + size]
    return None


def verify_hashes(img_node, data):
    results = []
    for c in img_node.children:
        if not c.name.startswith("hash"):
            continue
        algo = prop_str(c, "algo").lower()
        stored = c.props.get("value")
        if stored is None:
            results.append((c.name, algo, False, "no value property"))
            continue
        if algo == "crc32":
            digest = struct.pack(">I", zlib.crc32(data) & 0xFFFFFFFF)
        elif algo in ("sha1", "sha256", "sha384", "sha512", "md5"):
            digest = hashlib.new(algo, data).digest()
        else:
            results.append((c.name, algo, False, "unsupported algorithm"))
            continue
        ok = (digest == stored)
        results.append((c.name, algo, ok, f"stored={stored.hex()[:16]}... calc={digest.hex()[:16]}..."))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--expect-config", default="config@mp02.1")
    ap.add_argument("--no-hashes", action="store_true")
    args = ap.parse_args()

    path = Path(args.image)
    blob = path.read_bytes()
    errors = []
    warn = []
    try:
        root, totalsize = parse_fdt(blob)
    except ValueError as exc:
        print(f"[FAIL] {path.name}: {exc}")
        return 1

    print(f"[OK] {path.name}: FDT totalsize={totalsize} bytes (file {len(blob)})")
    images = root.child("images")
    configs = root.child("configurations")
    if images is None:
        errors.append("missing /images node")
    if configs is None:
        errors.append("missing /configurations node")
    if errors:
        for e in errors:
            print(f"[FAIL] {e}")
        return 1

    default_cfg = prop_str(configs, "default")
    print(f"images: {', '.join(c.name for c in images.children)}")
    print(f"config default: {default_cfg or '(none)'}")

    cfg = configs.child(args.expect_config)
    if cfg is None:
        errors.append(f"expected config node {args.expect_config} not found "
                      f"(present: {', '.join(c.name for c in configs.children)})")
    else:
        print(f"[OK] config node {args.expect_config} present")
        if default_cfg and default_cfg != args.expect_config:
            warn.append(f"default config is {default_cfg}, expected {args.expect_config}")

    img_by_name = {c.name: c for c in images.children}
    for img in images.children:
        data = image_data(blob, img)
        typ = prop_str(img, "type")
        comp = prop_str(img, "compression")
        if data is None:
            errors.append(f"{img.name}: no inline data/data-position")
            continue
        desc = f"{img.name}: type={typ or '?'} compression={comp or '?'} size={len(data)} sha256={hashlib.sha256(data).hexdigest()[:16]}..."
        print(desc)
        if typ == "kernel" and len(data) < 1024 * 1024:
            warn.append(f"{img.name}: kernel data only {len(data)} bytes")
        if typ == "flat_dt" and (len(data) < 40 or be32(data, 0) != FDT_MAGIC):
            errors.append(f"{img.name}: flat_dt data does not start with FDT magic")
        if not args.no_hashes:
            for name, algo, ok, detail in verify_hashes(img, data):
                mark = "OK" if ok else "FAIL"
                print(f"    hash {name} ({algo}): {mark} {detail}")
                if not ok:
                    errors.append(f"{img.name}: hash {name} ({algo}) mismatch")

    if cfg is not None:
        for key in ("kernel", "fdt", "ramdisk", "loadables"):
            val = prop_str(cfg, key)
            if not val:
                if key in ("kernel", "fdt"):
                    errors.append(f"config {args.expect_config}: missing {key} reference")
                continue
            for ref in val.split(","):
                ref = ref.strip()
                if ref not in img_by_name:
                    errors.append(f"config references {key}={ref}, but image node is missing")
                else:
                    expect_type = {"kernel": "kernel", "fdt": "flat_dt", "ramdisk": "ramdisk"}.get(key)
                    got = prop_str(img_by_name[ref], "type")
                    if expect_type and got != expect_type:
                        errors.append(f"config {key}={ref} has type {got!r}, expected {expect_type!r}")
        print(f"config {args.expect_config}: kernel={prop_str(cfg,'kernel')} "
              f"fdt={prop_str(cfg,'fdt')} ramdisk={prop_str(cfg,'ramdisk') or '-'}")

    for w in warn:
        print(f"[WARN] {w}")
    for e in errors:
        print(f"[FAIL] {e}")
    print("RESULT:", "PASS" if not errors else "FAIL")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
