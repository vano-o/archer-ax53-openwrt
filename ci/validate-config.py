#!/usr/bin/env python3
"""Static checks for the AX53 repeater UCI draft (stdlib only).

This is NOT QEMU and NOT a hardware test. It parses the UCI text and checks
invariants from RESEARCH-STAGE5-CI-QEMU.md: one DHCP server, no NAT, relayd
on lan+wwan, STA on wwan, AP on lan, same radio/channel for variant A.

Usage:
  python validate-config.py --dir overlay --wireless variants/a/wireless --variant a
"""

import argparse
import ipaddress
import re
import sys
from pathlib import Path

FAIL = []
PASS = []
WARN = []


def parse_uci(path):
    sections = []
    cur = None
    for lineno, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"config\s+(\S+)(?:\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+)))?", line)
        if m:
            name = next((g for g in m.groups()[1:] if g is not None), None)
            cur = {"type": m.group(1), "name": name, "opts": {}, "lists": {}}
            sections.append(cur)
            continue
        m = re.match(r"(option|list)\s+(\S+)\s+(.*)$", line)
        if not m:
            raise ValueError(f"{path}:{lineno}: malformed UCI line: {line[:80]!r}")
        if cur is None:
            raise ValueError(f"{path}:{lineno}: option/list outside a section")
        kind, key, val = m.groups()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        if kind == "option":
            cur["opts"][key] = val
        else:
            cur["lists"].setdefault(key, []).append(val)
    return sections


def check(cond, ok_msg, fail_msg):
    if cond:
        PASS.append(ok_msg)
    else:
        FAIL.append(fail_msg)


def find(sections, stype, name=None):
    out = [s for s in sections if s["type"] == stype]
    if name is not None:
        out = [s for s in out if s["name"] == name]
    return out


def one(sections, stype, name, fail_msg):
    got = find(sections, stype, name)
    check(len(got) == 1, f"{stype} '{name}' exists", fail_msg)
    return got[0] if got else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="overlay", help="directory with etc/config/*")
    ap.add_argument("--wireless", required=True, help="wireless file to check")
    ap.add_argument("--variant", choices=["a", "b"], required=True)
    args = ap.parse_args()

    base = Path(args.dir)
    for p in (base / "etc/config/network", base / "etc/config/dhcp",
              base / "etc/config/firewall", Path(args.wireless)):
        if p.exists() and p.read_bytes().startswith(b"\xef\xbb\xbf"):
            FAIL.append(f"UTF-8 BOM detected in {p}")

    def load_uci(p):
        try:
            return parse_uci(p)
        except (ValueError, OSError) as exc:
            FAIL.append(str(exc))
            return []

    net = load_uci(base / "etc/config/network")
    dhcp = load_uci(base / "etc/config/dhcp")
    fw = load_uci(base / "etc/config/firewall")
    wl = load_uci(Path(args.wireless))

    # --- network -----------------------------------------------------------
    lan = one(net, "interface", "lan", "missing interface 'lan'")
    if lan:
        check(lan["opts"].get("proto") == "static", "lan is static", "lan must be static")
        try:
            ip = ipaddress.IPv4Address(lan["opts"].get("ipaddr", ""))
        except ValueError:
            ip = None
        check(ip is not None and ip in ipaddress.ip_network("192.168.1.0/24"),
              "lan IP is inside 192.168.1.0/24", "lan IP is not a 192.168.1.0/24 address")
        check(ip is not None and not (ipaddress.IPv4Address("192.168.1.33") <= ip <= ipaddress.IPv4Address("192.168.1.152")),
              "lan IP is outside Keenetic DHCP pool 33-152",
              "lan IP collides with Keenetic DHCP pool 33-152")
        check(lan["opts"].get("ip6assign") == "0", "lan requests no IPv6 prefix",
              "lan must not request an IPv6 prefix (relayd is IPv4-only)")
        check(lan["opts"].get("device") == "br-lan", "lan uses br-lan", "lan must use br-lan")

    wan = one(net, "interface", "wwan", "missing interface 'wwan'")
    if wan:
        check(wan["opts"].get("proto") == "dhcp", "wwan is a DHCP client",
              "wwan must be a DHCP client")
        check("type" not in wan["opts"], "wwan is not a bridge", "wwan must not be a bridge")
        check("device" not in wan["opts"], "wwan has no fixed device (netifd binds the STA netdev)",
              "wwan must not pin a device; the STA netdev is created by mac80211")

    relay = one(net, "interface", "relay", "missing interface 'relay'")
    if relay:
        check(relay["opts"].get("proto") == "relay", "relay proto is 'relay'", "relay proto must be 'relay'")
        nets = set(relay["lists"].get("network", []))
        check(nets == {"lan", "wwan"}, "relay covers exactly lan+wwan",
              f"relay networks are {sorted(nets)}, expected lan+wwan")

    br = find(net, "device", "br_lan")
    if br:
        ports = set(br[0]["lists"].get("ports", []))
        want = {"wan", "lan1", "lan2", "lan3", "lan4"}
        check(br[0]["opts"].get("type") == "bridge", "br-lan is a bridge", "br-lan must be a bridge")
        check(ports == want, "br-lan includes all five jacks", f"br-lan ports are {sorted(ports)}")
    else:
        FAIL.append("missing device 'br_lan'")

    # --- dhcp --------------------------------------------------------------
    dns = one(dhcp, "dnsmasq", "dnsmasq", "missing dnsmasq section")
    if dns:
        check(dns["opts"].get("port") == "0", "dnsmasq DNS listener disabled (port 0)",
              "dnsmasq must not serve DNS (port 0)")

    dlan = one(dhcp, "dhcp", "lan", "missing dhcp section for lan")
    if dlan:
        check(dlan["opts"].get("ignore") == "1", "DHCP ignored on lan", "DHCP must be ignored on lan")
        check(dlan["opts"].get("dhcpv4") == "disabled", "DHCPv4 disabled on lan",
              "DHCPv4 must be disabled on lan")
        check(dlan["opts"].get("dhcpv6") == "disabled", "DHCPv6 disabled on lan",
              "DHCPv6 must be disabled on lan")
        check(dlan["opts"].get("ra") == "disabled", "RA disabled on lan", "RA must be disabled on lan")
        check(dlan["opts"].get("ndp") == "disabled", "NDP disabled on lan", "NDP must be disabled on lan")

    servers = [s for s in dhcp if s["type"] == "dhcp" and s["opts"].get("dhcpv4") == "server"]
    check(not servers, "no DHCPv4 server sections", "found a DHCPv4 server section")

    od = one(dhcp, "odhcpd", "odhcpd", "missing odhcpd section")
    if od:
        check(od["opts"].get("maindhcp") == "0", "odhcpd is not the main DHCP server",
              "odhcpd maindhcp must be 0")

    # --- firewall ----------------------------------------------------------
    zones = {z["opts"].get("name"): z for z in find(fw, "zone")}
    check("lan" in zones and "wwan" in zones, "lan and wwan zones exist", "missing lan or wwan zone")
    if "wwan" in zones:
        z = zones["wwan"]
        check(z["opts"].get("masq", "0") == "0", "NAT disabled on wwan (masq 0)",
              "masq must be 0 on wwan")
        check(z["opts"].get("input") == "REJECT", "input rejected on wwan",
              "input on wwan must be REJECT")
        check(set(z["lists"].get("network", [])) == {"wwan"}, "wwan zone covers only wwan",
              "wwan zone must cover exactly the wwan network")

    masq = [z["opts"].get("name") for z in find(fw, "zone") if z["opts"].get("masq") == "1"]
    check(not masq, "no zone enables masquerade", f"masquerade enabled in zones {masq}")

    fwd = {(f["opts"].get("src"), f["opts"].get("dest")) for f in find(fw, "forwarding")}
    check(("lan", "wwan") in fwd, "forwarding lan->wwan", "missing forwarding lan->wwan")
    check(("wwan", "lan") in fwd, "forwarding wwan->lan", "missing forwarding wwan->lan")

    dhcp_rule = [r for r in find(fw, "rule")
                 if r["opts"].get("src") == "wwan" and r["opts"].get("dest_port") == "68"]
    check(bool(dhcp_rule), "DHCP renew from wwan is allowed",
          "no firewall rule allowing DHCP renew from wwan")

    # --- wireless ----------------------------------------------------------
    devices = {d["name"]: d for d in find(wl, "wifi-device")}
    ifaces = find(wl, "wifi-iface")
    check("radio1" in devices, "radio1 defined", "radio1 is not defined")
    r1 = devices.get("radio1")
    if r1:
        check(r1["opts"].get("band") == "5g", "radio1 is 5 GHz", "radio1 must be 5 GHz")
        check(r1["opts"].get("channel") == "44", "radio1 channel 44", "radio1 must use channel 44")
        check(r1["opts"].get("htmode") == "HE80", "radio1 is HE80", "radio1 must be HE80")
        check(r1["opts"].get("beacon_int") == "100", "radio1 beacon interval 100 TU",
              "radio1 must set beacon_int 100 for beacon_int_infra_match")

    sta = [i for i in ifaces if i["opts"].get("device") == "radio1" and i["opts"].get("mode") == "sta"]
    check(len(sta) == 1, "exactly one STA on radio1", f"expected 1 STA on radio1, got {len(sta)}")
    if sta:
        check(sta[0]["opts"].get("network") == "wwan", "STA is bound to wwan",
              "STA must be bound to wwan")

    aps1 = [i for i in ifaces if i["opts"].get("device") == "radio1" and i["opts"].get("mode") == "ap"]
    if args.variant == "a":
        check(len(aps1) == 1, "exactly one AP on radio1", f"variant A needs 1 AP on radio1, got {len(aps1)}")
        if aps1:
            check(aps1[0]["opts"].get("network") == "lan", "AP on radio1 is bound to lan",
                  "AP on radio1 must be bound to lan")
        check("radio0" not in devices, "variant A does not start the 2.4 GHz radio",
              "variant A must not define radio0")
    else:
        check(not aps1, "variant B has no AP on the 5 GHz radio",
              "variant B must not run an AP on radio1")
        check("radio0" in devices, "radio0 defined for variant B", "variant B needs radio0 for the 2.4 GHz AP")
        r0 = devices.get("radio0")
        if r0:
            check(r0["opts"].get("band") == "2g", "radio0 is 2.4 GHz", "radio0 must be 2.4 GHz")
            check(r0["opts"].get("channel") == "11", "radio0 channel 11", "radio0 must use channel 11")
            check(r0["opts"].get("htmode") == "HE20", "radio0 is HE20", "radio0 must be HE20 (crowded band)")
        aps0 = [i for i in ifaces if i["opts"].get("device") == "radio0" and i["opts"].get("mode") == "ap"]
        check(len(aps0) == 1, "exactly one AP on radio0", f"variant B needs 1 AP on radio0, got {len(aps0)}")
        if aps0:
            check(aps0[0]["opts"].get("network") == "lan", "2.4 GHz AP is bound to lan",
                  "2.4 GHz AP must be bound to lan")

    forbidden = {"wds", "4addr", "mesh", "mesh_id", "mesh_fwding"}
    bad = []
    for s in net + dhcp + fw + wl:
        for k in list(s["opts"]) + list(s["lists"]):
            if k in forbidden:
                bad.append(k)
        if s["opts"].get("mode") in {"wds", "mesh", "adhoc"}:
            bad.append("mode=" + s["opts"]["mode"])
    check(not bad, "no WDS/4addr/mesh/adhoc options", f"forbidden options: {bad}")

    text = (base / "etc/config/network").read_text(encoding="utf-8")
    text += (base / "etc/config/firewall").read_text(encoding="utf-8")
    text += Path(args.wireless).read_text(encoding="utf-8")
    if "REPLACE_WITH_" in text:
        WARN.append("template placeholders REPLACE_WITH_* remain; fill them locally before use")

    print(f"variant {args.variant.upper()}: {len(PASS)} pass, {len(FAIL)} fail, {len(WARN)} warn")
    for p in PASS:
        print("  PASS  " + p)
    for w in WARN:
        print("  WARN  " + w)
    for f in FAIL:
        print("  FAIL  " + f)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
