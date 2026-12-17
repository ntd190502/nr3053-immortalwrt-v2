#!/usr/bin/env python3
"""Merge upstream mt7981-ax3000.config (for latest MTK Wi-Fi/SDK flags) with
nr3053-clean.defconfig, stripping other devices, upstream bloatware, and
conflicting =y flags that belong as =m on the APK kmods feed."""

import re
import sys
from pathlib import Path

FORBIDDEN_SUBSTRINGS = (
    "luci-theme-argon",
    "luci-app-argon",
    "luci-theme-bootstrap-mod",
    "luci-app-upnp",
    "miniupnpd",
    "zram-swap",
    "luci-app-passwall",
    "luci-app-ssr-plus",
    "luci-app-vssr",
    "luci-app-rclone",
    "default-settings",
    "automount",
    "autosamba",
    "adguardhome",
    "luci-app-adblock",
    "luci-app-ddns",
    "tailscale",
    "-zh-cn",
    "LUCI_LANG_zh_Hans",
)

FORBIDDEN_EXACT = {
    "CONFIG_MTK_MEMORY_SHRINK_AGGRESS",
    "CONFIG_PACKAGE_kmod-ata-core",
    "CONFIG_PACKAGE_ebtables",
    "CONFIG_PACKAGE_kmod-ebtables",
    "CONFIG_PACKAGE_kmod-ebtables-ipv4",
    "CONFIG_PACKAGE_kmod-ebtables-ipv6",
    "CONFIG_PACKAGE_blockd",
    "CONFIG_PACKAGE_kmod-fs-autofs4",
    "CONFIG_PACKAGE_libfido2",
    "CONFIG_PACKAGE_libcbor",
    "CONFIG_PACKAGE_libevdev",
    "CONFIG_PACKAGE_libudev-zero",
    "CONFIG_PACKAGE_hnat-detect",
    "CONFIG_PACKAGE_openssh-keygen",
    "CONFIG_PACKAGE_libstdcpp",
    "CONFIG_PACKAGE_tcpdump",
    "CONFIG_PACKAGE_libpcap",
    "CONFIG_PACKAGE_libopenssl-devcrypto",
    "CONFIG_PACKAGE_libopenssl-afalg_sync",
    "CONFIG_PACKAGE_kmod-cryptodev",
    "CONFIG_PACKAGE_mtk-smp",
    "CONFIG_PACKAGE_wpad-openssl",
    "CONFIG_PACKAGE_wpad-basic-mbedtls",
    "CONFIG_PACKAGE_urngd",
    "CONFIG_PACKAGE_luci-compat",
    # Keep these strictly as =m from overlay, never forced =y by upstream
    "CONFIG_PACKAGE_kmod-tun",
    "CONFIG_PACKAGE_kmod-nft-tproxy",
    "CONFIG_PACKAGE_kmod-nft-socket",
    "CONFIG_PACKAGE_kmod-nft-compat",
    "CONFIG_PACKAGE_kmod-ifb",
    "CONFIG_PACKAGE_kmod-macvlan",
    "CONFIG_PACKAGE_kmod-mppe",
    "CONFIG_PACKAGE_kmod-zram",
}


def parse_config(lines: list[str]) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        m_set = re.match(r"^(CONFIG_[A-Za-z0-9_.-]+)=(.*)$", line)
        if m_set:
            items.append((m_set.group(1), m_set.group(0)))
            continue
        m_unset = re.match(r"^#\s*(CONFIG_[A-Za-z0-9_.-]+)\s+is not set$", line)
        if m_unset:
            items.append((m_unset.group(1), m_unset.group(0)))
    return items


def should_drop_upstream(sym: str) -> bool:
    if sym.startswith("CONFIG_TARGET_DEVICE_mediatek_filogic_DEVICE_") and not sym.endswith("_viettel_nr3053"):
        return True
    if sym.startswith("CONFIG_TARGET_DEVICE_PACKAGES_mediatek_filogic_DEVICE_") and not sym.endswith("_viettel_nr3053"):
        return True
    if sym in FORBIDDEN_EXACT:
        return True
    for bad in FORBIDDEN_SUBSTRINGS:
        if bad in sym:
            return True
    return False


def main() -> int:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <upstream.config> <overlay.defconfig> <out.config>", file=sys.stderr)
        return 1

    up_path, ov_path, out_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    merged: dict[str, str] = {}

    for sym, line in parse_config(up_path.read_text(encoding="utf-8").splitlines()):
        if not should_drop_upstream(sym):
            merged[sym] = line

    for sym, line in parse_config(ov_path.read_text(encoding="utf-8").splitlines()):
        merged[sym] = line

    out_path.write_text("\n".join(merged.values()) + "\n", encoding="utf-8", newline="\n")
    print(f"Generated {out_path} with {len(merged)} symbols.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
