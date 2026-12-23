#!/usr/bin/env python3
"""5-layer binary verification for NR3053 v2 ImmortalWrt + Aurora + Rust nr3053d release."""

import hashlib
import json
import struct
import sys
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

REQUIRED_MANIFEST_PKGS = [
    "luci-theme-aurora",
    "luci-app-aurora-config",
    "kmod-mt_wifi",
    "kmod-mediatek_hnat",
    "kmod-warp",
    "kmod-usb3",
    "kmod-usb-xhci-mtk",
    "kmod-usb-storage",
    "kmod-usb-storage-uas",
    "kmod-tcp-bbr",
    "kmod-sched-cake",
    "kmod-zram",
    "kmod-lib-zstd",
    "uboot-envtools",
    "ethtool",
    "luci-app-mtwifi-cfg",
    "luci-app-turboacc-mtk",
    "kmod-wireguard",
    "wireguard-tools",
    "luci-proto-wireguard",
]

FORBIDDEN_MANIFEST_PKGS = [
    "default-settings-chn",
    "default-settings",
    "automount",
    "autosamba",
    "miniupnpd",
    "luci-app-upnp",
    "luci-theme-argon",
    "adguardhome",
    "tailscale",
    "zram-swap",
    "kmod-ata-core",
    "libfido2-1",
    "libcbor0",
    "libevdev",
    "libudev-zero",
    "hnat-detect",
    "openssh-keygen",
    "tcpdump",
    "blockd",
    "libopenssl-devcrypto",
    "libopenssl-afalg_sync",
    "kmod-cryptodev",
    "mtk-smp",
    "wpad-openssl",
    "wpad-basic-mbedtls",
    "urngd",
    "luci-compat",
]

APK_FEED_URL = (
    "https://ntd190502.github.io/nr3053-immortalwrt-v2/"
    "targets/mediatek/filogic/packages/packages.adb"
)


def align4(n: int) -> int:
    return (n + 3) & ~3


def cstr(buf: bytes, offset: int) -> str:
    return buf[offset : buf.index(0, offset)].decode("utf-8", "strict")


def parse_fdt_header(buf: bytes) -> dict[str, int]:
    vals = struct.unpack_from(">10I", buf, 0)
    keys = (
        "magic",
        "totalsize",
        "off_dt_struct",
        "off_dt_strings",
        "off_mem_rsvmap",
        "version",
        "last_comp_version",
        "boot_cpuid_phys",
        "size_dt_strings",
        "size_dt_struct",
    )
    hdr = dict(zip(keys, vals))
    if hdr["magic"] != FDT_MAGIC:
        raise ValueError(f"Invalid FDT magic: {hex(hdr['magic'])}")
    return hdr


def parse_fit_images(fit: bytes) -> dict[str, dict]:
    hdr = parse_fdt_header(fit)
    pos = hdr["off_dt_struct"]
    end_pos = pos + hdr["size_dt_struct"]
    off_strings = hdr["off_dt_strings"]
    stack: list[str] = []
    images: dict[str, dict] = {}
    cur_img = None
    cur_hash = None

    while pos < end_pos:
        tok = struct.unpack_from(">I", fit, pos)[0]
        pos += 4
        if tok == FDT_BEGIN_NODE:
            end = fit.index(0, pos)
            name = fit[pos:end].decode("utf-8", "strict")
            pos += align4((end - pos) + 1)
            stack.append(name)
            if len(stack) == 3 and stack[1] == "images":
                cur_img = name
                images[cur_img] = {"hashes": {}}
            elif len(stack) == 4 and stack[1] == "images" and name.startswith("hash-"):
                cur_hash = name
                images[cur_img]["hashes"][cur_hash] = {}
        elif tok == FDT_END_NODE:
            if len(stack) == 4:
                cur_hash = None
            elif len(stack) == 3:
                cur_img = None
            stack.pop()
        elif tok == FDT_PROP:
            plen, nameoff = struct.unpack_from(">II", fit, pos)
            pos += 8
            val = fit[pos : pos + plen]
            pos += align4(plen)
            pname = cstr(fit, off_strings + nameoff)
            if cur_hash is not None:
                if pname == "algo":
                    images[cur_img]["hashes"][cur_hash]["algo"] = val.rstrip(b"\x00").decode()
                elif pname == "value":
                    images[cur_img]["hashes"][cur_hash]["value"] = val
            elif cur_img is not None and pname in ("data-position", "data-size"):
                images[cur_img][pname] = struct.unpack(">I", val)[0]
        elif tok == FDT_NOP:
            pass
        elif tok == FDT_END:
            break
    return images


def parse_dtb_props(dtb: bytes) -> dict[str, dict[str, bytes]]:
    hdr = parse_fdt_header(dtb)
    pos = hdr["off_dt_struct"]
    end_pos = pos + hdr["size_dt_struct"]
    off_strings = hdr["off_dt_strings"]
    stack: list[str] = []
    nodes: dict[str, dict[str, bytes]] = {}

    while pos < end_pos:
        tok = struct.unpack_from(">I", dtb, pos)[0]
        pos += 4
        if tok == FDT_BEGIN_NODE:
            end = dtb.index(0, pos)
            name = dtb[pos:end].decode("utf-8", "strict")
            pos += align4((end - pos) + 1)
            stack.append(name)
            path = "/" + "/".join(p for p in stack if p)
            nodes.setdefault(path, {})
        elif tok == FDT_END_NODE:
            stack.pop()
        elif tok == FDT_PROP:
            plen, nameoff = struct.unpack_from(">II", dtb, pos)
            pos += 8
            val = dtb[pos : pos + plen]
            pos += align4(plen)
            pname = cstr(dtb, off_strings + nameoff)
            path = "/" + "/".join(p for p in stack if p)
            nodes.setdefault(path, {})[pname] = val
        elif tok == FDT_NOP:
            pass
        elif tok == FDT_END:
            break
    return nodes


def check_sha256sums(release_dir: Path) -> None:
    sums_file = release_dir / "sha256sums"
    if not sums_file.is_file():
        raise AssertionError(f"Missing {sums_file}")
    verified = 0
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        expected, fname = line.split(None, 1)
        fname = fname.lstrip("*").strip()
        if fname == "sha256sums":
            continue
        target = release_dir / fname
        if not target.is_file():
            raise AssertionError(f"Missing file listed in sha256sums: {target}")
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual.lower() != expected.lower():
            raise AssertionError(f"SHA256 mismatch for {fname}: {actual} != {expected}")
        verified += 1
        print(f"  [OK] {fname} sha256={actual[:16]}...")
    assert verified >= 5, f"Expected >= 5 verified artifacts, got {verified}"


def check_fit_and_dtb(sysupgrade_itb: Path) -> None:
    fit = sysupgrade_itb.read_bytes()
    images = parse_fit_images(fit)
    for required_node in ("kernel-1", "fdt-1", "rootfs-1"):
        assert required_node in images, f"Missing FIT node {required_node}"

    for name, info in images.items():
        blob = fit[info["data-position"] : info["data-position"] + info["data-size"]]
        for hname, hinfo in info["hashes"].items():
            algo = hinfo["algo"]
            actual = (
                struct.pack(">I", zlib.crc32(blob) & 0xFFFFFFFF)
                if algo == "crc32"
                else hashlib.sha1(blob).digest()
            )
            assert actual == hinfo["value"], f"FIT hash mismatch at {name}/{hname} ({algo})"
            print(f"  [OK] FIT {name}/{hname} ({algo}) verified")

    fw_idx = fit.rfind(b"FWx0")
    assert fw_idx != -1, "Missing fwtool FWx0 trailer"
    total_meta_len = struct.unpack(">I", fit[fw_idx + 12 : fw_idx + 16])[0]
    json_start = fit.find(b"{", max(0, (fw_idx + 16) - total_meta_len), fw_idx)
    assert json_start != -1, "Missing JSON start in fwtool metadata"
    meta = json.loads(fit[json_start:fw_idx].decode("utf-8"))
    supported = set(meta.get("supported_devices") or [])
    assert {"viettel,nr3053", "sdmc,nr3053"}.issubset(supported), f"Unexpected supported_devices: {supported}"
    print(f"  [OK] fwtool supported_devices={sorted(supported)}")

    fdt_info = images["fdt-1"]
    dtb = fit[fdt_info["data-position"] : fdt_info["data-position"] + fdt_info["data-size"]]
    nodes = parse_dtb_props(dtb)

    for usb_node in ("/soc/usb@11200000", "/soc/usb-phy@11e10000"):
        st = nodes.get(usb_node, {}).get("status", b"").rstrip(b"\x00").decode()
        assert st == "okay", f"Expected {usb_node} status='okay', got {st!r}"
        print(f"  [OK] DTB {usb_node} status={st!r}")

    hnat = nodes.get("/soc/hnat@15000000", {})
    hnat_status = hnat.get("status", b"").rstrip(b"\x00").decode()
    hnat_wan = hnat.get("mtketh-wan", b"").rstrip(b"\x00").decode()
    hnat_lan = hnat.get("mtketh-lan", b"").rstrip(b"\x00").decode()
    hnat_gmac = struct.unpack(">I", hnat["mtketh-max-gmac"])[0] if "mtketh-max-gmac" in hnat else -1
    hnat_ppe = struct.unpack(">I", hnat["mtketh-ppe-num"])[0] if "mtketh-ppe-num" in hnat else -1
    assert hnat_status == "okay", f"Expected hnat status='okay', got {hnat_status!r}"
    assert hnat_wan == "wan", f"Expected hnat mtketh-wan='wan', got {hnat_wan!r}"
    assert hnat_lan == "lan", f"Expected hnat mtketh-lan='lan', got {hnat_lan!r}"
    assert hnat_gmac == 1, f"Expected hnat mtketh-max-gmac=1, got {hnat_gmac}"
    assert hnat_ppe == 1, f"Expected hnat mtketh-ppe-num=1, got {hnat_ppe}"
    print("  [OK] DTB /soc/hnat@15000000 (wan/lan, max-gmac=1, ppe-num=1, status=okay) verified")

    u3phy = nodes.get("/soc/usb-phy@11e10000/usb-phy@700", {})
    u3_cells = [p.decode() for p in u3phy.get("nvmem-cell-names", b"").split(b"\x00") if p]
    assert set(["intr", "rx_imp", "tx_imp"]).issubset(set(u3_cells)), f"Missing USB3 eFuse nvmem-cell-names: {u3_cells}"
    print(f"  [OK] DTB /soc/usb-phy@11e10000/usb-phy@700 eFuse cells={u3_cells}")

    ramoops = nodes.get("/reserved-memory/ramoops@42ff0000", {})
    for prop in ("record-size", "console-size", "pmsg-size"):
        assert prop in ramoops, f"Missing {prop} in ramoops@42ff0000"
    print("  [OK] DTB /reserved-memory/ramoops@42ff0000 (record/console/pmsg) present")

    ubi_node = "/soc/spi@1100a000/spi_nand@0/partitions/partition@600000"
    ubi_label = nodes.get(ubi_node, {}).get("label", b"").rstrip(b"\x00").decode()
    assert ubi_label == "ubi", f"Expected {ubi_node} label='ubi', got {ubi_label!r}"
    ubi_reg = struct.unpack(">2I", nodes[ubi_node]["reg"])
    assert ubi_reg == (0x600000, 0xEA00000), f"Unexpected UBI reg: {ubi_reg}"
    for vol in ("ubi-volume-fit", "ubi-volume-ubootenv", "ubi-volume-ubootenv2"):
        assert f"{ubi_node}/volumes/{vol}" in nodes, f"Missing UBI volume {vol}"
    print("  [OK] DTB UBI partition (0x600000 + 0xea00000) and volumes (fit, ubootenv, ubootenv2) verified")


def check_manifest_and_feed(manifest_path: Path) -> None:
    pkgs = set()
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if parts:
            pkgs.add(parts[0])

    missing = [p for p in REQUIRED_MANIFEST_PKGS if p not in pkgs]
    assert not missing, f"Missing required packages in manifest: {missing}"
    forbidden = [p for p in FORBIDDEN_MANIFEST_PKGS if p in pkgs]
    assert not forbidden, f"Forbidden bloat packages in manifest: {forbidden}"
    print(f"  [OK] Manifest verified: {len(pkgs)} packages, all {len(REQUIRED_MANIFEST_PKGS)} required present, 0 forbidden")

    last_err = None
    for attempt in range(1, 7):
        try:
            req = urllib.request.Request(APK_FEED_URL, method="HEAD")
            with urllib.request.urlopen(req, timeout=15) as resp:
                length = int(resp.headers.get("Content-Length") or 0)
                if resp.status == 200 and length > 0:
                    print(f"  [OK] APK kmods feed HTTP 200 ({length} bytes): {APK_FEED_URL}")
                    return
        except (urllib.error.URLError, TimeoutError) as exc:
            last_err = exc
        if attempt < 6:
            time.sleep(15)
    raise AssertionError(f"APK kmods feed check failed after 6 attempts: {last_err}")


def check_static_elf(bin_path: Path, expected_class: int, expected_machine: int, max_bytes: int) -> None:
    assert bin_path.is_file(), f"Missing Rust binary: {bin_path}"
    data = bin_path.read_bytes()
    size = len(data)
    assert size < max_bytes, f"{bin_path.name} too large: {size} bytes (>= {max_bytes})"
    assert data[:4] == b"\x7fELF", f"{bin_path.name} is not an ELF file"
    assert data[4] == expected_class, f"{bin_path.name} ELF class={data[4]}, expected {expected_class}"
    assert data[5] == 1, f"{bin_path.name} is not little-endian"
    e_machine = struct.unpack_from("<H", data, 18)[0]
    assert e_machine == expected_machine, f"{bin_path.name} e_machine={e_machine}, expected {expected_machine}"

    e_phoff = struct.unpack_from("<Q" if expected_class == 2 else "<I", data, 32 if expected_class == 2 else 28)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54 if expected_class == 2 else 42)
    has_dynamic = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type == 2:  # PT_DYNAMIC
            has_dynamic = True
            if expected_class == 2:
                p_offset, _, _, p_filesz = struct.unpack_from("<QQQQ", data, off + 8)
                step, fmt = 16, "<qQ"
            else:
                p_offset, _, _, p_filesz = struct.unpack_from("<IIII", data, off + 4)
                step, fmt = 8, "<iI"
            for d_off in range(p_offset, p_offset + p_filesz, step):
                d_tag, _ = struct.unpack_from(fmt, data, d_off)
                if d_tag == 0:
                    break
                assert d_tag != 1, f"{bin_path.name} has DT_NEEDED dynamic dependency!"
    print(f"  [OK] {bin_path.name} static ELF verified ({size} bytes, PT_DYNAMIC={has_dynamic}, 0 DT_NEEDED)")


def check_rust_binaries(release_dir: Path) -> None:
    check_static_elf(release_dir / "nr3053d", 2, 183, 1_048_576)
    check_static_elf(release_dir / "nr3053-dnsd", 2, 183, 3_145_728)
    check_static_elf(release_dir / "nr3053-dns-compiler", 1, 40, 1_048_576)


def main() -> int:
    release_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("release")
    print(f"Verifying release directory: {release_dir}")

    print("[1/6] Checking sha256sums...")
    check_sha256sums(release_dir)

    sysupgrades = list(release_dir.glob("*viettel_nr3053*-sysupgrade.itb"))
    assert len(sysupgrades) == 1, f"Expected 1 sysupgrade.itb, found {sysupgrades}"
    print("[2/6 & 3/6] Checking FIT hashes, fwtool metadata, and reverse-parsed DTB...")
    check_fit_and_dtb(sysupgrades[0])

    manifests = list(release_dir.glob("*.manifest"))
    assert len(manifests) == 1, f"Expected 1 manifest, found {manifests}"
    print("[4/6] Checking manifest packages and online APK kmods feed...")
    check_manifest_and_feed(manifests[0])

    print("[5/6 & 6/6] Checking static Rust binaries (nr3053d, nr3053-dnsd, nr3053-dns-compiler)...")
    check_rust_binaries(release_dir)

    print("\nALL 6 VERIFICATION LAYERS PASSED 100%.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
