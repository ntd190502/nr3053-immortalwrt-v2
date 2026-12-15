# ImmortalWrt 25.12 v2 (Clean + Aurora + Rust `nr3053d`) — Viettel NR3053

Bản nâng cấp v2 của ROM **trắng tinh (Zero-Bloat)** dựa trên **ImmortalWrt 25.12 (Kernel 6.12.x + MediaTek SDK `mtwifi` / Dual PPE HNAT v4 / WARP WED v2.2)** cho **Viettel SDMC NR3053 (MT7981B)**.

## Cải tiến chính (v2.1)
- **Vá lỗi thực tế trên phần cứng NR3053 (`v2.1`):**
  - `nr3053d`: chỉ đọc **dòng đầu tiên** của debugfs `hnat_{wan,lan,ppd}_if` & `hook_toggle`, chấm dứt tình trạng reset HNAT table lặp đi lặp lại mỗi khi Netlink có sự kiện link.
  - `ubootenv`: tự đặt `envsize=0x20000` / `secsize=0x20000` khi fallback `/dev/mtd1` (khớp CRC32 `0x36fd370d` thật, hết `Warning: Bad CRC`).
  - Gỡ nốt `hnat-detect` (kèm mục `firewall.hnat_detect`), `libudev-zero` và `libevdev`.
- **Vá DTS `&hnat` chuẩn 1-GMAC + MT7531:** Khai báo thẳng `mtketh-wan = "wan"; mtketh-lan = "lan"; mtketh-max-gmac = <1>; status = "okay";` trong `dts/mt7981b-viettel-nr3053.dts`, chấm dứt tình trạng HNAT khởi động nhầm `eth1` / 2 GMAC.
- **Tỉa sạch bloat upstream & mở SKB pool 512MB:** Chặn `kmod-ata-core`, `ebtables*`, `libfido2`, `libcbor`, `libevdev`, `openssh-keygen`, `libstdcpp`, `tcpdump`, `libpcap`, `blockd`, `kmod-fs-autofs4`, `libopenssl-devcrypto`, `libopenssl-afalg_sync`, `kmod-cryptodev`, `mtk-smp`; tắt `CONFIG_MTK_MEMORY_SHRINK_AGGRESS`; xóa symbol rác không tồn tại.
- **Gộp 5 shell script thành 1 binary Rust static (`nr3053d`):**
  - Biên dịch tĩnh `aarch64-unknown-linux-musl` (`opt-level = "z"`, LTO, strip, chỉ dùng `std` + `libc`).
  - **GPIO cdev v2 (`/dev/gpiochip0`, line 14):** Thay hẳn `sysfs` `gpio-526`, tự kéo chân về LOW khi `off` hoặc nhận `SIGTERM`.
  - **Tuner + Role + Netlink:** Chạy `START=99`, lắng nghe `NETLINK_ROUTE` (`RTMGRP_LINK`) tự áp GRO/EEE/IRQ/RFS/RPS/64 QDMA XPS cho interface động (`wg*`, `br-home`, USB). Bỏ ép `txqueuelen 2000`, bỏ RPS trên bridge ảo `br-lan`. `nr3053-role ap` tắt đồng bộ cả `turboacc.config.fastpath='none'`.
  - **Critical Log & Quota Guard 0-fork:** Bỏ timestamp khi dedup + token-bucket rate-limit chống bão ghi SPI-NAND, tự nối lại khi `logd` reload, tự canh quota `/tmp/log` (6MB) không cần cron.
  - Giữ tương thích ngược qua symlink `/usr/sbin/{nr3053-role,nr3053-tune,gpio14-ctl} -> nr3053d`.
- **Vá `ubootenv` / `/etc/fw_env.config` & `rfkill`:** Tự dò volume UBI `ubootenv` / MTD `u-boot-env` sửa lỗi `dev '/dev/'`; đèn xanh nút `MESH` nháy đủ 3 nhịp thật và xoay vòng snapshot `.1`.
- **U-Boot 2025 DHCPD + WebUI + Telnet failsafe:** Kéo bản mới nhất từ `quytttb/bl-mt798x-dhcpd`.
- **Kho APK kmods riêng (bao gồm `kmod-wireguard=m`):**
  `https://ntd190502.github.io/nr3053-immortalwrt-v2/targets/mediatek/filogic/packages/packages.adb`

## Cách nạp
1. **Qua U-Boot Web Failsafe (`http://192.168.1.1`):** Upload `*-squashfs-sysupgrade.itb`.
2. **Từ ROM gốc Viettel:** Nạp `nr3053-uboot-2025-dhcpd-webui-fip.bin` vào `FIP`, khởi động lại vào WebUI -> Upload `*-squashfs-sysupgrade.itb`.
3. **Từ ImmortalWrt đang chạy:** `sysupgrade -n /tmp/*-squashfs-sysupgrade.itb`.

## Kiểm chứng release (5 lớp)
```sh
python scripts/verify_release.py release
```
