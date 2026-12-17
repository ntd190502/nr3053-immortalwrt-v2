# ImmortalWrt 25.12 v3 Hybrid (Aurora + Rust `nr3053d v3.0` + Zero-Zombie) — Viettel NR3053

Bản nâng cấp **v3 Hybrid** dựa trên **ImmortalWrt 25.12 (Kernel 6.12.x + MediaTek SDK `mtwifi` / Dual PPE HNAT v4 / WARP WED v2.2)** cho **Viettel SDMC NR3053 (MT7981B)**.

## Điểm mới trên v3
- **Hybrid Data-Plane (0% CPU LAN/WAN + CAKE riêng cho VPN):**
  - Mở **MTK Hardware HQoS** (`mtkhqos` + `/etc/nftables.d/15-hqos-dscp.nft`) ưu tiên phần cứng cho DNS `:53`, SSH `:22`, WireGuard `:51820`, ICMP và DSCP `EF/CS6/CS5` mà vẫn giữ trọn HNAT/WED 1Gbps+.
  - Tự bật **WARP Dynamic TXBM/RXBM** (`/proc/warp_ctrl/conf`) + **IGMP Multicast Snooping** trên `br-lan`/`br-home`.
  - Gắn `sch_cake diffserv4 ack-filter` trực tiếp lên mọi interface `wg*` (WireGuard chạy trên CPU, không ảnh hưởng HNAT).
- **Dọn sạch ~12.5 MB RAM "xác sống" + Túi khí ZRAM ZSTD:**
  - Gỡ `wpad-openssl` (chuyển sang `=m` trên APK feed), `urngd` (MT7981B đã dùng Hardware TRNG thật), `luci-compat`.
  - Thêm dịch vụ `zram-airbag` (`128 MiB` ZRAM `zstd` + `vm.swappiness=10`) chống OOM khi AdGuardHome reload blocklist lớn.
- **Mở khóa Wi-Fi 6 Pro:** Bật `TWTSupport=1`, `IgmpSnEnable=1`, `RRMEnable=1`, `WNMEnable=1` và `802.11r` (`FtSupport=1`) trên 5GHz.
- **Rust `nr3053d v3.0.0` (static `aarch64-unknown-linux-musl`, 0-fork):**
  - **DNS Fail-Safe Watchdog:** Probe UDP `127.0.0.1:53` mỗi 15s; AdGuardHome treo tự restart, chết hẳn tự hạ `dns_hijack` về `dnsmasq :5353` cứu mạng và tự khôi phục khi AdGuardHome sống lại.
  - **Thay thế `temp_alert.sh`:** Theo dõi nhiệt độ/CPU/NAND (`bad_peb_count`), xuất `/tmp/nr3053_health.json` (`nr3053d health`), cảnh báo Telegram (`nr3053d alert-test`).
  - **Quạt Hybrid (`fan_auto` GPIO14 cdev v2 / `pwm_auto` `pwmchip0`) + Thermal Guardian:** Quá `85°C` tự hạ TX power Wi-Fi xuống `50%` và bắn cảnh báo khẩn, hạ xuống `<= 70°C` tự trả `100%`.

## Kho APK kmods riêng (bao gồm `kmod-wireguard=m` & `wpad-openssl=m`)
`https://ntd190502.github.io/nr3053-immortalwrt-v2/targets/mediatek/filogic/packages/packages.adb`

## Kiểm chứng release (5 lớp)
```sh
python scripts/verify_release.py release
```
