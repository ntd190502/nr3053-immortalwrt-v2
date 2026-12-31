# ImmortalWrt 25.12 v4.4 Silicon Max (Aurora + Rust `nr3053d v4.4` + `nr3053-dns v4.4` QUIC DoH3/DoQ) — Viettel NR3053

Bản nâng cấp **v4.4 Silicon Max** dựa trên **ImmortalWrt 25.12 (Kernel 6.12.x + MediaTek SDK `mtwifi` / PPE0 HNAT v4 / WARP WED v2.2)** cho **Viettel SDMC NR3053 (MT7981B)**.

## Điểm mới trên v4.0 / v4.1 / v4.2 / v4.3 / v4.4
- **Tối ưu Kernel & Silicon Max (v4.4):**
  - Mở rộng socket buffer cho WireGuard `wg0` và QUIC bursts (`rmem_default`/`wmem_default=262144`, `rmem_max`/`wmem_max=4194304`, `optmem_max=131072`), bật `nf_conntrack_tcp_be_liberal=1` (chống drop `out of window` giả từ HNAT PPE0 slow-path), khóa `fs.suid_dumpable=0` và đặt `network.globals.packet_steering='0'` tránh tranh chấp với RPS/XPS của `nr3053d`.
  - `nr3053d v4.4.0`: thêm `apply_kernel_hardening()` và dọn `hnat_lan2_if` (`eth2` → `/`) an toàn không chạm `hook_toggle`.
- **QUIC DNS Engine (`nr3053-dnsd v4.4.0`):**
  - Bổ sung `quinn-proto` sans-I/O (không kéo `tokio`): **Tier 1A DoH3** (HTTP/3 over QUIC `:443`, `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9`) và **Tier 1B DoQ** (RFC 9250 `:853`, `9.9.9.9`, `149.112.112.112`), fallback liền mạch sang DoT → DoH → WG → UDP.
- **Rust DPI Bypass (`nr3053-dpi v4.4.0`):**
  - Thay bản Go bằng Rust thuần `libc` (`~511 KB` static musl, `VmRSS ~0.5 MB`), phân mảnh 2 lớp **TLS Record Fragmentation ngay giữa SNI + TCP split**.
- **Mở khóa phần cứng tối đa (Silicon Max):**
  - Nối 3 ô hiệu chuẩn laser nhà máy eFuse (`0x8c8..0x8c9`: `intr`, `rx_imp`, `tx_imp`) vào cổng **USB 3.0 SerDes PHY (`&u3port0`)**.
  - Khóa `mtketh-ppe-num = <1>` (dọn sạch bảng DMA chết `PPE1` không có đường mạch vật lý, giữ nguyên 100% `PPE0 + WED0 + WOCPU` cho Wi-Fi/LAN).
  - Kích hoạt **ARMv8-A Hardware CRC32/CRC32C** hợp nhất trên Kernel 6.12 (`arch/arm64/lib/crc32.S`, `CONFIG_CRC32=y`, `CONFIG_CRYPTO_CRC32=y`, `CONFIG_CRYPTO_CRC32C=y`) + **ARMv8 Crypto Extensions** (`AES-CE`, `GHASH-CE`, `SHA2-CE`) và cờ biên dịch `-mcpu=cortex-a53+crypto+crc`.
  - Bật **`ITxBfEn=1`** (Implicit Beamforming) và **`MuMimoDlEnable=1`** ngay trong `mtwifi/converter.uc` + `dat-defs.json`, song song với `TWTSupport=1`, `IgmpSnEnable=1`, `RRMEnable=1`, `WNMEnable=1`; khóa `FtSupport=0` cho `sae-mixed` để tránh lỗi rớt PMF `SAQueryTimer` chu kỳ ~13 phút.
  - Tích hợp sẵn **WireGuard** (`kmod-wireguard`, `wireguard-tools`, `luci-proto-wireguard`) vào SquashFS để tự nối tunnel ngay sau `sysupgrade`.
- **Rust `nr3053d v4.3.0` (Pure-Syscall 0-Fork, bỏ `pwm_auto`):**
  - Đọc trực tiếp `/dev/kmsg` (khai tử tiến trình con `logread -f`), ghi syslog thẳng vào `/dev/log`, đọc UCI trực tiếp từ `/etc/config/*` (tôn trọng cấu hình đèn `config led` thay vì đè cứng `eth0`, mặc định `wan` cho Router / `eth0` cho AP), tắt EEE & Switch Pause qua `ioctl(SIOCETHTOOL)`, giữ nguyên bypass MAC/IPv6 trong failsafe `nft -f -`, tự nạp múi giờ `/etc/TZ`, áp `nf_conntrack_max` theo role (`65536` Router / `4096` AP), và không đọc `qos_toggle` debugfs để tránh spam `dmesg` `HQoS is disabled now!`.
  - Bảo toàn vai trò Dumb AP qua `sysupgrade`: `uci-defaults` và `nr3053-role ap` tự dừng & tắt `firewall`, `dnsmasq`, `odhcpd`, `nr3053-dnsd`.
  - Chỉ giữ 3 mode thật trên GPIO 14 (`off`, `usb_5v`, `fan_auto` qua GPIO cdev v2 `ioctl`) + `Thermal Guardian` (`85°C / 70°C`).
- **Rust Static DNS Split-Engine (`nr3053-dns-compiler` + `nr3053-dnsd v4.3.0`):**
  - Biên dịch 8 bộ lọc quảng cáo/mã độc sang định dạng nhị phân phẳng `NR53DNS1` (`filter.bin`) tại kho ngoài (`88.3`), đẩy nguyên tử sang `/etc/nr3053-dns/filter.bin` trên Router `88.1`.
  - `nr3053-dnsd` (`aarch64-musl`, `mmap` zero-copy, 4 tầng DoT/DoH/WG/UDP, anti-poison & hijack canary, circuit breaker chống retry storm, Cache 4,096 mục gắn `seq` chống đuổi nhầm entry nóng, `poll()` 0-wake lúc rỗi, trần 32 TCP client, Web UI tĩnh `< 50 KB` tại `:3000` chuẩn múi giờ `/etc/TZ` + epoch `ts`, hot-reload `SIGHUP`) chạy độc lập 100% ngay cả khi máy biên dịch tắt nguồn.

## Kiểm chứng release (6 lớp)
```sh
python scripts/verify_release.py release
```
