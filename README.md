# DPing

**Pendamping latensi game Windows yang ringan, aman untuk anti-cheat, dan tanpa driver kernel.**

DPing membantu pemain game di Windows 10/11 (x64) mengetahui secara jujur sumber lag atau ping spike (*PC lokal vs Wi-Fi/router vs jalur ISP*), meredam gangguan latar yang aman, dan mengembalikan semua perubahan sistem secara otomatis setelah pertandingan selesai.

---

## Unduh

Pilih salah satu file di halaman **[GitHub Releases](https://github.com/Diimsx/DPing/releases/latest)**:

| File | Cocok untuk |
|---|---|
| `DPing-vX.Y.Z-x64.msi` | **Rekomendasi** — installer Windows resmi dengan shortcut Start Menu & hapus mudah lewat *Installed Apps*. |
| `dping-vX.Y.Z-windows-x64-portable.exe` | Tanpa instalasi — simpan di folder mana saja (data tersimpan di subfolder `data\`). |
| `SHA256SUMS.txt` | Verifikasi integritas file unduhan. |

> **Catatan Windows SmartScreen:** DPing adalah proyek open-source tanpa sertifikat *code-signing* berbayar. Saat pertama kali menjalankan installer atau `.exe`, Windows mungkin menampilkan peringatan *"Windows protected your PC"*. Jika file berasal dari halaman Releases resmi repositori ini, klik **More info → Run anyway**.

---

## Fitur Utama

- **Beranda Ramah Awam:** status koneksi lugas (`Siaga`, `Stabil`, `Diredam`, `Perlu Tindakan`), diagram alur **PC Lokal → Router / Wi-Fi → Server Game**, metrik `Ping`, `Jitter`, `Packet Loss`, serta ringkasan persentil `p50 / p95 / p99`.
- **Aman untuk Anti-Cheat & Tanpa Driver Kernel:** ditulis 100% dalam Rust murni tanpa `WinDivert`, tanpa injeksi DLL, dan tidak pernah membuka handle ke proses game atau anti-cheat (`vgc`/`vgk`, Riot Client, launcher game aktif, maupun `strict_safelist`).
- **Jeda Sementara Scan Wi-Fi & 1-Klik VPN/Tunnel:**
  - Menjeda sementara *background scan* Wi-Fi (WLAN AutoConfig) saat game aktif dan memulihkannya otomatis saat keluar/terputus.
  - Mendeteksi VPN, tunnel, atau relay virtual (Hamachi, Radmin VPN, ZeroTier, Netbird, WARP, WireGuard, OpenVPN, dan lainnya) serta menyediakan tombol **Matikan Semua VPN/Tunnel** & **Nyalakan Kembali VPN/Tunnel** dengan cadangan atomik di `snapshot.json`.
- **Cek Koneksi (Read-Only):**
  - **Uji Bufferbloat** (*user-guided*: bandingkan ping santai vs saat Anda membuka unduhan/speedtest).
  - **Benchmark DNS Lokal** (`1.1.1.1`, `1.0.0.1`, `9.9.9.9`, `8.8.8.8`, `8.8.4.4`, OpenDNS).
  - **Status Cloudflare WARP** (read-only lewat `warp-cli` bila terpasang).
  - Panduan jujur tentang apa yang bisa dan tidak bisa diperbaiki aplikasi.
- **Katalog 22 Game Populer:** centang Valorant, CS2, Dota 2, LoL, Apex, Fortnite, PUBG, OW2, Rust, Rocket League, R6 Siege, DBD, Hunt, Genshin, Roblox, Minecraft, dan lainnya tanpa mengetik `.exe`.
- **Crash-Safe Rollback:** setiap perubahan sistem dicatat secara atomik ke `snapshot.json` dan dipulihkan saat DPing ditutup atau ketika dibuka ulang setelah crash.
- **Privasi Terjaga:** paket diagnosa untuk salin/konsultasi AI menyamarkan IP publik, IPv6, MAC/BSSID, hostname, username/path lokal, dan SSID sebelum keluar dari PC Anda.

---

## Apa yang Tidak Dilakukan DPing

- Tidak mengklaim bisa mempercepat jalur fisik ISP atau menggantikan router dengan SQM/CAKE bila masalahnya adalah *bufferbloat* rumah.
- Tidak menyediakan proxy/tunnel VPN berbayar atau mencegat paket game.
- Tidak mengubah status Cloudflare WARP atau menjalankan uji unduhan yang menyedot kuota tanpa izin.

---

## Cara Pakai Singkat

1. Jalankan **DPing** dari Start Menu (setelah install `.msi`) atau jalankan `dping.exe --ui`.
2. Jika muncul pita **Mode Terbatas**, klik **Aktifkan Mode Penuh (1x UAC)** bila ingin mengaktifkan atribusi trafik per aplikasi (ETW), jeda scan Wi-Fi, dan penghentian layanan VPN/tunnel.
3. Centang game Anda di tab **Game & Aplikasi** lalu klik **Simpan Pengaturan**.
4. Tutup jendela kapan saja — layanan tray tetap berjalan hening dengan penggunaan resource minimal dan berhenti menggunakan GPU.

---

## Build dari Source

Membutuhkan **Rust 1.88+** (target `x86_64-pc-windows-msvc`), tanpa CMake/C toolchain:

```powershell
cargo test
cargo build --release
```

Hasil binary berada di `target\release\dping.exe`.

---

## Lisensi

Dirilis di bawah lisensi [MIT](LICENSE).
