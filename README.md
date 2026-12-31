<p align="center">
  <img src="assets/dping-256.png" width="96" height="96" alt="Logo DPing" />
</p>

<h1 align="center">DPing</h1>

<p align="center">
  <a href="https://github.com/Diimsx/DPing/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Diimsx/DPing?style=flat-square&color=5865f2"></a>
  <a href="https://github.com/Diimsx/DPing/actions/workflows/release.yml"><img alt="Release Build" src="https://img.shields.io/github/actions/workflow/status/Diimsx/DPing/release.yml?style=flat-square&label=build"></a>
  <a href="https://github.com/Diimsx/DPing/releases/latest"><img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078d4?style=flat-square"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-23a55a?style=flat-square"></a>
</p>

> *Tahu persis kenapa ping game kamu terkena spike - tanpa driver kernel, tanpa ribet, dan aman untuk anti-cheat.*

## 🌟 Highlights

- **Diagnosis jujur dalam sekali lihat** — membedakan gangguan dari **PC lokal**, **Wi-Fi/router**, atau **jalur ISP** lewat diagram sederhana `PC Lokal → Router / Wi-Fi → Server Game`.
- **1-klik Matikan & Nyalakan Kembali VPN/Tunnel** — mendeteksi Radmin VPN, Hamachi, ZeroTier, Netbird, WARP, WireGuard, OpenVPN, dan layanan tunnel lainnya lalu menjedanya sementara selama bermain.
- **Jeda otomatis scan latar Wi-Fi** — mematikan sementara *WLAN AutoConfig* saat game aktif untuk mengurangi lonjakan berkala dan memulihkannya otomatis saat selesai.
- **Uji Bufferbloat, DNS & Status WARP** — cek apakah lonjakan ping muncul saat jaringan sibuk, bandingkan DNS tercepat, dan pantau status Cloudflare WARP secara *read-only*.
- **22 Game Populer Siap Pakai** — cukup centang Valorant, CS2, Dota 2, LoL, Apex, Fortnite, PUBG, Roblox, Minecraft, Genshin, dan lainnya tanpa mengetik nama `.exe`.
- **Aman untuk Anti-Cheat & Otomatis Pulih** — 100% Rust murni tanpa `WinDivert`/driver kernel, tidak menyentuh file game atau anti-cheat (`vgc`/`vgk`), dan setiap perubahan tercatat aman di `snapshot.json`.

## ℹ️ Overview

**DPing** adalah pendamping latensi ringan untuk gamer Windows yang lelah menebak-nebak penyebab *ping spike*, *jitter*, atau *packet loss*. Banyak aplikasi "ping booster" menawarkan janji instan lewat driver atau proxy berbayar; DPing mengambil pendekatan berbeda: memeriksa koneksi Anda secara transparan, meredam gangguan latar yang memang bisa dikendalikan dari PC Anda, dan mengembalikan semua setelan seperti semula saat pertandingan selesai.

DPing **tidak** menyediakan server proxy VPN, **tidak** menyuntikkan DLL ke game, dan **tidak** mengklaim bisa memperbaiki jalur fisik ISP dari sisi software. Jika masalahnya ternyata berasal dari *bufferbloat* router atau rute ISP, DPing langsung mengatakannya dengan jelas beserta langkah terbaik yang bisa Anda lakukan.

Saat jendela UI ditutup, DPing tetap menjaga dari *system tray* dengan penggunaan resource sangat kecil dan berhenti memakai GPU sepenuhnya.

### ✍️ Author

Dibuat oleh **[Diimsx](https://github.com/Diimsx)** sebagai proyek open-source di bawah lisensi [MIT](LICENSE).

## 🚀 Usage

1. Buka **DPing** dari Start Menu (atau jalankan `dping.exe --ui`).
2. Jika muncul pita **Mode Terbatas**, klik **Aktifkan Mode Penuh (1x UAC)** agar DPing bisa memeriksa trafik per aplikasi, menjeda scan Wi-Fi, dan mematikan sementara layanan VPN/tunnel.
3. Buka tab **Game & Aplikasi**, centang game yang Anda mainkan, lalu klik **Simpan Pengaturan**.
4. Main seperti biasa — tutup jendela kapan saja, DPing otomatis memantau dari *system tray* dan memulihkan semua setelan begitu Anda selesai.

Untuk pemeriksaan cepat sebelum bermain, buka tab **Cek Koneksi** untuk menjalankan **Uji Bufferbloat**, **Uji DNS**, atau **Cek Status WARP**.

## ⬇️ Installation

**Kebutuhan minimum:** Windows 10 atau Windows 11 (64-bit).

1. Unduh rilis terbaru di halaman **[GitHub Releases](https://github.com/Diimsx/DPing/releases/latest)**:
   - **`DPing-vX.Y.Z-x64-Setup.exe`** *(disarankan)* — installer wizard interaktif (NSIS) lengkap dengan tombol **Next**, centang persetujuan lisensi, pilihan shortcut Start Menu/Desktop, dan opsi ubah direktori instalasi (`Browse...`).
   - **`DPing-vX.Y.Z-x64.msi`** — installer MSI (WiX) dengan wizard persetujuan lisensi & pilihan folder instalasi (`WixUI_InstallDir`).
   - **`dping-vX.Y.Z-windows-x64-portable.exe`** — versi portabel tanpa instalasi (data tersimpan di subfolder `data\`).
   - **`SHA256SUMS.txt`** — daftar checksum SHA-256 jika Anda ingin memverifikasi integritas file.
2. Jalankan `Setup.exe` (atau `.msi`), ikuti langkah wizard, lalu buka **DPing** dari Start Menu atau Desktop.

> **Catatan Windows SmartScreen:** Karena proyek open-source ini belum memakai sertifikat *code-signing* berbayar, Windows mungkin menampilkan peringatan *"Windows protected your PC"* pada pemakaian pertama. Selama file diunduh langsung dari halaman Releases resmi repositori ini, klik **More info → Run anyway**.

## 💭 Feedback and Contributing

Menemukan bug, ingin mengusulkan game baru untuk katalog bawaan, atau punya ide perbaikan?

- Laporkan bug & usulan fitur lewat **[GitHub Issues](https://github.com/Diimsx/DPing/issues)**.
- Pull Request sangat diterima — pastikan fitur tetap aman untuk anti-cheat, tanpa driver kernel, dan seluruh test lolos.

<details>
<summary>Build dari source (untuk developer)</summary>

Membutuhkan **Rust 1.88+** (target `x86_64-pc-windows-msvc`), tanpa CMake/C toolchain:

```powershell
git clone https://github.com/Diimsx/DPing.git
cd DPing
cargo test --locked
cargo build --release --locked
```

Hasil binary berada di `target\release\dping.exe`.

</details>
