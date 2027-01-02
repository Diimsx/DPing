# Changelog

Seluruh perubahan penting pada **DPing** dicatat di dokumen ini.

## [v0.2.8] - 2027-01-02
### Ditambahkan
- **AI Agent Gratis (Analisa + Eksekusi Aksi Aman):** `Asisten AI` kini dapat menganalisa log + sinyal Wi-Fi RSSI + aplikasi jaringan aktif melalui proxy gratis (`Groq`) dan mengusulkan / menjalankan aksi aman DPing (`benchmark_dns`, `apply_best_dns`, `disable_vpns`, `enable_focus_mode`, `enable_wifi_scan_pause`, `test_warp_ab`) tanpa menjalankan perintah shell sembarangan.
- **Changelog Otomatis di GitHub Release:** workflow rilis otomatis menyusun daftar perubahan dari riwayat commit sejak tag sebelumnya ke `RELEASE_NOTES.md`.

### Diperbaiki
- **Kerapian GUI (Anti-Tumpuk):** menambahkan `section_header_with_right`, memperbaiki tinggi dinamis `setting_toggle_row`, pemotongan teks `related_setting_row`, lebar `metric_cell`, dan wrapping teks di `Beranda`, `Cek Koneksi`, serta `Asisten AI`.

## [v0.2.7] - 2027-01-02
### Ditambahkan
- Mode Fokus Game Otomatis (Power Plan *High Performance*, PCIe ASPM off pada AC, `NetworkThrottlingIndex = 0xFFFFFFFF`) dengan backup & rollback otomatis.
- Pemantau RSSI Wi-Fi live di Beranda dan Uji A/B Koneksi (30 detik).
- Deteksi aplikasi boros bandwidth (ETW KB/s saat Admin game aktif & koneksi TCP aktif saat idle/terbatas).
- Kontrol Cloudflare WARP 1-klik (`warp-cli`), Uji A/B Ping Tanpa vs Pakai WARP, dan sinkronisasi dengan `VPN & Tunnel`.

### Diperbaiki
- Memperbaiki teks log `tujuan (0 ms)` saat probe timeout menjadi `tujuan (timeout)`.

## [v0.2.6] - 2027-01-01
### Ditambahkan
- Menyematkan metadata `VERSIONINFO` dan Windows Application Manifest (`assets/dping.manifest`) ke `dping.exe` untuk mengurangi false positive antivirus.

## [v0.2.5] - 2026-12-31
### Ditambahkan
- Proxy default `https://dping-proxy.onrender.com` untuk Asisten AI & laporan tersanitasi tanpa API key/webhook pengguna.
- Tombol Update di dalam aplikasi dengan verifikasi SHA-256 terhadap `SHA256SUMS.txt`.
- Pemilih aplikasi aktif & File Explorer (`*.exe`) pada `Safelist & Jeda`.
- Riwayat Log Sesi tersanitasi, ekspor JSON, dan kirim ke `Asisten AI`.
