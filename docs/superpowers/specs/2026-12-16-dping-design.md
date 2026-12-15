# DPing — Desain Sistem Pendamping & Pengoptimal Latensi Game Windows

**Tanggal:** 2026-12-16  
**Target Platform:** Windows 10 / 11 (x64)  
**Bahasa & Arsitektur:** Full Rust (`windows-rs`, tray native, UI native Rust)  
**Lokasi Proyek & Toolchain:** Seluruh workspace proyek, `RUSTUP_HOME`, `CARGO_HOME`, `CARGO_TARGET_DIR`, serta `TEMP`/`TMP` diarahkan penuh ke drive `D:\` (karena ruang kosong `C:\` hanya ~0,56 GB sementara `D:\` memiliki ~183,24 GB). Linker **MSVC Build Tools** (`D:\Software\Visual Studio Build\Build Tools\VC\Tools\MSVC\14.51.36231`) dan **Windows 11 SDK** (`10.0.26100.0`) sudah tersedia dan dipakai langsung tanpa menginstal ulang ke `C:\`.

---

## 1. Niat dan Alasannya

Para gamer kompetitif PC (seperti pemain Valorant) sering mengalami *ping spike* mendadak di tengah pertandingan maupun kondisi ketika ping tiba-tiba melonjak lalu bertahan stabil di angka tinggi. Sebagian besar aplikasi "penurun ping" di luar sana hanya menawarkan dua jalur yang kurang memuaskan: memasang *tweak* registri secara membabi buta tanpa diagnosa, atau menyewakan server VPN/GPN berbayar.

Di sisi lain, alur investigasi bertahap—melihat ke mana trafik jaringan berjalan, aplikasi apa saja yang memakai jaringan, bagaimana spesifikasi serta setelan perangkat jaringan yang digunakan, lalu terus menganalisa ulang sampai ketemu akar masalahnya—terbukti efektif menuntaskan gangguan latensi lokal tanpa server relay eksternal. **DPing** bertujuan mengotomatiskan alur investigasi dan perbaikan lokal yang aman tersebut menjadi software desktop yang super ringan agar bisa digunakan oleh pembuatnya maupun gamer lain secara gratis dan aman.

---

## 2. Tujuan, Bukan Tujuan, dan Anti-Tujuan

### Tujuan (*Goals*)
- Mendeteksi secara otomatis saat game kompetitif (preset seperti Valorant atau `.exe` pilihan pengguna) berjalan, memantau latensi secara hening dari *system tray*, dan menerapkan perbaikan lokal yang aman secara otomatis saat gangguan terdeteksi.
- Mengisolasi sumber masalah latensi secara akurat menjadi tiga wilayah: **PC lokal** (aplikasi penyedot bandwidth, layanan latar belakang, setelan adapter/OS), **jaringan lokal/Wi-Fi/router** (sinyal lemah, *bufferbloat* dari perangkat lain), atau **jalur ISP luar** (pergeseran rute / *hop* bermasalah).
- Menjamin keamanan sistem pengguna lewat **snapshot atomik sebelum perubahan** dan **rollback otomatis** (termasuk pemulihan setelah *crash* atau mati listrik).
- Menyediakan mesin analisa lokal deterministik sebagai inti (gratis, cepat, tanpa kuota API), ditambah bantuan **AI opsional** (*read-only* dengan API key pengguna sendiri atau paket diagnosa yang bisa disalin) untuk kasus rumit.
- Mengumpulkan laporan "masalah baru" yang telah disamarkan privasinya ke log admin (developer) atas izin pengguna, agar aturan mesin lokal bisa diperbarui pada versi berikutnya dan menghemat penggunaan kredit AI.

### Bukan Tujuan (*Non-Goals*)
- **Bukan layanan VPN/GPN dengan server relay eksternal:** Tidak menyewa atau mengoperasikan server perantara untuk membelokkan trafik UDP game.
- **Bukan aplikasi lintas-platform pada versi awal:** Fokus penuh pada Windows 10/11 PC (sesuai target utama game kompetitif PC seperti Valorant).
- **Bukan sistem backend/dasbor web admin terpisah:** Pengiriman log masalah baru memanfaatkan *endpoint/proxy webhook* ringan yang sudah ada, dan pengecekan pembaruan memanfaatkan rilis statis (mis. GitHub Releases).
- **Bukan agen AI eksekutor:** AI opsional tidak diberi kewenangan menjalankan perintah shell/sistem secara bebas di komputer gamer.

### Anti-Tujuan (*Anti-Goals*)
- **Dilarang memicu deteksi anti-cheat (seperti Riot Vanguard):** Tidak menyuntikkan DLL, tidak membuka *handle* memori proses game/anti-cheat, tidak memodifikasi file game, dan tidak memasang *driver kernel* paket jaringan non-resmi (*WinDivert* / custom WFP driver).
- **Dilarang mengganggu jalannya pertandingan:** Tidak ada *pop-up*, suara peringatan, perebutan fokus jendela, *overlay* layar, maupun proses render GPU di latar belakang saat bermain; beban CPU/RAM saat siaga di *tray* harus sangat minim agar tidak menurunkan FPS.
- **Dilarang merusak aplikasi komunikasi/rekam atau koneksi permanen:** Aplikasi pada *safelist* (seperti Discord, OBS, layanan anti-cheat, dan launcher dari game yang sedang dimainkan) tidak boleh dibekukan/dicekik, dan pengaturan Windows tidak boleh tertinggal dalam kondisi berubah jika DPing atau game tertutup mendadak.
- **Dilarang membocorkan data sensitif:** IPv4 publik, IPv6 global, MAC, BSSID router, hostname/ComputerName, nama pengguna Windows, path lokal, dan SSID harus disamarkan sebelum dikirim ke AI eksternal atau log admin.

---

## 3. Batasan (*Constraints*)

1. **Penyimpanan & Toolchain di `D:\` (`[Keputusan Builder]` untuk `TEMP`/`TMP` & Crate):** Karena drive `C:\` hanya tersisa ~0,56 GB serta `cmake`/`clang` tidak terpasang, instalasi `rustup`, `cargo`, cache target, serta variabel `TEMP`/`TMP` (mengarah ke `D:\temp`) wajib ditempatkan di `D:\`. Kode Rust wajib menghindari crate berketergantungan C/CMake/LLVM (`bindgen`, `openssl-sys`, `libsqlite3-sys`, `aws-lc-rs`) dan menggunakan binding pra-generasi (`windows` / `windows-sys`) serta TLS bawaan Windows (`WinHTTP` atau `native-tls`/Schannel).
2. **Tanpa Driver Kernel Kustom & Batas Kontrol Download:** Demi kompatibilitas penuh dengan Riot Vanguard dan kemudahan distribusi tanpa sertifikat *EV Code Signing*, seluruh inspeksi dan mitigasi hanya memakai API resmi Windows. Tanpa driver kernel, `Windows QoS Policy` hanya mencekik trafik **upload (outbound)**, bukan download (inbound) aplikasi pihak ketiga; karena itu pengendalian unduhan non-Windows-Update mengandalkan mekanisme *Auto-Suspend Terbatas* yang disetujui pengguna (`1b`).
3. **Hak Akses Windows (`2a`):** Pelacakan endpoint UDP game (lewat ETW) dan atribusi bandwidth per proses secara akurat membutuhkan hak akses Administrator/ETW di Windows. Karena itu, mode fitur penuh menggunakan aktivasi awal **1x UAC** (*Scheduled Task* `HighestAvailable`) agar bisa *auto-start* hening saat login tanpa pop-up UAC berulang.
4. **Batas Fisik Rute ISP:** Jika hasil analisa menunjukkan lonjakan ping dan *packet loss* berawal di *hop* ISP di luar rumah tanpa ada kemacetan lokal, DPing **tidak** boleh memalsukan perbaikan dengan *tweak* lokal yang tidak relevan; ia harus melaporkan secara jujur titik *hop* bermasalah beserta buktinya.
5. **Bahasa Antarmuka:** Bahasa Indonesia yang lugas dan ramah gamer untuk status harian, disertai rincian teknis terstruktur untuk pengguna tingkat lanjut dan laporan diagnosa.

---

## 4. Pendekatan (*Approaches*)

Empat pendekatan sempat dievaluasi (termasuk jalur yang langsung disingkirkan seperti *Python desktop* karena lambat untuk pemantauan event cepat dan ukuran *bundle* besar, serta *custom kernel packet driver* karena risiko tinggi terhadap anti-cheat Vanguard):

1. **C# / .NET 8 Native Windows (WPF)** *(Rekomendasi awal)*  
   - *Kelebihan:* Ekosistem API Windows (ETW, QoS, WMI/Adapter) paling matang langsung dari Microsoft; runtime `.NET 8/9 Desktop` sudah terpasang di mesin ini; tetap ringan saat di *tray*.  
   - *Kekurangan:* Bergantung pada runtime .NET di mesin gamer (atau ukuran *self-contained* lebih besar), masih menggunakan *garbage collector*, serta pemakaian memori *idle* umumnya lebih tinggi dibanding binary native Rust.
2. **Tauri (Backend Rust + UI WebView2)**  
   - *Kelebihan:* UI web fleksibel (Node.js/npm sudah terpasang) dengan backend sistem Rust yang cepat.  
   - *Kekurangan:* Harus mengelola dua ekosistem bahasa sekaligus (TypeScript + Rust), butuh instalasi toolchain Rust + FFI Win32 manual, serta tetap memuat proses *WebView2* saat UI dibuka.
3. **Electron (Node.js + Web UI + Helper PowerShell/CLI)**  
   - *Kelebihan:* Bisa langsung mulai dengan Node.js yang ada untuk iterasi UI cepat.  
   - *Kekurangan:* Boros RAM (±150–300 MB untuk Chromium), pemanggilan proses PowerShell berulang lambat dan berisiko mengganggu CPU/FPS gamer.
4. **Full Rust (`windows-rs` + Native Tray + UI Native Rust `egui`/`eframe`)** *(Dipilih)*  
   - *Kelebihan:* Satu file `.exe` mandiri tanpa runtime eksternal untuk gamer akhir, nol *garbage collection* (tidak memicu *micro-stutter*), pemakaian RAM sangat kecil di *tray*, dan nol beban *WebView*/GPU saat jendela UI ditutup selama pertandingan.  
   - *Kekurangan:* Membutuhkan instalasi `rustup`/`cargo` di `D:\`, penulisan kode FFI Win32/ETW (`unsafe` Rust) lebih teknis, dan UI native Rust cenderung lebih fungsional/minimalis dibanding web/WPF.

**Mengapa Full Rust dipilih:** Pembuat proyek memprioritaskan agar software berjalan se-lancar dan se-ringan mungkin di PC gamer tanpa mengorbankan FPS atau menambah beban *runtime*, serta mengarahkan seluruh instalasi toolchain ke `D:\` agar aman terhadap kapasitas `C:\`.

---

## 5. Rancangan Bagian-Bagian Utama

### 5.1 Arsitektur Proses: 1 Binary, 2 Mode Proses (*Tray-First* & Nol GPU Saat Main)
- **`[Keputusan Builder]` Pemisahan Proses Daemon vs UI (`dping.exe` vs `dping.exe --ui`):**  
  - Proses utama **`dping.exe`** berjalan murni sebagai layanan *tray* dan mesin analisa menggunakan Win32 `Shell_NotifyIconW` / `tray-icon` **tanpa memuat crate GUI/GPU (`eframe`/`wgpu`/`glow`)**, sehingga tidak menahan konteks GPU maupun memori UI saat siaga di *tray*.
  - Ketika pengguna mengeklik ikon *tray* atau membuka laporan pasca-match, daemon meluncurkan **`dping.exe --ui`** (memakai `eframe`/`egui` + `egui_plot`). Saat jendela ditutup, proses `--ui` keluar penuh sehingga GPU kembali 100% bebas. Komunikasi antara UI dan daemon menggunakan Windows *Named Pipe* lokal serta log sesi di disk.
- **Indikator Ikon *Tray* & Mode Hening:** Warna ikon menunjukkan status (*Abu-abu*: siaga; *Hijau*: game aktif & stabil; *Kuning*: gangguan lokal ditangani / ada peringatan download non-suspend; *Merah*: gangguan rute ISP eksternal atau perlu tindakan setelah main). Selama game aktif, dilarang memunculkan *pop-up*, suara, atau *overlay*.

### 5.2 Hak Akses & *Auto-Start* Hening (`2a`)
- **Aktivasi Awal 1x UAC (Mode Penuh):** Saat pengguna mengaktifkan *Auto-Start* / mode penuh untuk pertama kalinya, DPing meminta elevasi UAC satu kali untuk mendaftarkan **Windows Scheduled Task (`RunLevel = HighestAvailable`)** atas nama pengguna, sehingga setiap login Windows berikutnya DPing langsung berjalan hening di *tray* dengan hak ETW + perbaikan lokal penuh tanpa pop-up UAC lagi.
- **Mode Terbatas (*Fallback* User-Mode Jujur):** Jika dijalankan secara portabel tanpa elevasi Admin (atau pengguna menolak UAC), aplikasi tetap dapat terbuka tetapi menampilkan status **"Mode Terbatas (Butuh Izin Admin untuk Analisa Penuh)"**—hanya menjalankan probe ping dasar ke gateway/anchor dan baca info Wi-Fi dasar, sambil menonaktifkan penemuan endpoint UDP berbasis ETW, atribusi bandwidth per proses, dan perbaikan sistem.

### 5.3 Deteksi Game & Pemetaan Trafik ("Traffic ke mana")
- **Daftar Game Fleksibel:** Preset game kompetitif (mis. `VALORANT-Win64-Shipping.exe`, CS2, Dota 2) ditambah opsi pengguna menambahkan file `.exe` game apa pun.
- **`[Keputusan Builder]` Enumerasi Proses Pasif Aman Anti-Cheat:** Menggunakan `NtQuerySystemInformation(SystemProcessInformation)` untuk membaca PID dan nama proses secara pasif tiap ~2 detik—tanpa membuka *handle* ke proses game maupun `vgc.exe`/`vgk`.
- **`[Keputusan Builder]` Penemuan Endpoint Game via ETW + TCP Table:** Karena `GetExtendedUdpTable` pada Windows hanya menyimpan alamat lokal (tidak ada IP/port remote), **ETW `Microsoft-Windows-Kernel-Network`** (event *UDP send/recv* yang mencatat `PID`, `daddr`, `dport`) dipakai sebagai sumber utama untuk menemukan server *match* UDP yang sedang terhubung dengan game, dilengkapi `GetExtendedTcpTable` untuk koneksi TCP/lobby. `GetBestInterfaceEx(game_ip)` dipakai agar DPing memilih adapter jaringan fisik yang benar (menghindari adapter VPN virtual jika ada).

### 5.4 Mesin Analisa 4-Langkah & Evaluasi Berkelanjutan
Begitu game terdeteksi aktif, mesin analisa lokal menjalankan siklus:
1. **Audit Spesifikasi & Setelan Jaringan (Pra-Match):** Membaca *adapter* aktif (Ethernet vs Wi-Fi 2.4GHz/5GHz/6GHz, *link speed*, sinyal RSSI, status *Power Saving / EEE*, *Roaming Aggressiveness*, DNS aktif, serta status layanan `DoSvc`, `UsoSvc`, `BITS`, `wuauserv`).
2. **`[Keputusan Builder]` Pemantauan Jalur, Anchor, & Aturan Propagasi ke Bawah:** Karena server *match* game seperti Valorant umumnya memblokir `ICMP`, saat awal sesi DPing menjalankan *bounded-TTL traceroute* (`IcmpSendEcho2`) untuk mencatat:
   - *Hop 1* (Router/Gateway rumah),
   - *Hop 2–3* (Node awal ISP),
   - **Hop perbatasan terakhir yang merespons ICMP** sebelum server game, ditambah **anchor regional latensi rendah** (mis. `1.1.1.1` / edge regional).
   Selama pertandingan, probe `ICMP` berjalan tiap ~1–2 detik. Agar tidak salah menduga *ICMP rate-limiting* router ISP sebagai masalah nyata, diterapkan **aturan propagasi ke bawah**: lonjakan di *hop* perantara hanya dianggap gangguan jalur nyata apabila *hop* di belakangnya dan/atau anchor/target ikut melonjak.
3. **Atribusi Pemakaian Jaringan ("Jaringan dipakai di mana saja"):** Membaca laju kirim/terima byte per proses dari sesi **ETW `Microsoft-Windows-Kernel-Network`** secara *real-time* untuk menangkap aplikasi non-*safelist* (Windows Update/Delivery Optimization, cloud sync, *browser*, downloader) yang menyedot *upload* atau *download* bertepatan dengan lonjakan ping. Jika *Hop 1* ikut melonjak sementara lalu lintas PC lokal sepi, mesin menandainya sebagai dugaan *bufferbloat*/perangkat lain di jaringan rumah.
4. **Loop Evaluasi Ulang:** Setiap kali menerapkan tindakan perbaikan lokal, mesin memantau ping/*jitter*/*loss* selama jendela verifikasi (5–10 detik) untuk memastikan apakah kondisi kembali normal atau perlu tindakan lanjutan/penandaan kasus baru.

### 5.5 Perbaikan Lokal Otomatis, *Auto-Suspend Terbatas* (`1b`), & *Rollback* Atomik
- **`[Keputusan Builder]` Snapshot Atomik & `ActiveStore`:** Sebelum mengubah setelan apa pun, DPing menulis `snapshot.json` lewat pola *write temp + flush + atomic replace* (`ReplaceFileW`/`MoveFileExW`) dengan `session_active = true` serta mencatat PID + waktu pembuatan proses (`creation_time`) untuk proses yang dibekukan.
- **Tindakan Lokal Otomatis yang Diizinkan:**
  1. **Jeda Update & Store Windows (`[Keputusan Builder]`):** Menjeda sementara layanan **`DoSvc` (Delivery Optimization)**, **`UsoSvc`**, **`BITS`**, dan **`wuauserv`** selama game berjalan (status awal masing-masing disimpan di snapshot).
  2. **Windows QoS & Prioritas Proses (`[Keputusan Builder]`):** Menerapkan kebijakan prioritas *outbound* untuk game (dan penekanan *outbound* untuk aplikasi pengganggu non-*safelist*) melalui WMI **`MSFT_NetQosPolicySettingData`** dengan **`PolicyStore = "ActiveStore"`** (otomatis bersih bila PC mati/crash) yang kompatibel dengan Windows 10/11 edisi Home, serta `SetPriorityClass(BELOW_NORMAL/IDLE)` + `NtSetInformationProcess(IoPriorityHintVeryLow)` untuk proses pengganggu. *(Catatan: jika DSCP diaktifkan, snapshot/set `HKLM\...\Tcpip\QoS\Do not use NLA = "1"`, dengan kesadaran router rumahan sering mengabaikan DSCP).*
  3. **Penyesuaian Adapter/DNS Aman:** Menonaktifkan sementara *NIC/Wi-Fi power saving* atau beralih sementara ke DNS tercepat hasil *benchmark* jika DNS aktif bermasalah, dengan nilai asli dipulihkan saat selesai.
  4. ***Auto-Suspend Terbatas* untuk Pengganggu *Download* (`1b`):** Karena tanpa driver kernel Windows tidak dapat mencekik *download* inbound aplikasi pihak ketiga secara halus, DPing diizinkan membekukan sementara (`NtSuspendProcess`) proses pengganggu unduhan yang **secara eksplisit disetujui pengguna dalam daftar *Auto-Suspend*** (seperti *cloud sync* / *standalone updater*, mis. `OneDrive` atau updater latar belakang murni), lalu otomatis melanjutkannya (`NtResumeProcess`, dengan verifikasi `PID + creation_time` untuk mencegah salah sasaran PID daur ulang!) saat pertandingan selesai atau saat DPing ditutup/crash.
- **`[Keputusan Builder]` Batas *Safelist* vs Launcher (Steam/Epic):**
  - Aplikasi komunikasi/rekam (`Discord`, `OBS Studio`, `TeamSpeak`), layanan anti-cheat (`vgc`/`vgk`), dan **launcher milik game yang sedang aktif dimainkan** masuk ke **Safelist Ketat** (tidak pernah dibekukan).
  - Untuk **Steam/Epic Launcher saat gamer memainkan game di luar launcher tersebut (mis. Valorant)**, launcher tersebut tetap **terlindungi secara default** (hanya dibatasi upload QoS & dilaporkan sebagai biang keladi download), kecuali pengguna secara sadar mencentangnya di daftar *Auto-Suspend Terbatas*.
- **Kejujuran Kasus Eksternal:** Bila probe membuktikan lonjakan ping dan *loss* berasal dari *hop* ISP luar tanpa kemacetan PC lokal (*ExternalIspRouteShift*), mesin tidak memaksakan *tweak* lokal dan mencatat bukti *hop* ke laporan sesi.

### 5.6 Laporan Pasca-Match, AI Opsional (*Read-Only*), & Log Admin
- **Laporan Pasca-Match & Penyimpanan Ringan (`[Keputusan Builder]`):** Menyimpan sesi ke file JSON/JSONL berukuran terbatas dengan rotasi log otomatis (di direktori data ramah `D:\` / konfigurasi user) agar tidak membebani `C:\`. Menampilkan grafik timeline ping/*jitter*/*loss*, penyebab *spike*, daftar tindakan/*auto-suspend* yang sempat dijalankan, status *rollback* ("Semua setelan & proses kembali normal"), serta pengelola Game List, Safelist, dan daftar *Auto-Suspend*.
- **AI Opsional (*Read-Only*) & Sanitasi PII (`[Keputusan Builder]`):**
  - Sebelum keluar dari PC, penyaring PII menyamarkan IPv4 publik, **IPv6 global**, MAC, **BSSID router**, **ComputerName/Hostname**, username Windows, path lokal (termasuk segmen profil user di path `.exe` kustom), serta SSID Wi-Fi.
  - Menyediakan tombol **"Salin Paket Diagnosa"** (siap tempel ke AI gratis mana pun tanpa API key) serta opsi **Konsultasi AI di Aplikasi** (API key pengguna sendiri, disimpan terenkripsi dengan Windows DPAPI, hanya memberi penjelasan & saran teks).
- **Pengiriman Log Masalah Baru ke Admin & Cek Rilis (`[Keputusan Builder]`):**
  - Ketika pola gangguan berulang gagal diselesaikan/dikenali mesin lokal (atau baru teridentifikasi lewat AI), tiket JSON tersanitasi dapat dikirim (atas izin *opt-in* / konfirmasi pengguna) lewat `WinHTTP`/Schannel ke **endpoint proxy ringan milik admin** (seperti Cloudflare Worker atau Supabase Edge Function yang memvalidasi skema JSON & *rate limit*, bukan menanam URL webhook Discord mentah di dalam binary).
  - Saat tidak ada game berjalan, DPing berkala memeriksa manifest rilis terbaru (mis. GitHub Releases) untuk memberi tahu pengguna bila versi mesin lokal yang lebih baru sudah tersedia.

---

## 6. Yang Tersisa bagi Tahap Perencanaan (*Planning*)

Seluruh kebutuhan fungsional, kendala lingkungan `D:\`, keamanan anti-cheat, izin UAC, dan batas pengendalian proses sudah terkunci. Tahap perencanaan implementasi selanjutnya tinggal memecah pekerjaan menjadi langkah-langkah teknis berurutan:
1. Penyiapan konfigurasi toolchain **Full Rust penuh di `D:\`** (`RUSTUP_HOME`, `CARGO_HOME`, `CARGO_TARGET_DIR`, `TEMP`/`TMP` ke `D:\temp`) menggunakan *MSVC Build Tools* & *Win11 SDK* yang sudah terpasang.
2. Struktur workspace Cargo (`dping` 1 binary / 2 mode proses + modul core diagnosa, ETW, snapshot/rollback, IPC Named Pipe, dan UI `egui`/`eframe`).
3. Rencana implementasi bertahap + verifikasi aman (unit test logika diagnosa, propagasi hop, sanitasi PII, snapshot atomik & recovery crash PID check, serta uji integrasi terkontrol pada Windows).
