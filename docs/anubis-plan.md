# Anubis Implementation Plan

Status: **Final — siap dipecah menjadi task implementasi**

## Produk

Anubis adalah bot security assessment lokal dan 0-token untuk meringankan pekerjaan bug hunter dan pentester. Operator memberikan scope bug-bounty yang sah, Anubis menjalankan enumerasi, DAST, dan static analysis JavaScript secara otomatis, lalu operator melakukan validasi akhir terhadap hasilnya.

Anubis berfokus pada security assessment aplikasi web, dengan atau tanpa autentikasi. Operator dapat memberikan sesi melalui Cookie, Authorization, atau custom header. Ia tidak ditujukan untuk mass exploitation, mobile application, infrastructure assessment, reverse engineering berat, social engineering, atau post-exploitation.

Revisi desain 31 Oktober 2026: autentikasi berbasis header masuk desain inti,
bukan milestone yang ditunda. CLI menerima `-H 'Name: value'` berulang,
`--header`, dan `--headers-file`. Header diterapkan oleh HTTP boundary yang sama
untuk crawler, verifier, dan gateway tool. Nilainya tidak disimpan sebagai
konfigurasi dan tidak masuk argv/environment tool; evidence dan log melalui
redaksi, sedangkan PoC curl memakai placeholder. Header hanya dikirim ke origin
target URL eksplisit, sesuai scope/path; tidak diwariskan ke subdomain hasil
discovery, scheme, atau port lain. Jika beberapa origin ditargetkan eksplisit,
semuanya memakai set header yang sama. Sesi/akun berbeda memakai scan terpisah.
Operator menyediakan sesi valid; auto-login, refresh, dan pembandingan role belum
diimplementasikan. Respons 401/403 wajib dicatat sebagai gap akses.

## Pengguna dan skenario utama

Pengguna utama adalah operator tunggal yang sudah memahami security. Skenario utamanya:

1. Operator memasukkan scope dan out-of-scope target.
2. Anubis memeriksa toolchain dan update yang tersedia.
3. Anubis melakukan discovery, crawling, static analysis, scanning, dan verification.
4. Scan dapat ditinggal atau dijalankan lewat cron.
5. Operator kembali untuk membaca ringkasan, PoC, dan temuan melalui CLI atau UI lokal.

## Platform dan runtime

- Platform awal: turunan Debian, terutama Ubuntu dan Kali Linux x86_64.
- Core ditulis dalam Go sebagai satu binary.
- Scanner eksternal dijalankan sebagai child process dari direktori toolchain milik Anubis.
- Penyimpanan lokal menggunakan SQLite dan filesystem artifact store.
- UI hanya bind ke `127.0.0.1:6969` dan tidak digunakan untuk mengendalikan scan.
- Operasi utama harus dapat berjalan tanpa sudo; capability yang tidak tersedia dilaporkan secara eksplisit.

## Input scope

Anubis menerima:

- Single URL atau domain.
- Wildcard seperti `*.example.com`; root `example.com` juga masuk scope.
- File berisi daftar target.
- Out-of-scope target melalui flag atau file.

Redirect keluar scope dicatat sebagai `not-followed-out-of-scope` dan tidak dipindai.

## Pipeline

```text
Scope + OOS
    ↓
Preflight dan toolchain check
    ↓
Subdomain discovery jika wildcard
    ↓
DNS dan HTTP probing
    ↓
Crawling dan endpoint inventory
    ↓
JavaScript collection/static analysis
    ↓
Capability-based scanner routing
    ↓
Verification dan deduplication
    ↓
SQLite + Markdown/HTML report
    ↓
CLI summary + localhost UI
```

## Toolchain V0

- Subfinder untuk passive subdomain discovery.
- dnsx untuk DNS resolution dan filtering.
- httpx untuk HTTP probing dan fingerprint dasar.
- Katana untuk crawling dan JavaScript discovery.
- Nuclei untuk template-based checks.
- Dalfox untuk XSS-oriented analysis.
- Semgrep untuk static analysis terhadap JavaScript yang dikumpulkan.
- Custom Anubis checks dan verifier.

## Toolchain management

- Tool dipasang ke direktori Anubis sendiri.
- Setiap run melakukan update check kecuali memakai `--no-update`.
- Update harus atomic: versi lama tidak ditimpa sebelum versi baru lolos version probe dan health check.
- Scan menyimpan versi binary, rules, dan templates yang dipakai.
- Nuclei templates dapat diperbarui otomatis.
- Error update tidak menghapus versi lama.
- Raw stderr ditampilkan sebelum pipeline melanjutkan ke stage berikutnya.
- Scan tidak pernah meminta sudo atau password secara interaktif.
- Instalasi dependency sistem yang benar-benar memerlukan privilege hanya dilakukan secara manual melalui `anubis doctor --fix-system`.
- Cron tetap dapat berjalan non-interaktif; capability yang belum tersedia ditandai dan dilewati.

## Scan control

- Flag `--threads` mengontrol concurrency yang diminta operator.
- Anubis juga memiliki adaptive throttle untuk HTTP `429`, `503`, timeout, dan koneksi tidak stabil.
- Retry memakai exponential backoff dan batas retry agar tidak berjalan tanpa akhir.
- Kegagalan satu tool tidak menggagalkan seluruh scan; hasil akhir ditandai partial.
- Redirect keluar scope tidak diikuti.
- Request dan endpoint yang belum selesai dicatat sebagai coverage gap.
- Method PUT dan DELETE boleh ditemukan dan diuji secara non-destruktif, tetapi Anubis tidak otomatis mengirim aksi yang dapat mengubah atau menghapus data nyata.

## Findings

Hasil dipisahkan menjadi:

1. `observations.md` — informasi dan signal mentah.
2. `potential-findings.md` — kandidat yang perlu validasi.
3. `verified-findings.md` — temuan dengan bukti yang dapat direproduksi.

Database menyimpan ketiga kategori untuk dibaca UI.

Jantung finding adalah PoC CLI yang dapat direproduksi, idealnya berupa request HTTP atau `curl`. Screenshot tidak diwajibkan.

Setiap finding minimal menyimpan:

- Target, endpoint, method, dan parameter.
- Tool, rule, template, dan versinya.
- Request atau perintah reproduksi yang sudah di-redact.
- Bagian response yang menjadi evidence.
- Alasan status confidence/verification.
- Waktu ditemukan dan scan ID.

## UI dan output

- CLI menampilkan progres, error mentah, dan summary akhir.
- Summary berisi durasi, jumlah asset/target/endpoint, coverage, finding per severity, dan stage yang gagal.
- Detail dibaca melalui Markdown report atau UI `127.0.0.1:6969`.
- UI bersifat lokal dan read-only terhadap operasi scanner.
- UI dijalankan terpisah menggunakan `anubis serve`, sehingga scan cron tidak membuka atau berebut port.
- Hasil disimpan sampai dihapus pengguna.
- Anubis memberi peringatan penggunaan disk, tetapi tidak menghapus data secara otomatis.

## Scope V0

V0 mencakup:

- Scope parsing, wildcard expansion, OOS filtering, dan passive subdomain discovery.
- DNS resolution, HTTP probing, crawling, dan endpoint inventory.
- Exposed files dan web misconfiguration.
- Known-CVE/template-based scanning.
- Reflected/DOM XSS discovery dan verification.
- Open-redirect discovery dan verification.
- Static analysis terhadap JavaScript publik menggunakan Semgrep dan custom checks.
- Normalized observations, potential findings, verified findings, serta reproducible CLI PoC.
- Auto-install/update toolchain, adaptive throttling, error reporting, SQLite, Markdown report, dan read-only localhost UI.

Ditunda ke milestone berikutnya:

- SQL-injection verifier yang kuat.
- SSRF dan OAST infrastructure.
- Coverage seluruh WSTG checklist.
- Repository-connected full SAST.
- Auto-login, session refresh, pengujian multi-role/BAC, dan business-logic testing.
- Infrastructure, Android, dan iOS assessment.

## Definition of useful V0

V0 harus:

1. Menemukan setidaknya beberapa finding valid pada regression lab yang disepakati.
2. Menghasilkan PoC yang dapat direproduksi tanpa GUI.
3. Dapat ditinggal setelah operator memberikan scope.
4. Melakukan adaptive throttling dan bounded retry.
5. Lebih ringan daripada Burp Suite Professional untuk workload yang sebanding.

## Keputusan yang boleh ditentukan lewat benchmark

Hal berikut tidak memblokir implementasi dan akan dikalibrasi melalui regression lab:

- Default thread dan concurrency.
- Batas retry serta backoff maksimum.
- Crawl depth dan jumlah halaman per host.
- Ambang peringatan penggunaan disk.
- Target RAM dan durasi scan yang realistis.
