# Anubis Implementation Plan

Status: **Roadmap aktif — supervised beta, readiness bersyarat.** Runbook dan
[readiness](readiness.md) mengizinkan greybox testing berizin dengan operator
mengawasi. Unattended production, verified-XSS claims, and service distribution
are not approved. Dokumen ini berisi arah produk dan milestone; status fitur nyata
mengikuti [progress](progress.md), bukan target V0 historis di bawah.

Review referensi terbaru: [THORN dan BLACK-RECON](reference-review.md).
TODO eksekusi untuk developer berikutnya: [developer-todo.md](developer-todo.md).

## Sumber payload dan wordlist

SecLists adalah upstream untuk payload/wordlist yang cocok; Anubis tidak
menduplikasi corpus manual atau mengaktifkan semua daftar secara otomatis.
Maintainer memilih file per kelas bug, mem-pin commit/path/hash/lisensi, lalu
membatasi selector, request, rate, dan concurrency. Fuzzing non-kredensial seperti
LFI, content discovery, parameter discovery/value, dan kandidat XSS dapat
ditambahkan setelah kontrol lab positif/patched. Credential brute force dan
password spraying tetap di luar roadmap. Daftar terpasang lokal dan hasil
menyimpan provenance agar run dapat direproduksi. Implementasi dan batas rinci:
[arsitektur SecLists](architecture.md#wordlist-and-payload-provenance) dan
[developer TODO](developer-todo.md).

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
- ESLint + Mozilla `eslint-plugin-no-unsanitized` sebagai parser-based DOM sink
  lead stage untuk bundle modern yang mungkin gagal diparse Semgrep; hasil tetap
  `potential`, bukan source-to-sink taint atau XSS terverifikasi.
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


## Roadmap aktif setelah review THORN/BLACK-RECON

Diperbarui 2026-11-01 setelah implementation checkpoint `5d1334f`; status lesson terbaru
ada di progress/checkpoints. Review source
referensi tercatat di [reference-review.md](reference-review.md); tidak ada kode
referensi yang disalin atau dijalankan. Ambil konsep lalu implementasikan dengan
request boundary, redaksi, dan model bukti Anubis sendiri.

### Sudah diadopsi ke Anubis

| Konsep | Kondisi saat ini | Batas yang harus dipertahankan |
| --- | --- | --- |
| Evidence pool/provenance | Evidence IDs dan korelasi per scan/context/origin/method/parameter; hasil tool tidak otomatis dipromosikan | Belum ada request/response provenance lengkap atau contradiction resolution; scan start bukan timestamp request |
| Fair candidate scheduling | Crawler rotasi origin, quota fase tool, penghitung request dan issue | Quota tetap bisa habis; hasil proses sukses tidak berarti coverage penuh |
| Typed workflow | GET/POST step, assertion, input/JSON scalar extraction, encoding berdasarkan lokasi | Session renewal manual; bukan CSRF effect verifier atau business logic engine |
| Resume/state | Sanitized per-batch GET frontier ke scan baru, schema SQLite 3 | Tidak melanjutkan POST/workflow/tool; belum ada stage fingerprint/replay |
| Discovery cache | Cache run-local untuk aset JS/CSS tertentu; verifier dikecualikan | Jangan perluas ke authenticated dynamic response, nonce, body atau confirmation |
| Coverage accounting | Method/context endpoint, tool counters, frontier gaps dan workflow outcomes | Perlu mengukur coverage tiap modul/aplikasi, tidak menyimpulkan clean dari scan partial |

Detail implementasi dan uji: [provenance/workflow/recovery](provenance-workflow-resume.md).

### Milestone aktif

1. **Latihan API/method-aware di lab — transport control selesai, detection masih gap.**
   VulnerableApp Authentication LEVEL_8 POST-only berhasil diuji melalui
   request-file dan menghasilkan HTTP 200 JSON. LEVEL_9 secure username-enumeration
   control mengembalikan pesan generik yang sama untuk dua username dan tidak
   menghasilkan finding. WebGoat kini memiliki pasangan SQLi lesson positif/patched
   eksplisit POST; positif berupa differential tetap potential, PreparedStatement
   control menghasilkan nol SQLi. Engine belum mendeteksi username enumeration dan
   belum otomatis membaca katalog API. Refleksi scalar API yang dibalas sebagai JSON
   kini hanya menjadi `observation`; pasangan synthetic echo/no-echo menguji batas ini,
   tetapi belum ada pasangan positif/patched API JSON pada aplikasi Docker. Lanjutkan
   dengan lesson endpoint-specific
   WebWolf/VulnerableApp dan parser katalog/JSON link yang hanya menjadwalkan GET atau
   request eksplisit.
2. **Fairness dan coverage kandidat.** Wordlist jobs sekarang round-robin antar-entry;
   lanjutkan fair scheduling dari rotasi crawl
   origin ke sampling verifier yang deterministik per origin, keluarga input dan
   wordlist. Catat jumlah kandidat dibuat, disaring, dicoba, dibatasi dan alasan;
   pertahankan beda query/body/session saat dedup.
3. **Workflow correctness dan redaction.** Tambahkan fixture negatif/positif untuk
   JSON extraction, input ambigu/disabled, encoding query/header/form, POST gagal
   dan secret canary lintas CLI/DB/report/audit. Kriteria selesai: assertion gagal
   berhenti, POST ambigu tidak retry, interpolasi tidak mengubah origin/path, dan
   nilai nonce tidak muncul di hasil tersimpan.
4. **Curriculum modul aplikasi.** Isi matriks positif/patched per modul dari tujuh
   service lokal. Targeted bWAPP SQLi GET/Search dan POST/Search punya kontrol low
   positif dan high negatif; SQLmap budget exhaustion membatalkan subprocess.
   Dalfox v3 positif/patched control dan `--dalfox-target` scoped juga diuji.
   Lanjutkan ke bWAPP XSS POST, discovery SPA dan Juice Shop write surfaces. Setiap gap punya
   reproducer dan kontrol; semua temuan tool tetap status potential sampai operator
   mereproduksi atau verifier punya proof memadai.
5. **OAST terukur.** WebWolf lokal menerima satu callback host-originated dan nonce
   unik ditemukan di inbox, tetapi belum membuktikan target-to-collector maupun
   integrasi Anubis. Provider publik belum dipilih operator. Berikutnya, gunakan fixture
   SSRF lokal yang dapat diarahkan ke WebWolf atau provider yang dipilih; korelasikan
   token callback unik dengan request, uji timeout/expired/duplicate dan callback
   asing. Jangan klaim SSRF terverifikasi dari listener hidup saja.
6. **Keputusan browser.** Tetap off/manual sampai kebutuhan konkret ada. Bila
   diteruskan, buktikan proxy/egress untuk halaman, subresource, redirect, dan
   browser runtime serta kontrol positif-negatif sebelum verdict XSS berubah.
7. **Portabilitas dan rilis.** Uji install sebagai user non-root di host Linux
   bersih: libc, Python venv, dependency/tool checksums, rollback, error dan
   pemakaian CPU/RAM/disk. Baru tetapkan platform support dan baseline performa.
8. **Resume stage (opsional).** Lakukan hanya bila ada use case: fingerprint
   scope/policy, method/URL/body hash, session generation nonrahasia, tool/config/
   template hash dan hasil stage. POST yang hasilnya ambigu tidak otomatis diulang.

Urutan task dan command acceptance untuk developer berikutnya ada di
[developer-todo.md](developer-todo.md). Setiap milestone harus mencatat planned,
attempted, completed, skipped dan alasan; jalankan regression yang relevan.

### Di luar target milestone ini

Auto-login/credential guessing, multi-role BAC/business logic, mass exploitation,
stealth/evasion, pemindaian infrastruktur, dan klaim bahwa corpus sintetis
mewakili akurasi dunia nyata. Anubis tetap membantu operator; reproduction,
impact, screenshot dan laporan final tetap tanggung jawab pentester.
