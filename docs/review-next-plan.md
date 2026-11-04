# Review Anubis dan rencana setelah Hermes

Tanggal: 2026-10-31. Baseline: `70deed2` (Hermes), setelah membaca
`hermes.md` dan memeriksa jalur CLI, fetcher/gateway, discovery, detektor,
adapter, toolchain, model/persistensi, serta pengujian terkait.
Status dokumen: **rencana implementasi**, bukan klaim fitur baru sudah tersedia.
Arahan tetap: **Anubis membantu, bukan menggantikan pentester**.

## Kesimpulan review

Fondasi layak dilanjutkan: scope pada boundary HTTP, redaksi sesi, bounded
requests, evidence terstruktur, kontrol positif/negatif, serta pemisahan
observasi/refleksi/coverage sudah berguna. Hermes memperbaiki gap nyata pada
redirect, path scope, dan HTTP-200 login/error pages. Namun label `verified`,
penjadwalan budget, reproduksi request, dan kontrak adapter perlu diperketat
sebelum memperluas scan aktif.

`make check` dijalankan ulang pada review ini: vet dan seluruh race tests lulus.
Ini tidak membuktikan semua interleaving concurrency atau semua output tool aman.
Angka 48/48 dan matriks lab pada `hermes.md` adalah hasil sesi Hermes; tidak boleh
diterjemahkan menjadi akurasi dunia nyata. Review ini tidak menjalankan target
program nyata atau mengubah engine.

## Masalah yang ditemukan dari kode

Prioritas P1 = sebelum perluasan verifier/POST; P2 = milestone berikutnya.
Temuan berikut bersifat inspeksi kode; reproduksi tambahan yang diperlukan
ditulis sebagai acceptance test, bukan diklaim sudah terbukti lewat exploit.

| Prioritas | Lokasi | Masalah dan konsekuensi | Perbaikan / bukti penerimaan |
| --- | --- | --- | --- |
| P1 | `internal/scan/http.go`, `do` | `f.requests` dibaca lagi setelah mutex dilepas pada jalur budget-denied. Concurrent verifier dapat menulisnya. Ada potensi data race walaupun suite saat ini lulus. | Ambil snapshot counter di dalam lock; test interleaving tool/crawl/verify saat batas budget. |
| P1 | `internal/cli/scan.go`, `http.go` | Katana berjalan sebelum `Engine.Run`; tool dapat menghabiskan seluruh bagian non-reserve. Crawler lalu tidak mendapat baseline HTML sehingga verifier yang dipicu halaman juga tidak berjalan. Reserve built-in belum menyelesaikan starvation. | Jatah terpisah discovery/crawl/verification, baseline minimum lebih dulu, budget tool-verifier tersendiri; fixture Katana menghabiskan jatah tetap menyisakan baseline dan verification. |
| P1 | `internal/cli/scan.go` | Total requests diperbarui setelah tool, tetapi `RequestsByStage` tetap snapshot dari `Engine.Run`. Nuclei/Dalfox dapat membuat jumlah stage berbeda dari total. | Finalisasi semua counters setelah tool selesai; test jumlah stage = total pada managed scan. |
| P1 | `internal/scan/exposure.go` | Git config hanya mencari dua substring; HTML yang mengutip config bisa lolos. Source map menerima keberadaan key tanpa memvalidasi tipe/version (`mappings:null`, `sources:123` dapat lolos). DS_Store hanya delapan byte magic. | Parser/struktur minimal yang nyata, kontrol negatif decoy/malformed/truncated dan content-type; jangan promote dari signature lemah. |
| P1 | `exposure.go`, `probeTarget` | Kontrol hanya menolak body identik jika status kontrol 200. Kontrol dengan body sama/status lain, kegagalan 5xx, atau body terpotong dapat menghasilkan kepastian berlebihan. | Tolak kontrol identik terlepas status; hasil kontrol gagal/truncated = inconclusive; konfirmasi harus lengkap dan sesuai konteks. |
| P1 | `exposure.go` | Source map publik diberi verified/low meski library sengaja dipublikasikan; dotenv dua assignment langsung high tanpa bukti sensitivitas. Retrieval nyata tidak otomatis berarti kerentanan/impact. | Pisahkan `artifact confirmed` dari `vulnerability verified`; map publik/library default observasi. Dampak dotenv dinilai dari isi ter-mask dan konteks, bukan ekstensi saja. |
| P1 | `internal/adapters/network.go` | Dalfox hanya URL berquery, selalu `--skip-headless`; semua type masuk potential dan PoC curl menunjuk target asal, bukan selalu request pemicu. sqlmap belum ada. | Adapter verifier berdasarkan candidate dan parameter, simpan request pemicu yang sudah di-redact, alasan verdict, versi/mode/tool evidence. |
| P1 | `internal/scan/gateway.go` | Gateway hanya GET dan membangun ulang request; header/body tool tidak dipertahankan. POST, Origin/Referer tests, CSRF, maupun sqlmap body tidak dapat bekerja benar hanya dengan menambah flag tool. | Request model bersama, forwarding allowlist header/body, scope dan budget tetap di boundary. Auth injection final tidak boleh ter-override tanpa konteks eksperimen eksplisit. |
| P2 | `internal/toolchain/manager.go`, `semgrep.go` | Legacy scan hard-link snapshots were removed. Scans now pin immutable version directories and verify launcher/package hashes; Semgrep still references its shared venv, so shared-store permission and integrity boundaries remain important. | Implemented direct version pinning and shared tool home; add an explicit shared-store audit/repair command before broad multi-user deployment. |
| P2 | `cli/scan.go`, `toolchain/semgrep.go` | Auto-install diberi 90 detik oleh scan, tetapi installer Semgrep mengizinkan 15 menit. Python/venv harus sudah ada; belum bootstrap semua dependencies. | Pisahkan waktu setup dan scan, diagnostik prerequisite, portable runtime bila didukung, tidak mengklaim universal zero-sudo. |
| P2 | `scan/exposure.go`, `discovery.go`, `javascript.go` | Source map hanya menebak `.js.map`, tidak mengikuti `sourceMappingURL`; robots/sitemap belum ada; form hanya inventaris/GET, dynamic SPA tetap terbatas. | Discovery berbudget, dukungan referensi nyata, POST request model, coverage reason spesifik. |
| P2 | `scan/headers.go`, `secrets.go`, `adapters/audit.go` | Masking JS finding tidak membuktikan semua response echo dalam tool audit aman. Scrubber configured-header tidak otomatis mengenal semua secret yang baru ditemukan; nilai pendek/encoding lain juga terbatas. Wording “public” masih muncul pada konteks authenticated. | Canary lintas raw stdout/stderr/URL/body/error/DB/report; redaksi terstruktur dan secret registry runtime; wording sesuai konteks sesi. |
| P2 | `cli/scan.go`, model/store | Completed selalu dijadikan partial; belum ada matriks capability/stage yang menjelaskan completed-for-profile. Deduplikasi lintas tool dan provenance request belum memadai. | Status eksekusi terpisah dari coverage dan confidence; canonical finding key + kumpulan evidence, bukan jumlah tool yang cocok. |

## Prinsip verifier: gunakan tool yang tepat, nilai buktinya

Setuju mendahulukan tool non-AI yang matang daripada menulis ulang semua teknik.
Namun “deterministic tool” tidak berarti tidak pernah FP/FN, dan Dalfox juga
dapat menggunakan browser. Dua tool melihat refleksi yang sama bukan dua bukti
independen bahwa JavaScript benar-benar dieksekusi.

Tambahkan `VerificationAttempt`: tool/version/config, candidate ID, method,
parameter location/name, session-context ID nonrahasia, request/response evidence
ter-redact, kontrol pembanding, timestamps, request budget, outcome/reason.
Outcome: `confirmed`, `not-reproduced`, `inconclusive`, `skipped`.
`not-reproduced` tidak membatalkan finding secara otomatis bila sesi berubah.
Status finding existing tetap didukung; model baru membedakan evidence tambahan,
verifikasi teknis, dan penilaian dampak manual.

- **XSS:** route candidate ke Dalfox pada parameter yang relevan. Parse output
  versi yang dipin dan bedakan reflection, context analysis, serta execution
  evidence. Tanpa bukti eksekusi, tampilkan `tool-corroborated candidate`.
- **SQLi:** adapter sqlmap terarah untuk candidate, parameter eksplisit, request
  dan sesi yang sama; default detection-only low-risk, tanpa dump/shell/file-write.
  Boolean/error differential dulu; timing memerlukan kontrol jitter dan budget
  terpisah. Jangan menilai exit code atau string “injectable” saja sebagai proof.
  sqlmap menyediakan level/risk dan pengelolaan token CSRF, tetapi itu tidak
  menggantikan pembatasan request Anubis. [Dokumentasi sqlmap](https://github.com/sqlmapproject/sqlmap/wiki/Usage).
- **Disclosure/redirect:** verifier built-in yang sudah memakai kontrol tetap
  berguna setelah masalah di atas diperbaiki. Tidak semua finding membutuhkan
  scanner kedua yang mengulang request identik.

## M1 — Perbaikan trust/evidence dan request model

Kerjakan P1 concurrency, budget, counters, signature/controls, dan klasifikasi
disclosure terlebih dahulu. Bentuk `RequestSpec` dengan URL, method, multi-value
headers, body bytes/content-type, input locations, session context, purpose
(discovery/test/control/verify), serta batas retry dan perubahan state.
Pisahkan request runtime dari serialisasi evidence; redaksi tidak boleh mengubah
request yang dipakai tool sehingga hasil tes berbeda dari request asli.

GET retry tetap bounded; POST tidak di-retry otomatis setelah timeout ambigu.
Redirect 303 menjadi GET; 307/308 mempertahankan body hanya jika scope dan policy
tujuan mengizinkan. POST redirect lintas origin tidak boleh membawa kredensial
atau body secara diam-diam. Curl PoC harus mempertahankan method, encoding dan
parameter pemicu, dengan placeholder credential/token.

Selesai ketika race test baru lulus, decoy tidak verified, total/stage konsisten,
dan crawl + verifier tetap berjalan setelah discovery dibatasi.

## M2 — Import cookie Netscape dan konteks sesi

Flag yang akan diimplementasikan: `--cookies-file PATH` (format Netscape), alias
`--cookie-jar PATH` untuk **input**; bantuan CLI harus tegas bahwa file asli tidak
ditimpa. `--headers-file` dan `-H` tetap berlaku. Jika raw `Cookie` dan cookie jar
diberikan bersamaan, fail dengan pesan konflik yang jelas, bukan silent merge.

Parser tujuh field TAB: domain, include-subdomains, path, Secure, expiry, name,
value; dukung `#HttpOnly_`, CRLF, session expiry=0, value kosong, dan validasi
baris dengan nomor tanpa menampilkan secret. Abaikan expired cookies; tolak
supercookies/public suffix dan header injection. Dasar format:
[curl cookie documentation](https://curl.se/docs/http-cookies.html).

Cookie jar runtime mengikuti domain/path/Secure/expiry ditambah scope dan
origin-auth policy Anubis: cookie tidak mengenal port, tetapi Anubis tetap
membatasi sesi ke origin URL yang diotorisasi secara eksplisit. Subdomain hasil
discovery tidak otomatis menerima domain cookie. Jangan mengarang atribut
SameSite yang tidak disimpan format Netscape.

Set-Cookie dapat memperbarui jar in-memory dalam konteks sesi yang sama; snapshot
awal disimpan in-memory untuk kontrol pembanding. Re-login tetap manual.
Session rotation bisa didukung tanpa menjanjikan automatic token refresh.
File/artifact tidak menyimpan nilai; PoC memakai `--cookie /path/to/private.jar`.
Test: expired/HttpOnly/Secure/path/host-only/subdomain/port, cookie kembar beda
path, redirect, rotation, concurrency, dan canary tidak muncul dalam artifact.

## M3 — robots.txt dan sitemap.xml

Tambahkan discovery per origin yang di-scope, dengan flag rencana
`--robots=on|off`, `--sitemap=on|off` dan limit URL/depth/bytes/request.
Ambil `/robots.txt` hanya bila URL itu diizinkan scope; path-scoped scan tidak
boleh diam-diam memperluas akses ke root. Parse User-agent/Allow/Disallow/Sitemap;
robots adalah petunjuk discovery, bukan otorisasi target atau temuan kerentanan.
Wildcard directive tidak boleh menjadi enumerasi kombinatorial.

Sitemap: `urlset`/`sitemapindex`, namespace XML, URL relatif resolved terhadap
asal, gzip dengan batas ukuran setelah dekompresi, deteksi siklus dan dedup.
Tidak mengambil external entities/DTD atau mengunjungi OOS sitemap/URL.
Sumber URL dicatat; filter side effects tetap berlaku. Tests mencakup malformed
XML, gzip bomb, recursion, cross-origin references, dan exclusion precedence.

## M4 — Form parser dan POST yang dapat ditinjau

“Pintar” berarti state machine dan aturan eksplisit, bukan menebak bahwa setiap
POST aman. Parser harus menyimpan form action/method/enctype, hidden/default
values, duplicate names, textarea/select-multiple, checked controls, disabled
fieldset, external `form=` ownership, serta submit button/formaction/formmethod.
Support awal urlencoded, lalu JSON request template; multipart/file upload
menyusul dengan batas yang berbeda.

Flag rencana: `--active-profile read-only|forms|auth-tests` dan
`--request-policy private/policy.yaml`. Profile/policy sekali diberikan cukup
untuk menjalankan request yang tercakup; tidak perlu meminta konfirmasi untuk
setiap request. Default tetap read-only. Tampilkan preview request ter-redact
dan alasan eligibility/skipped. Login/reset/delete/purchase/email workflows
tidak disubmit hanya karena namanya berhasil diparse.

Untuk login-bypass, gunakan endpoint/account fixture yang operator tentukan,
baseline invalid login dan konteks sesi terisolasi, bounded attempts, tanpa
password spraying. Keberhasilan dinilai dari akses resource terlindungi atau
identitas yang diharapkan; status 200/302 dan cookie baru saja tidak cukup.

Untuk CSRF, pisahkan baseline valid token, token hilang/salah, Origin/Referer
variants, dan token baru dari form yang diambil ulang. Jangan otomatis menyuntik
kembali token pada request kontrol yang sengaja menghapusnya. Konfirmasi butuh
bukti perubahan state pada fixture/reversible workflow. Ketiadaan token atau
respons 200 saja tetap kandidat. HTTP client tidak memodelkan SameSite/CORS dan
aturan browser; exploitability cross-site yang belum diuji harus ditandai.

Acceptance: sesi tidak tercampur, token sekali pakai diperbarui tepat, POST tak
diulang otomatis, efek perubahan dapat diamati/di-cleanup pada lab, blocked
workflow tidak tersentuh, dan PoC method/body akurat.

## M5 — Dalfox/sqlmap dan browser opsional

Pasang verifier candidate-driven setelah request model, policy POST, dan cookie
jar bekerja. Semua request tool melalui boundary yang mendukung method/header/
body secara benar; compatibility test harus membuktikan proxy ditaati. Simpan
payload/proof yang relevan dan hasil negatif/inconclusive, termasuk timeout.

Flag rencana `--browser=off|auto|on`, default **off**. Dalfox HTTP-first;
operator boleh berhenti pada kandidat dan reproduce sendiri. Jika memilih auto,
hanya kandidat yang membutuhkan DOM/runtime dieksekusi di browser. Utamakan
kemampuan headless Dalfox bila versi terpasang dapat menghasilkan proof yang
terstruktur; tidak perlu langsung membangun browser verifier kedua.

Browser profile ephemeral, batas page/time/request/RAM, network scope untuk
subresource/redirect/WebSocket, kredensial terisolasi, certificate trust scoped.
Jangan mengandalkan proxy HTTP sebagai jaminan seluruh egress Chromium terjaga.
Execution evidence berisi marker unik + konteks origin/frame + request pemicu;
tidak perlu screenshot/report final otomatis. Browser tidak tersedia berarti
skipped/manual, bukan hasil negatif. Menghilangkan browser selalu berarti
sebagian DOM-XSS tidak dapat dikonfirmasi otomatis.

## M6 — OAST saat Anubis berada di laptop

Desain yang disarankan: Interactsh client lokal, server callback publik atau
server milik organisasi yang sudah tersedia. Laptop mendaftar, memperoleh ID
unik, mengirim URL callback dalam request target, lalu polling server melalui
koneksi keluar. Target menghubungi server callback, **bukan IP laptop**. Tidak
memerlukan VPS milik operator atau tunnel Cloudflare ke tiap layanan lokal.
[Interactsh client/server](https://docs.projectdiscovery.io/opensource/interactsh/overview),
[polling client](https://github.com/projectdiscovery/interactsh).

Flag rencana `--oast=off|interactsh` default off, `--oast-server`,
`--oast-poll-timeout`; credential provider lewat file privat. Provider dipilih
eksplisit agar operator mengetahui data callback menuju pihak mana. Offline
atau tanpa egress = capability unavailable, bukan SSRF-negative.

Correlation unik per scan/candidate/parameter/attempt, kontrol tanpa trigger,
masa polling dan grace period untuk callback terlambat, dedup, timestamp, dan
poll-state privat yang dapat dipulihkan. Jangan membuat Anubis/browser mengecek
URL callback probe sendiri; healthcheck provider memakai ID kontrol terpisah.
DNS lookup saja tidak membuktikan HTTP SSRF atau dampak internal; antivirus,
link preview, dan proxy bisa membuat callback. Simpan protocol dan provenance
sebagai evidence; tidak mengambil metadata cloud atau mengekstrak data target
untuk “membuktikan” callback. Lab OAST awal berada di jaringan Docker lokal;
lab internal saat ini tidak punya egress, sehingga tidak boleh diasumsikan bisa
menghubungi server publik. Tidak perlu membuka egress semua lab untuk menguji ini.

## M7 — Toolchain yang dikelola binary

**Sudah ada sekarang:** `anubis tools install all`, `tools update all`,
`tools import`, `doctor --json`, `templates update`, dan `--no-update`.
Registry sekarang: subfinder, dnsx, httpx, katana, nuclei, dalfox, semgrep.
Sqlmap, Interactsh, dan browser belum termasuk. “Install all” belum berarti semua
library OS/Python/browser otomatis tersedia di setiap host tanpa sudo.

Rencana perluasan: `tools install --profile core|verify|browser|all` (syntax baru,
belum berlaku), dependency graph, version pins/lockfile, SHA/provenance,
runtime support matrix, offline import/cache, atomic activation/rollback.
Python portable yang tervalidasi untuk Semgrep/sqlmap jika host tidak menyediakan
runtime sesuai; browser optional dan pemeriksaan shared-library/user-namespace.
Jika prerequisite OS tidak bisa dipenuhi secara user-space, doctor harus
menjelaskan capability yang unavailable dan opsi runtime/container yang cocok.
Jangan meminta sudo di tengah scan atau menimpa Python/tool global.

Setup/update memiliki timeout sendiri sebelum scan. Template cadence dapat
diatur (target default mingguan) dan snapshot versi tetap dibekukan per scan.
Doctor membedakan installed, executable, adapter-compatible, runtime-ready dan
disabled-by-policy; version command sukses saja belum cukup.

## Urutan pengerjaan dan release gate

1. M1: perbaiki label/proof, concurrency, counters, budget dan RequestSpec.
2. M2 + M3: cookie Netscape, robots/sitemap; masing-masing checkpoint setelah tes.
3. M4: form/POST profiles pada lab; negative controls wajib sebelum target lain.
4. M5: evidence Dalfox/sqlmap; browser hanya profil opsional.
5. M6: OAST provider adapter + Docker callback fixtures + delayed polling tests.
6. M7 berjalan bersama milestone tool terkait, lalu uji zero-sudo fresh host.

Tiap milestone: unit + race + corpus, integration positive/patched pada lab
relevan, redaction canary, replay curl, request caps, dokumen dan Git checkpoint.
DVWA/bWAPP untuk cookie/form/XSS; VulnNodeApp untuk POST/auth/session; Juice Shop
dan VulnerableApp untuk SPA/discovery; WebGoat untuk flow yang dipilih operator.
Bedakan unassessed/access-blocked/unsupported/budget-exhausted dari true negative.
Jangan menaikkan verified hanya untuk menaikkan angka corpus. Waktu pengerjaan
baru diestimasi per milestone setelah repro P1 dan kontrak RequestSpec disepakati;
tidak ada janji selesai atau “expert” berdasarkan 48 fixture.

## Handoff keputusan

Review ini menambahkan rencana saja. Permintaan cookie Netscape, POST, robots,
sitemap, sqlmap, browser optional dan OAST tercatat sebagai pekerjaan berikutnya.
Tidak ada flag baru yang diiklankan sebagai sudah aktif. README/progress harus
diupdate ketika implementasi dan acceptance tests benar-benar selesai.
