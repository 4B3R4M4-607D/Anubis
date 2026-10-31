# TODO developer berikutnya

Terakhir diperbarui: 2026-11-01. Baseline implementasi sebelum sesi ini: commit
`20622f6`; sesi terbaru dicatat di [hermes.md](hermes.md).
Status: experimental alpha. Kerjakan berurutan; catat hasil dan hambatan di
[progress.md](progress.md).

Legenda: `[x]` selesai dan diverifikasi pada sesi 2026-11-01, `[~]` sebagian,
`[ ]` belum.

## 1. Ambil alih dan pastikan baseline

- [x] Baca [handoff](handoff.md), [progress](progress.md), lalu
  [kontrak fitur terbaru](provenance-workflow-resume.md). `hermes.md` dan review lama
  adalah riwayat.
- [x] Periksa `git status --short` dan `git log -5 --oneline`. Working tree bersih
  saat mulai; tidak ada reset.
- [x] Pastikan Go 1.24+, C compiler dan Python 3 tersedia (Go 1.26.5, gcc 15.3.0,
  Python 3.14.6). Cache lokal dipakai via `GOMODCACHE`/`GOCACHE`; tanpa sudo.
- [x] Periksa Docker: 7 service + edge up, WebGoat `unhealthy` karena healthcheck
  image (login tetap berfungsi).
- [x] Baseline dijalankan dan cocok dengan harapan (corpus 48/48, verified
  11/0/0/23, reflection 5/0/0/4, coverage 2/0/0/3, kill/restart lolos).
- [ ] Pindah mesin: evidence/database harus dipindah privat; schema 3 tidak dibaca
  binary schema 2. (Tidak berlaku untuk sesi ini.)

Jangan reset volume, `down -v`, prune image atau menghentikan service host lain.
Port lab 38101–38107.

## 2. Prioritas pertama: perluas kontrol workflow dan form — SELESAI

- [x] Fixture positif/negatif untuk extractor `json:dotted.path`: string, integer,
  desimal, field hilang, boolean/objek/array (tipe salah), JSON invalid, path kosong,
  segmen kosong. Lihat `TestExtractorJSONDottedPath`.
- [x] Kontrol extractor `input:` untuk input ambigu (duplikat), `disabled`, hilang,
  tanpa `value`, dan nilai kosong (sekarang ditolak). Lihat
  `TestExtractorInputAmbiguity`.
- [x] Kontrol encoding query/header/form: nilai dengan `&`, `=`, spasi, `+` tidak
  menciptakan parameter/field baru; header divalidasi **ulang setelah** substitusi
  (CRLF/NUL/hop-by-hop ditolak); body non-urlencoded dengan template ditolak.
- [x] Uji POST berurutan: assertion gagal menghentikan langkah berikutnya, POST tidak
  di-retry otomatis pada kegagalan transport ambigu, scope diperiksa ulang setelah
  interpolasi.
- [x] Kasus redaksi untuk nonce yang diekstrak: nilai didaftarkan sebagai runtime
  secret saat ekstraksi, dan uji end-to-end CLI memastikan nonce tidak muncul di
  stdout/stderr, `result.json`, Markdown, maupun SQLite. (Audit subprocess tidak
  relevan: workflow tidak menjalankan subprocess.)
- [x] JSON top-level scalar request probing, parsing JSON response reflection,
  PoC JSON content type/body, dan workflow JSON interpolation sudah diterapkan.
  Unit/engine test mencakup preservation shape dan encoding; race suite serta scan
  lab VulnerableApp telah diulang. Nested object/array fields dan multipart belum
  didukung. API lesson JSON masih belum ditemukan/dijalankan.

## 2A. Wordlist manager SecLists — CORE MANAGER SELESAI; SCAN INTEGRATION TODO

- [x] Manifest curated awal: `lfi-path-test`, pin commit upstream,
  `Fuzzing/LFI/LFI-LFISuite-pathtotest.txt`, SHA-256, size, kategori, purpose,
  lisensi dan attribution.
- [x] Tambahkan `wordlists list/install/update/verify` di data home Anubis,
  tanpa sudo; install atomic, private mode, hash-checked, dan memelihara notice MIT.
- [x] Uji installer melalui HTTP fixture, verifikasi hash, deteksi file tamper;
  jalankan install/list/verify CLI terhadap SecLists upstream yang dipatok.
- [ ] Tambah manifest curated untuk kategori lain (content discovery, XSS, SQLi)
  hanya setelah payload dan safe-use profile ditinjau.
- [ ] Implementasikan explicit endpoint/parameter selection, deterministic
  candidate ordering, per-list hash snapshot, bounded request budget/rate dan
  coverage accounting. Wordlist saat ini belum dipakai oleh scanner.
- [ ] Pertahankan provenance: manifest memuat pin commit upstream, path, SHA-256,
  lisensi, attribution, kategori dan ukuran; tidak clone seluruh repo.
- [ ] Tambahkan test update gagal/tamper yang memastikan file valid sebelumnya
  tidak rusak, serta cancellation dan HTTP error.
- [ ] Integrasikan verifier deterministic per jenis input sebelum mengaktifkan
  list-driven traffic; semua match tetap potential sampai evidence cukup.
- [ ] Awali path traversal hanya pada endpoint/parameter yang operator tentukan
  dan canary fixture. Jangan otomatis mencoba daftar terhadap semua parameter.
- [ ] Username/password brute force, password spraying, web shell, evasion,
  destructive dan DoS list tidak masuk profil scan otomatis.

Acceptance: dua run dengan manifest/hash yang sama menghasilkan kandidat dengan
urutan sama; list corrupt/unpinned ditolak; budget berhenti sesuai limit; seluruh
candidate dan skipped count tercatat; positive/patched LFI fixture tidak bocor
isi canary dan tidak menghasilkan temuan pada kontrol negatif.



## 3. Latihan lab per modul — matriks dibuat, sebagian modul masih gap

- [x] Matriks aplikasi/modul, session, method, kontrol positif, kontrol patched,
  expected/observed, scan ID, evidence path dan alasan gap:
  [lab-coverage-matrix.md](lab-coverage-matrix.md).
- [x] Curriculum dijalankan untuk tujuh aplikasi: Juice Shop, VulnerableApp, DVWA
  low/impossible, VulnNodeApp, bWAPP, WebGoat dan WebWolf. Seed WebGoat/WebWolf
  tercapai dengan fixture account; semua hasil dan coverage gap dicatat di matriks.
- [~] Pilih modul berikutnya berdasarkan gap matriks: bWAPP SQLi/XSS module (page
  budget), VulnerableApp (method profile JSON/POST), dan Juice Shop write endpoints.
  Ketiganya butuh perubahan engine, bukan sekadar menambah budget.
- [x] Untuk bug engine yang ditemukan, buat reproducer lokal sebelum memperbaiki:
  (a) header injection lewat interpolasi, (b) probe SQL kehilangan token preflight,
  (c) form GET yang butuh nilai tombol submit. Ketiganya punya uji regresi.
- [x] Pertahankan source-map sebagai observation dan XSS reflection sebagai
  potential.
- [~] Catat tool/version/template snapshot, request spend dan limit. Sesi ini hanya
  memakai engine bawaan (`--builtin-only`), jadi snapshot toolchain identik dengan
  baseline; `requests_by_stage` tercatat per scan.

## 4. OAST: buktikan collector sebelum verifier

- [ ] Gunakan provider yang dipilih operator; jelaskan data yang dikirim.
- [ ] Buktikan callback terkontrol benar-benar diterima (bukan hanya proses client
  berjalan). Uji provider unavailable, timeout, cancellation, duplicate.
- [ ] Rancang korelasi callback → scan/request dengan nonce unik dan expiry.
- [ ] Pisahkan event collector dari verdict.

Tidak dikerjakan pada sesi 2026-11-01: belum ada provider yang dipilih operator, dan
mengarang satu akan melanggar batas privasi target.

## 5. Browser XSS tetap opsional

- [x] Verifikasi browser tetap manual; refleksi tetap `potential`
  (bWAPP 4 kandidat, DVWA 1 kandidat pada sesi ini).
- [ ] Jika browser ditambahkan, buktikan semua traffic (subresource + redirect)
  lewat boundary scope/session/budget; periksa source/config Dalfox.
- [ ] Tambahkan positive execution control, escaped/negative control, cancellation
  dan containment test sebelum menaikkan verdict.

## 6. Portabilitas dan recovery lanjutan

- [ ] Uji clean install di environment Linux terisolasi, user non-root.
- [ ] Ukur waktu, CPU/RAM/disk dan request spend pada baseline tetap.
- [x] Tes isolasi cache, redacted frontier, origin/port fairness dan quota tool tetap
  lolos (`python3 scripts/test-checkpoint-resume.py`, suite race).
- [ ] Desain fingerprint stage-artifact untuk resume tool stage.

## 7. Sebelum menyerahkan kembali

- [x] `make build check` hijau; benchmark berlabel 63/63.
- [x] Ulangi lab yang terdampak (enam service + DVWA impossible) dan catat request
  budget serta leak check (harness memeriksa nilai cookie tidak muncul di output
  CLI maupun artefak).
- [x] Perbarui README (bagian detektor), `progress.md`, `hermes.md`,
  `lab-coverage-matrix.md`, `labs.md`, `architecture.md`, `checkpoints.md`, dan
  checklist ini.
- [x] `git diff --check` bersih; tidak ada artefak ignored yang di-force-add.
- [x] Buat commit checkpoint lokal. Tidak push/publish.

Kontrak tetap: Anubis membantu pentester. Akuisisi session, reproduksi akhir,
penilaian impact, screenshot serta laporan/submission tetap milik operator.
