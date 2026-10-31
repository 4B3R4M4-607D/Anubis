# Hermes development log

Laporan progres sesi pengembangan engine Anubis. Dokumen lain tetap berbahasa
Inggris dan sinkron dengan perilaku produk: [handoff](handoff.md),
[progress](progress.md), [architecture](architecture.md),
[checkpoints](checkpoints.md), [labs](labs.md). Dokumen ini mencatat **apa yang
diubah, bukti yang diukur, dan apa yang belum dibuktikan**.

Sesi: 2026-10-31 (WIB). Mulai dari baseline commit `2745e45` + perubahan
setengah jadi (`internal/scan/access.go`, login/DB-error gate).

## Ringkasan

| Item | Sebelum | Sesudah |
| --- | --- | --- |
| Kasus corpus berlabel | 28 | **48** |
| Benchmark | 28/28 lulus | **48/48 lulus** |
| Detektor terverifikasi (matriks) | TP=7 FP=0 FN=0 TN=12 | **TP=12 FP=0 FN=0 TN=22** |
| Sinyal refleksi HTML | 5/0/0/4 | 5/0/0/4 (tidak berubah) |
| Gate coverage/access | belum ada | **TP=2 FP=0 FN=0 TN=3** |
| Akuntansi budget per stage | tidak ada | `requests_by_stage` crawl/verify/tool |
| Probe disclosure terverifikasi | 1 (`.git/HEAD`) | **5** (`.git/HEAD`, `.git/config`, `.env`, `.DS_Store`, source map) |
| Detektor kredensial JS | tidak ada | 5 aturan, evidence ter-mask |

`make build`, `go vet ./...`, `go test -race ./...`, `lab benchmark` semuanya
hijau pada akhir sesi. Semua angka di atas hanya berlaku untuk corpus sintetis
ini, bukan akurasi scanner secara umum.

## 1. Menyelesaikan gate access/coverage yang setengah jadi

Pekerjaan yang diwariskan (deteksi form login pada respons HTTP 200 dan body
error database) dilengkapi dan dikunci dengan uji:

- `internal/scan/access.go` — `hasLoginForm` (POST + tepat satu password +
  field identitas + bukan intent registrasi) dan `databaseErrorPage` (prefix
  `connection failed:` + signature kegagalan koneksi konkret).
- `internal/scan/access_test.go` — 14 kontrol form (GET, tanpa `method`,
  registrasi, dua password, password `disabled`, identitas hidden, dsb.), 10
  varian body DB error, plus dua uji end-to-end: halaman login 200 tidak boleh
  menghasilkan finding dan harus mencatat gap `access`; body DB error tidak
  boleh menghasilkan finding dan harus mencatat gap `availability`.
- 5 kasus corpus baru (`access-login-200`, `access-login-get`,
  `access-registration-200`, `availability-db-error`,
  `availability-db-timeout`) mengunci perilaku positif **dan** kontrol negatif.

Keputusan: form login adalah **bukti coverage**, bukan kerentanan, dan tidak
membuktikan sesi kedaluwarsa. Ini menutup prioritas #1 di `progress.md`.

## 2. Harness training/labelling dinaikkan kelasnya

`internal/lab/corpus.go` sekarang menyimpan ekspektasi per kasus, bukan hanya
hitungan:

- `ExpectFindings` (status + potongan judul + `EvidenceNotContains`),
  `ExpectIssues` (stage + potongan alasan), `ForbidIssueStages`,
  `ForbidFindings`, `ForbidInResult` (canary yang tidak boleh muncul di hasil).
- `Case.Check` mengembalikan **daftar kegagalan yang bisa dibaca**, dan
  `anubis lab benchmark` mencetak `[fail] <id> (<kategori>): <alasan>` ke stderr.
- Matriks baru `Coverage` (TP/FP/FN/TN) memisahkan "aplikasi tidak tersedia /
  sesi tidak terbukti" dari detektor kerentanan.
- `TestLabelledCorpus` menolak corpus tanpa kontrol negatif (TN wajib > 0).

Ini yang membuat setiap perubahan detektor berikutnya punya kunci regresi, dan
membuat false negative (mis. "scan bersih" padahal aplikasi error) terlihat
sebagai kegagalan kasus.

## 3. Budget request berkelas + reservasi verifikasi

Masalah yang tercatat di `progress.md`: external discovery bisa menghabiskan
seluruh budget sebelum verifier bawaan berjalan.

- `internal/scan/http.go`: stage `crawl`, `verify`, `tool`; `reservedBudget`
  (0 di bawah 16 request, lalu `max/4` dibatasi 4..50); error dipisah
  `errReservedBudget` vs `errBudgetExhausted`.
- Traffic `crawl`/`tool` tidak boleh memakai ekor reserve; traffic `verify`
  boleh memakai seluruh budget. Crawl berhenti lebih awal, bukan menabrak
  total budget, dan mencatat satu gap `budget` (bukan spam per URL).
- `RequestsByStage` disimpan di `model.Result` (`requests_by_stage`) dan
  dicetak di laporan: `Requests by stage: crawl=2 verify=4`. `verify=0`
  berarti pemeriksaan bawaan tidak pernah berjalan — sinyal jujur, bukan hasil
  bersih.
- Verifikasi parameter, redirect, probe disclosure, dan source map memakai
  kelas `verify`; gateway tool memakai kelas `tool`.
- Uji: `TestReservedBudget`, `TestVerificationReserveIsElastic`,
  `TestCrawlStopsBeforeVerifierBudget` (total request tetap ≤ budget, gap
  tercatat, `verify` tidak nol, jumlah stage = total request).

## 4. Probe disclosure terverifikasi (file & source map)

`internal/scan/exposure.go` menggantikan probe `.git/HEAD` tunggal dengan tabel:

| Probe | Signature | Severity |
| --- | --- | --- |
| `/.git/HEAD` | regex HEAD + panjang ≤ 256 | medium |
| `/.git/config` | `[core]` + `repositoryformatversion` | medium |
| `/.env` | ≥2 baris `KEY=value`, tanpa `<`/`>` | high |
| `/.DS_Store` | magic biner `\0\0\0\1Bud1` | low |
| `<script>.js.map` | JSON `mappings` + `sources`/`file` | low + jumlah source |

Disiplin bukti sama seperti verifier lama: signature cocok **dan** kontrol
soft-404 (path acak) mengembalikan isi berbeda **dan** respons ulang identik.
Isi file tidak pernah dikutip ke evidence (file bisa berisi kredensial); untuk
source map hanya jumlah entri `sources` yang dilaporkan, plus saran menilai
apakah itu kode aplikasi atau library vendored.

## 5. Detektor kredensial di JavaScript (observasi)

`internal/scan/secrets.go`: AWS key id, Google API credential, Stripe live
credential, Slack token, blok private key. Status **observation**, bukan
verified — keberadaan pola tidak membuktikan validitas/izin.

- Evidence hanya menampilkan 4 karakter awal + jumlah karakter (`AKIA********
  (20 chars)`); nilai penuh tidak pernah masuk hasil.
- Kasus corpus memakai canary (`ForbidInResult`): `js-secret-aws-key`,
  `js-secret-private-key` gagal bila nilai bocor ke evidence/PoC/URL/issue.
- Kontrol negatif `js-secret-clean` (prefix `sk_test_`, `AKIA` pendek).

Temuan teknis penting: scrubber generik (`internal/redact`) menulis ulang teks
finding yang berpola `secret: value` / `access key id` menjadi `[REDACTED]`.
Judul dan catatan detektor kini dirancang agar tidak memicu scrubber; ada uji
khusus (`TestSecretObservationIsMaskedAndScrubSafe`) yang gagal bila judul
berubah jadi `[REDACTED]`.

## 6. Gap yang ditemukan lewat scan lab nyata — lalu diperbaiki

Validasi lawan Docker lab (bukan hanya fixture) menemukan tiga cacat nyata:

1. **Probe hanya jalan di depth 0.** DVWA `38102` mengembalikan 302 dari `/`
   ke `/login.php`, sehingga semua probe disclosure terlewat
   (`verify=0`). Sekarang probe berjalan sekali per origin pada halaman HTML
   pertama (kasus `env-after-redirect` mengunci ini).
2. **Entrypoint salah tampak seperti target bersih.** VulnerableApp discan di
   `/` → HTTP 404, hasil kosong tanpa penjelasan. Sekarang seed non-2xx
   mencatat gap `coverage` ("verify the entrypoint and path before trusting an
   empty result").
3. **Target berpath (`/VulnerableApp/`) melewati semua probe** karena path
   scope menolak `/.git/HEAD`. Sekarang probe mengarah ke direktori yang
   melayani halaman (`.git`, `.env` di bawah `/VulnerableApp/`), kontrol
   soft-404 dibuat di direktori yang sama agar tetap dalam scope, dan bila
   root origin di luar path scope, hal itu dicatat sebagai gap (bukan
   didiamkan).

Selain itu severity source map diturunkan ke `low` setelah melihat kasus nyata
(AdminLTE/Bootstrap: 76 KB dan 312 KB map library vendored, bukan kode aplikasi).

## Bukti terukur

### Benchmark

```
Cases: 48 passed / 0 failed
Verified detectors: TP=12 FP=0 FN=0 TN=22
HTML-reflection signals: TP=5 FP=0 FN=0 TN=4
Coverage/access gates: TP=2 FP=0 FN=0 TN=3
```

Artefak: `anubis-data/artifacts/lab-benchmark-20261031T152255.415335941.json`.

Komposisi 48 kasus: Git HEAD 10, redirect 9, refleksi HTML 9, coverage/access 5,
file-exposure 12, secret JS 3.

### Scan lab (builtin-only, bounded)

| Aplikasi | Scan ID | Requests (crawl/verify) | Hasil |
| --- | --- | --- | --- |
| DVWA `38102` | `44c45b94728e6d8536b287aa` | 2/4 | gap `access` form login, 0 finding |
| Juice Shop `38101` | `f501002f2d47d966cba3b67b` | 10/13 | 11 surface (6 eligible), observasi sink JS |
| bWAPP `38106` | `7dc1fb9e7ca51902dc4b11f4` | 3/4 | 302 `/`→`/portal.php`→`login.php`, gap `access` |
| VulnNodeApp `38107` | `b6ba4f2af6ad9118765601e9` | 5/11 | **2 verified** source map (low) |
| VulnerableApp `38103/VulnerableApp/` | `8acdc2718a6e01a13c1779b1` | 5/5 | probe dalam scope, gap root-path dicatat |

Verifikasi manual TP source map VulnNodeApp:

```
/adminlte.min.js.map                 200 76213B  (JSON: mappings,sources,sourcesContent)
/bootstrap.bundle.min.js.map         200 311949B
/anubis-missing-control-test         404 883B
/.env                                404 883B   (identik kontrol → tidak dilaporkan)
/.git/config                         404 883B
```

### Batasan yang dinyatakan, bukan disembunyikan

- Refleksi HTML tetap **kandidat**, bukan XSS terverifikasi; belum ada eksekusi
  browser.
- Kredensial JS tetap observasi; validitas dan izin tidak diuji.
- Source map `low` karena bisa berupa library vendored; nilai nyata harus
  ditinjau manusia.
- Sesi terautentikasi (DVWA `admin`) tidak diuji pada sesi ini karena header
  sesi adalah milik operator dan tidak boleh disimpan di repo.
- Semua metrik corpus sintetis; FN dunia nyata belum terukur.

## Berkas yang berubah

Baru: `internal/scan/access.go`, `access_test.go`, `budget_test.go`,
`exposure.go`, `secrets.go`, `secrets_test.go`, `docs/hermes.md`.

Diubah: `internal/scan/scan.go` (gate, stage, seed gap, probe per origin),
`http.go` (kelas budget), `gateway.go` (`tool` + `StageStats`),
`discovery.go` (`LoginForm`), `internal/model/model.go` (`RequestsByStage`),
`internal/report/report.go` (baris stage), `internal/lab/corpus.go` (harness +
17 kasus baru), `internal/lab/lab_test.go`, `internal/cli/scan.go` (matriks
coverage + alasan gagal), `README.md`, `docs/{progress,labs,architecture,checkpoints,handoff}.md`.

## Reproduksi cepat

```sh
export GOPATH=/tmp/anubis-go GOMODCACHE=/home/aberama/go/pkg/mod GOCACHE=/tmp/anubis-go-cache
make build && make test && make check
./bin/anubis --home ./anubis-data lab benchmark
./bin/anubis --home ./anubis-data scan --builtin-only --allow-private \
  --threads 4 --rate 20 --max-pages 25 --depth 2 --max-requests 150 \
  http://127.0.0.1:38103/VulnerableApp/
```

## Langkah berikutnya (belum dikerjakan)

1. Verifikasi XSS di browser (context + eksekusi) sebelum label verified.
2. POST/PUT/DELETE terbatas dengan konfirmasi operator; sekarang GET-only.
3. Laporan per-stage untuk tool gateway (Nuclei/Dalfox) di CLI, bukan hanya JSON.
4. Semgrep live install + korelasi taint JS lintas berkas.
5. OAST/SSRF dan verifier SQLi berbasis kontrol.
6. Resume scan sejati (queue/checkpoint), bukan hanya partial persistence.
7. Perluas corpus: `.env` dengan kutip/komentar, source map `file`-only, probe
   `/.git/objects`? (hindari noise) dan WebGoat/VulnerableApp SPA discovery.
