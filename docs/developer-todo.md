# TODO developer berikutnya

Terakhir diperbarui: 2026-11-01. Baseline implementasi: commit `05d7dec`.
Status: experimental alpha. Checklist ini pekerjaan berikutnya, bukan daftar
fitur yang semuanya sudah selesai. Kerjakan berurutan; catat hasil dan hambatan
di [progress.md](progress.md).

## 1. Ambil alih dan pastikan baseline

- [ ] Baca [handoff](handoff.md), [progress](progress.md), lalu
  [kontrak fitur terbaru](provenance-workflow-resume.md). Gunakan
  [architecture](architecture.md) untuk mencari kode. `hermes.md` dan review lama
  adalah riwayat; jangan menganggap semua kekurangan di sana masih berlaku.
- [ ] Periksa `git status --short` dan `git log -5 --oneline`. Pertahankan perubahan
  operator/dev lain. Buat branch kerja bila diperlukan; jangan reset working tree.
- [ ] Pastikan Go 1.24+, C compiler dan Python 3 tersedia. Ikuti opsi cache lokal
  di handoff jika cache Go tidak bisa ditulis. Jangan memasang dependency global
  atau memakai sudo untuk scan/toolchain Anubis.
- [ ] Periksa Docker yang sudah berjalan dengan perintah di bawah. Enam aplikasi
  ditambah WebWolf berarti tujuh service, bukan tujuh corpus independen.
- [ ] Jika pindah mesin, pindahkan evidence/database yang diperlukan secara privat.
  Git tidak membawa `anubis-data/`, session, image/volume atau source lab ignored.
  Sebelum membuka database lama dengan binary baru, simpan backup konsisten
  dengan scanner berhenti atau gunakan fasilitas backup SQLite. Schema saat ini 3;
  binary yang hanya mendukung schema 2 menolak database tersebut.
- [ ] Jalankan baseline berikut dan catat hasilnya sebelum mengubah engine.

```sh
git status --short
git log -5 --oneline
make build check
./bin/anubis --home ./anubis-data lab benchmark
python3 scripts/test-checkpoint-resume.py
docker compose -f lab/docker/compose.yaml ps -a
./bin/anubis --home ./anubis-data/managed-lab doctor --json
```

Baseline yang diharapkan: build/vet/race tests lolos, corpus 48/48, verified
TP/FP/FN/TN = 11/0/0/23, reflection = 5/0/0/4, coverage = 2/0/0/3, dan uji
kill/restart lolos. Jika berbeda, investigasi sebelum menambah fitur. Angka itu
hanya berlaku untuk corpus ini. `doctor` menunjukkan kondisi tool di data home
tersebut; tool hilang di mesin baru bukan kegagalan detector.

Jangan reset volume, `down -v`, prune image atau menghentikan service host lain.
Port lab sudah dialokasikan pada loopback 38101–38107. WebGoat bisa berstatus
unhealthy akibat healthcheck image; periksa HTTP/session sebelum mengubah container.

## 2. Prioritas pertama: perluas kontrol workflow dan form

- [ ] Tambahkan fixture positif/negatif untuk extractor `json:dotted.path`:
  string/number, field hilang, tipe salah, JSON invalid dan nilai terlalu besar.
- [ ] Tambahkan kontrol encoding query/header/form serta input HTML yang ambigu,
  disabled atau hilang. Periksa error tidak membocorkan nilai runtime.
- [ ] Uji POST berurutan pada fixture lokal: assertion gagal menghentikan langkah
  berikutnya, transport failure tidak menyebabkan auto-retry POST, scope/origin
  tetap diperiksa setelah interpolasi.
- [ ] Tambahkan kasus redaksi untuk nonce/body/header yang diekstrak. Periksa CLI,
  SQLite, JSON/Markdown dan audit subprocess, bukan hanya stdout.
- [ ] Tentukan kebutuhan JSON/multipart body bersama use case yang jelas sebelum
  menambah format baru. Saat ini interpolasi body hanya URL-encoded.

Selesai jika fixture positif/negatif lolos, tidak ada secret canary tersimpan,
dan workflow failure tidak dilaporkan sebagai keberhasilan assessment. HTTP 200
atau dua langkah yang lolos belum membuktikan CSRF/login bypass.

Kode awal: `internal/scan/workflow.go`, `request.go`, `headers.go`,
`workflow_test.go`, dan `internal/cli/scan.go`.

## 3. Latihan lab per modul, bukan sekadar service reachable

- [ ] Buat matriks di docs: aplikasi/modul, session diperlukan, method,
  positive control, patched/negative control, expected/observed, scan ID,
  evidence path dan alasan gap.
- [ ] Jalankan curriculum yang ada terlebih dahulu bila akses lab tersedia.
  Script memperoleh session fixture di luar engine; ini bukan fitur auto-login.

```sh
python3 scripts/train-seven.py
ANUBIS_TRAIN_ONLY=dvwa ANUBIS_DVWA_SECURITY=impossible python3 scripts/train-seven.py
```

- [ ] Pilih modul berikutnya berdasarkan gap matriks: discovery, method,
  access/session, token, budget, tool atau detector. Jangan menyebut semua hasil
  kosong sebagai FN. Jangan mengklaim semua pelajaran aplikasi sudah tercakup.
- [ ] Untuk bug engine yang ditemukan, buat reproducer lokal kecil dan kontrol
  negatif sebelum memperbaiki detector; kemudian jalankan ulang modul terkait.
- [ ] Pertahankan source-map sebagai observation dan XSS reflection sebagai
  potential. Hubungan evidence lintas tool tidak otomatis membuktikan exploit.
- [ ] Catat tool/version/template snapshot, request spend dan limit. Tool exit 0
  dengan budget habis tetap partial. Ukur dengan budget yang eksplisit.

Selesai per modul jika hasil bisa direproduksi dan expected/observed serta gap
tercatat. Tidak ada target "semua bug harus ditemukan" atau klaim akurasi dunia
nyata dari corpus sintetis. Simpan session/evidence di lokasi ignored.

## 4. OAST: buktikan collector sebelum verifier

- [ ] Gunakan provider yang dipilih operator. Laptop tidak perlu inbound port:
  client mendaftarkan payload dan polling outbound. Jelaskan data apa yang akan
  dikirim ke provider dan pilih fixture lokal untuk pengujian callback.
- [ ] Buktikan callback terkontrol benar-benar diterima, bukan hanya proses client
  berhasil berjalan. Uji provider unavailable, timeout, cancellation dan duplicate.
- [ ] Rancang korelasi callback ke scan/request dengan nonce unik dan expiry;
  callback asing/terlambat tidak boleh mengonfirmasi request lain.
- [ ] Pisahkan event collector dari verdict. Belum boleh mengklaim verified SSRF
  hanya karena tersedia payload domain atau event tanpa korelasi request.

Selesai jika callback valid dan kontrol negatif/expired teruji, redaksi/private
artifact terjaga, dan kesimpulan sesuai konteks request. Gunakan CLI help serta
bagian OAST README untuk opsi listener yang sudah ada.

## 5. Browser XSS tetap opsional

- [ ] Pertahankan verifikasi browser manual sampai ada kebutuhan fixture yang
  tidak bisa dipenuhi verifier HTTP/Dalfox.
- [ ] Jika browser ditambahkan, buktikan semua traffic termasuk subresource dan
  redirect melalui boundary scope/session/budget. Periksa source/config Dalfox;
  proxy CLI saja tidak membuktikan chromedp memakai proxy yang sama.
- [ ] Tambahkan positive execution control, escaped/negative control,
  cancellation dan containment test sebelum menaikkan verdict.

Selesai jika eksekusi dan containment terbukti. Bila belum, biarkan potential
dan tulis operator follow-up; jangan menambah browser sebagai dependency wajib.

## 6. Portabilitas dan recovery lanjutan

- [ ] Uji clean install di environment Linux terisolasi dengan user non-root,
  tanpa mengubah tools global. Periksa Go build/libc, private Python venv,
  dependency install/update/rollback, checksum dan error yang membantu debugging.
- [ ] Ukur waktu, CPU/RAM/disk dan request spend pada baseline tetap; dokumentasikan
  versi host/tool. Instalasi berhasil pada host sekarang belum cukup untuk release.
- [ ] Pertahankan tes isolasi cache, redacted frontier, origin/port fairness dan
  quota tool saat mengubah scheduling/recovery.
- [ ] Jika perlu resume tool stage, desain fingerprint method/URL/body/session/
  tool/template terlebih dahulu tanpa menyimpan raw secret. Resume sekarang hanya
  pending GET ke scan baru; tidak merge temuan lama atau replay POST/workflow/tool.

Selesai jika hasil fresh-host tercatat dan batas kompatibilitas jelas. Full stage
resume adalah pekerjaan terpisah, bukan syarat menyebut GET recovery berfungsi.

## 7. Sebelum menyerahkan kembali

- [ ] Jalankan checks yang relevan. Untuk perubahan engine/persistence:
  `make build check`, labelled benchmark dan fixture/regresi yang terkait.
- [ ] Ulangi hanya lab/modul yang terdampak; rekam hasil, request budget dan leak
  checks. Jangan menyamakan evidence lama dengan pengujian source terbaru.
- [ ] Perbarui README bila flag berubah, `progress.md`, dokumen fitur terkait,
  checklist ini dan `checkpoints.md`. Cantumkan yang selesai, yang belum diuji,
  hambatan dan TODO pertama untuk dev selanjutnya.
- [ ] Periksa `git diff --check`, staged diff dan daftar file. Jangan force-add
  ignored session, private program, database, toolchain atau runtime artifact.
- [ ] Buat commit checkpoint lokal yang menjelaskan perubahan. Catat commit dan
  evidence path; jangan push/publish tanpa instruksi operator.

Kontrak tetap: Anubis membantu pentester. Akuisisi session, reproduksi akhir,
penilaian impact, screenshot serta laporan/submission tetap milik operator.
