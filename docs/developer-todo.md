# TODO developer berikutnya

## Live operations visibility and storage audit — 2026-11-04

- [x] Add schema-v4 scan progress records separate from result checkpoints.
- [x] Let `anubis serve` render running scans before their first result exists;
  refresh scan list and details while running.
- [x] Add CLI stage/tool announcements and five-second progress heartbeat with
  counters; redact query secrets before logging/persisting crawl URLs.
- [x] Audit hard-link behavior and identify real duplicate tool installations
  across separate data homes; leave all user files untouched.
- [x] Run focused Go tests and full `make verify` (build, vet/race, 69-case corpus,
  toolchain inventory, release, checkpoint/resume, DOM SAST and OAST gates).
- [ ] Exercise a short localhost lab scan and confirm live UI + CLI transitions.
- [ ] Consider an operator-invoked `anubis storage` inventory/prune workflow;
  pruning must be explicit, preserve reports and active scan snapshots, and show
  estimated freed space before deletion.
- Current storage measurements and progress behavior are in [progress](progress.md).

## Shared toolchain architecture — 2026-11-04

- [x] Resolve managed tools/templates through one per-user shared tool home,
  independent of `ANUBIS_HOME`; allow an absolute `ANUBIS_TOOL_HOME` override.
- [x] Remove per-scan executable hard-link snapshots. Pin direct immutable
  version paths and verify binary/package hashes; store provenance in results.
- [x] Preserve engagement isolation for databases, logs, artifacts and wordlists.
- [x] Document old custom-home tool directories as unused and retained; never
  migrate/delete user files implicitly.
- [x] After operator authorization, remove the three unused per-home tool stores
  and 818 legacy artifact `toolchain/` snapshots; retain every report and all
  other artifact files. Doctor confirms all 11 shared tools remain available.

## Audit review follow-up — 2026-11-02

- [x] Fix SQLi default-unlimited budget short-circuit and add end-to-end regression.
- [x] Cover confirmed auth/JWT/bearer/credential redaction gaps; preserve masked
  secret finding labels and update paired corpus expectations.
- [x] Hoist Git config signature regex compilation.
- [ ] Add source line/column and stable fingerprint for secret observations; decide
  whether operator-only local reveal is needed without persisting raw key material.
- [ ] Expand paired SQLi positives/patched controls in unlimited and capped modes.
- [ ] Add bounded fuzz tests for URL, HTML, JSON, and redaction parsers.
- [ ] Add operator-facing scan-stage explanations.
- See [audit response](anubis-review-response.md) for accepted/deferred review items.

## Unlimited-by-default behavior — 2026-11-02

- [x] Default total request count to unlimited; `--max-requests` is opt-in.
- [x] Default scan duration, crawler page count, and crawler link depth to unlimited.
- [x] Apply the configured/unlimited depth and scan context to Katana; remove its
  implicit 30-second and 1,000-endpoint stopping points.
- [x] Make explicit crawler page-cap exhaustion visible as partial coverage.
- [x] Print effective request, duration, page, and depth limits in the scan banner.
- [x] Verify unlimited traversal and explicit page/depth limits; `make verify` passes.

## Discovery and subprocess cap audit — 2026-11-02

- [x] Remove Subfinder's arbitrary 1,000 URL-seed cutoff; deduplicate results.
- [x] Make scan-time tool and SAST subprocess runtime follow scan context.
- [x] Run focused tests and full `make verify`; all readiness gates passed.

## Request budget behavior — 2026-11-02

- [x] Make request count unlimited by default.
- [x] Keep `--max-requests N` as the only request-count cap, applied globally.
- [x] Remove the separate `--tool-max-requests` option and update operator docs.
- [x] Show the effective request-cap state in CLI and report summaries.
- [x] Run `make verify`; all readiness gates passed.

Terakhir diperbarui: 2026-11-02 (sesi lanjutan). Readiness saat ini: supervised
beta/greybox berizin dengan operator mengawasi, bukan unattended atau verified-XSS.
`make verify` adalah gate host sebelum setiap handoff. Jalur OAST kini lengkap dan
terpisah: `oast serve` (kolektor loopback berbatas), injeksi `oast_probe` pada
request-file dengan nonce unik + expiry, dan `oast correlate` sebagai verdict
stage yang hanya menghasilkan `potential`. Bukti end-to-end memakai fixture
loopback (`scripts/train-oast-ssrf.py`), bukan provider publik. Fixture
classic-script `with` (positive/negative, fallback gagal, cancellation, module
syntax campuran) menutup §5A-1; evaluasi parser bundle minified menutup §5A-2
dengan Semgrep tetap `partial` dan DOM SAST sebagai sinyal independen. Lesson API
JSON positif/patched (VulnerableApp LEVEL_2 vs LEVEL_3) dijalankan dengan SQLi
`verified` dan nol pada kontrol. `make check`, build, benchmark 69/69 lulus.
Browser XSS (§5) tetap opsional dan belum dikerjakan. Assessment private program tetap
ditahan: snapshot lokal 2025 berisi 9 baris scope, tetapi belum dibandingkan dengan
policy live. Sesi terbaru dicatat di
[hermes.md](hermes.md).

## Scanner orchestration follow-up (2026-11-02; budget behavior superseded above)

The latest budget correction removes all default request-count caps. Tools share
the guarded fetcher. Only explicit `--max-requests N` activates a total request
cap and verifier reserve. Scope, rate, duration and crawler bounds still apply.

- [x] Add opt-in SecLists `web-content-common` hidden-path discovery via
  `--content-discovery`; candidate count is capped globally, soft-404 controls are
  required, and it overlaps the main crawl through the same guarded fetcher.
- [x] Run independent WPScan and crawl/path discovery concurrently. After crawl,
  run Nuclei, Dalfox and eligible SQLmap work concurrently with separate gateway
  listeners and a shared request ledger without fixed per-tool quotas.
- [x] Add `--sqlmap-auto`: after crawl, select at most one deterministic,
  in-scope GET URL and a single non-sensitive query key; no POST body inference.
- [x] Default WPScan to its own detection mode, one thread, bounded throttle and
  `vp,dbe,u,vt`; custom flags remain a manual terminal workflow.
- [x] Document deduplication risks: exact request identity for fetch suppression,
  separate lossy analysis grouping, monotonic state and strict finite work caps.
- [x] Complete `make verify`, including vet/race, 69-case corpus, release,
  checkpoint/resume, DOM SAST and OAST fixtures. Local Juice Shop E2E exercised
  `--sqlmap-auto`; evidence is in [progress](progress.md).
- [x] Record current architecture and boundaries in [handoff](handoff.md) and
  [checkpoints](checkpoints.md).
- [ ] Next: measure content discovery on the other six lab apps, including soft-404
  controls and request count; document both hits and misses in the coverage matrix.
- [ ] Optional future enhancement: add technology-aware Nuclei tags as an extra
  narrowed pass; never replace the default full managed HTTP corpus with it.

### WPScan integration (2026-11-02)

- [x] Tambahkan WPScan sebagai dependency opsional hanya saat `--wpscan` dipilih;
  installer gem user-local dan database updater tidak memakai sudo.
- [x] Tambahkan `--wpscan-apikey` dan `WPSCAN_API_TOKEN`; token runtime saja,
  disunting dari hasil. Tanpa token, identifikasi pasif; dengan token, advisories
  plugin/theme diaktifkan.
- [x] Batasi pemilihan ke lima origin konkret dari scope eksplisit, satu thread,
  WPScan's default detection mode, gateway target, timeout/retries serta shared cap.
- [x] Parse JSON terstruktur jadi `observation` / `potential`; jangan promote
  WPScan advisory ke verified. Fixture lokal: WPScan 4.2.0, 5 target requests,
  4 observations, tanpa API token atau request ke target publik.
- [x] Dokumentasikan egress disclosure API, kuota, lisensi upstream, dan belum
  adanya dukungan session `-H`/cookie pada adapter.
- [ ] Latih pada WordPress lab nyata/patched pair bila ada, dengan API key test
  yang operator sengaja sediakan; tanpa API key hanya identifikasi dan parser
  advisory diuji menggunakan fixture JSON.
- [ ] Riset forwarding auth ke WPScan secara aman: tentukan origin/header boundary,
  redaksi, cookie lifecycle, gateway enforcement, dan tests sebelum implementasi.
- [ ] Ukur request coverage dan precision/recall pada WordPress fixture; jangan
  menyamakan version/advisory match dengan exploitability.
Status: supervised beta bersyarat; kerjakan berurutan dan catat hasil di
[progress.md](progress.md).

Gate sebelum assessment eksternal: scope private program belum live-verified. Snapshot
private main page menunjukkan 9 entri, tetapi bertanggal 2025-10-01; daftar current
harus dicocokkan operator terhadap program live. Batch preflight offline tersedia:
`scope check --targets-file ... --oos-file ... --check-file ... --require-all`.
Prosedur: [scope-validation.md](scope-validation.md). Jangan mulai scan target
eksternal sebelum operator mencatat konfirmasi scope/rules/rate.

Legenda: `[x]` selesai dan diverifikasi (sesi 2026-11-01 dan 2026-11-02), `[~]`
sebagian, `[ ]` belum.

## 1. Ambil alih dan pastikan baseline

- [x] Baca [handoff](handoff.md), [progress](progress.md), lalu
  [kontrak fitur terbaru](provenance-workflow-resume.md). `hermes.md` dan review lama
  adalah riwayat.
- [x] Periksa `git status --short` dan `git log -5 --oneline`. Working tree bersih
  saat pengambilalihan; sesi sebelumnya sudah tersimpan sebagai checkpoint.
- [x] Pastikan Go 1.24+, C compiler dan Python 3 tersedia (Go 1.26.5, gcc 15.3.0,
  Python 3.14.6). Cache lokal dipakai via `GOMODCACHE`/`GOCACHE`; tanpa sudo.
- [x] Periksa Docker: 7 service + edge up, WebGoat `unhealthy` karena healthcheck
  image (login tetap berfungsi).
- [x] Baseline dijalankan dan cocok dengan harapan (corpus 48/48, verified
  11/0/0/23, reflection 5/0/0/4, coverage 2/0/0/3, kill/restart lolos).
- [ ] Pindah mesin: evidence/database harus dipindah privat; schema 4 tidak dibaca
  binary schema 2. (Tidak berlaku untuk sesi ini.)
- [x] Tambah pemeriksaan batch URL offline untuk persiapan pilot: `scope check`
  menerima `--check-file` dan `--require-all`, mencetak satu JSON verdict per URL,
  gagal jika ada satu kandidat di luar scope/OOS. Tests membuktikan ia tidak membuat
  koneksi jaringan. Ini memeriksa policy lokal, bukan keabsahan authorization.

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
- [x] JSON scalar request probing, parsing JSON response reflection, PoC JSON
  content type/body, dan workflow JSON interpolation diterapkan. Nested object dan
  array scalar leaves sekarang dienumerasi dengan RFC 6901 pointer secara deterministik;
  maksimal 16 leaf/8 level, preserving sibling shape and numeric precision, sensitive
  fields/null skipped, cap produces coverage gap. Unit/engine tests cover nested
  reflection, arrays, escaped key paths, bounds and sensitive-field exclusion.
  Static token/credential-like sibling values join runtime redaction. Tests once
  caught a token leak in generated curl; after the fix the nested-input positive
  still passes and the fixture token is absent. Full race suite/build and seven-app
  replay `20261101T213225` pass. Multipart remains unsupported; no known app lab
  currently supplies a safe, nested-JSON vulnerable/patched pair.

## 2A. Wordlist manager SecLists — LFI DAN CONTENT DISCOVERY AKTIF; PERLUASAN TODO

Design decision: SecLists is the maintained upstream for suitable payload/wordlist
corpora. Add only pinned, reviewed, low-impact classes with a clear check, bounded
selection, and lab positive/patched controls. SecLists credential brute-force and
password-spray lists are explicitly out of scope; their presence upstream does not
make those checks part of Anubis.

- [x] Manifest curated awal: `lfi-path-test`, pin commit upstream,
  `Fuzzing/LFI/LFI-LFISuite-pathtotest.txt`, SHA-256, size, kategori, purpose,
  lisensi dan attribution.
- [x] Tambahkan `wordlists list/install/update/verify` di data home Anubis,
  tanpa sudo; install atomic, private mode, hash-checked, dan memelihara notice MIT.
- [x] Uji installer melalui HTTP fixture, verifikasi hash, deteksi file tamper;
  jalankan install/list/verify CLI terhadap SecLists upstream yang dipatok.
- [x] Request-file dapat memilih endpoint+parameter eksplisit, list ID, substring
  filter, marker, dan limit 1..25. Kandidat urut manifest, dedup, filter payload
  encoding/evasion, first match diulang lalu berhenti. Scope/rate/request budget
  existing tetap membatasi traffic.
- [x] Catat hash list, input/dedup/filter/selected/tried/untried/limited/matches
  dan stop reason di result JSON, Markdown summary, serta CLI.
- [x] Curriculum VulnNodeApp memakai SecLists dengan filter `etc/passwd`, batas
  12 kandidat, marker lab `root:x:0:0`; scan positif dan provenance tercatat.
- [x] Tambah manifest pinned `web-content-common` dari
  `Discovery/Web-Content/common.txt` pada commit `00f80ec9…`; SHA-256 diverifikasi,
  4.752 entry, ukuran 38.536 byte dan lisensi MIT ikut disimpan.
- [x] Content discovery eksplisit GET-only, queryless directory, substring filter,
  max 1..25; rejects traversal/URL syntax; dua kontrol not-found identik diperlukan,
  hasil hanya endpoint observasi. Juice Shop `/ftp` positif dan SPA soft-404
  `/AdminTools` negatif (scan `73996d00b0883008ea019c95` / `9ab0cc19a99a009b7893c510`).
- [x] Jalankan lesson eksplisit pada tujuh app; status, allowance, stable/unstable
  not-found kontrol, dan scan ID ada di matriks serta summary run
  `20261101T044355-content-discovery`. Semua hanya memilih 3 dari 15 kandidat
  filter `Admin`; hasil no-difference bukan bukti tidak ada path lain. Satu run
  VulnerableApp yang sebelumnya membedakan 3 halaman 404 kini mengabaikan status
  404 dan fail-closed pada timestamp/control dinamis.
- [x] Pin SecLists `Discovery/Web-Content/burp-parameter-names.txt` pada commit
  `00f80ec9…`, SHA-256 `91f7e457…`, 6.453 baris, ukuran 54.157 byte, MIT.
- [x] Tambahkan parameter discovery eksplisit untuk GET: exact-name atau substring
  filter, maksimum 25, optional stable control query and safe candidate value,
  baseline dan kandidat diulang, nama sensitif/aksi disaring; hanya parameter
  terpilih diteruskan ke built-in GET checks.
- [x] Uji positive/patched engine fixture, exact-name selector dan validasi request;
  Juice Shop `/rest/products/search?q=` menghasilkan satu parameter observation
  dan built-in SQLi verified dengan kontrol/repeat. Run `5fda199390284a099a755298`.
- [x] Pertahankan query kontrol GET yang operator berikan dan batasi verifier ke
  parameter terpilih. Nilai kandidat aman yang eksplisit tersedia bagi tipe numerik
  agar respons marker invalid tidak menjadi baseline error. Regression test
  membuktikan query kontrol tetap utuh dan parameter lain tidak ikut diprobing.
- [x] Jalankan curriculum bounded pada tujuh app. Juice Shop endpoint khusus `q`
  memberi positive; enam root lainnya memilih tiga kandidat `Search` dan tidak
  menunjukkan perbedaan. Run awal root-only juga tidak menemukan parameter.
  Ini bukan hasil clean: selain prefix Juice Shop, sampel sangat sempit. Summary:
  `20261101T050919-parameter-discovery` (replay after semantic-filter audit); lesson ini dijalankan setelah safety
  filter sensitif diperketat. Juice Shop menemukan `q` dan mengirimnya ke verifier;
  enam aplikasi lain hanya menguji tiga nama `Search` di root.
- [~] Endpoint-specific authenticated lessons: DVWA `id` (control `Submit=Submit`,
  `candidate_value=1`), bWAPP `title`, dan VulnNodeApp `id` (`default=English`,
  `candidate_value=1`) masing-masing menghasilkan parameter observation dan SQLi
  verified pada 2 rps, 1 thread. Summary `20261101T050855-auth-parameter-discovery` (latest replay; verified positives reconfirmed).
  Juice Shop `q` sudah menjadi positive sebelumnya. WebGoat SQLi kini punya paired
  positive/patched control, tetapi parameter-name discovery di lab tetap root-only.
  WebWolf local callback receiver sudah lulus nonce control; target-triggered OAST
  sudah punya integration test terpisah di `scripts/train-oast-ssrf.py` (bukti loopback,
  bukan provider publik). VulnerableApp masih perlu endpoint-specific positive/patched
  controls untuk kelas bug lain.
- [x] Tambahkan endpoint-specific VulnerableApp SQLi pair melalui parameter-name
  discovery `id`: LEVEL_2 menghasilkan H2 syntax-error positif yang diverifikasi
  deterministik; UnionBasedSQLInjection LEVEL_3 adalah PreparedStatement control.
  Run `0ac3b19ed3994945d273a911`, 17 request, pinned name-list hash tercatat.
- [~] WebWolf endpoint-specific control tetap fokus ke receiver `/WebWolf/landing/{nonce}`:
  positive nonce diterima dan unsubmitted nonce tidak muncul di authenticated inbox
  (`20261101T184250-webwolf-callback`). Ini belum menguji target-triggered SSRF atau
  Anubis OAST. Jangan lakukan parameter fuzzing pada receiver karena setiap GET
  membuat event inbox. Authenticated JWT encode/decode POST transport juga passed
  (`scripts/train-webwolf-jwt-post.py`, scan `a5b09d38e1fcc33f53441288`); ini akses/
  method coverage, bukan vulnerability verdict. Anubis OAST integration dibuktikan
  oleh fixture loopback berbeda; public-provider routing masih belum tervalidasi. Tidak ada
  safe query endpoint yang ditemukan untuk parameter-name fuzzing.
- [x] Lesson parameter-name pada endpoint GET DVWA dengan kontrol low/impossible:
  exact `name`, satu kandidat pinned, token segar untuk impossible. Kedua level
  menemukan input; low mengantre satu potential XSS dan impossible nol. Ini bukan
  temuan XSS terverifikasi.
- [x] Lanjutkan parameter-name lessons hanya pada lab/endpoint yang memiliki query
  GET aman dengan known positive/patched controls; jangan mengirim fuzz ke callback
  receivers atau menyimpulkan tidak ada parameter dari root/prefix terbatas.
  Dijalankan ulang pada pasangan VulnerableApp `id` (LEVEL_2 positif, LEVEL_3
  prepared control) dengan list terpin dan batas 1 kandidat; scan
  `c321c5a082b19cb40724516e`. Catatan baru: bWAPP `sqli_1.php` pada
  `security_level=high` **bukan** kontrol negatif SQLi yang valid (low dan high
  sama-sama memberi halaman kosong untuk nilai berkutip), jadi tidak dipakai.
- [x] Audit semantic-name blocklist terhadap seluruh 6.453 entry SecLists. Tokenizer
  mengenali camelCase/acronym/underscore/hyphen dan compound berisiko tetap fail-closed;
  tests menutup `csrfToken`, `user_id`, `apiKey`, `deleteUser`, `profileFile`, serta
  positive `profile`, `authorName`, `monkey`. Dari pinned list, 9 nama yang tertolak
  hanya karena collision substring kini diterima, tanpa kandidat lama yang diterima
  berubah menjadi ditolak. Audit ini mengukur filter nama saja, bukan keamanan request
  setiap parameter; unknown compound masih disaring konservatif.
- [x] Tambah SecLists `Fuzzing/special-chars.txt` sebagai corpus parameter-value
  low-impact; pin commit/path/hash/lisensi. Request-file membatasi fuzzing ke satu
  karakter printable pada satu parameter GET eksplisit, maksimum 25. Perbedaan
  stabil hanya menjadi lead dan mengantre built-in SQLi verifier.
- [x] Uji positive dan patched engine fixture serta validasi method, sensitive
  parameter, wordlist, query scalar, selector dan batas. Juice Shop local `q`
  dengan kandidat `<` menghasilkan lead stabil dan SQLi verified via kontrol
  deterministik; apostrophe run no-lead dicatat sebagai coverage, bukan clean bill.
  Curriculum tujuh lab lulus, scan Juice Shop mencatat list SHA-256 dan 1/1/1
  selected/tried/matches. Summary `20261101T053614-curriculum`.
- [x] Tambahkan jalur `parameter_fuzzing.verifier=dalfox`: sebagai pengganti
  built-in SQLi verifier, hanya lead HTML stabil yang diteruskan. Dalfox v3
  menerima selector parameter yang tepat supaya query kontrol lain (`lastname`,
  tombol submit, dsb.) tidak ikut diperiksa.
  Cookie sesi tetap melewati gateway; output tetap `potential` tanpa browser.
  bWAPP low authenticated lab menghasilkan satu kandidat Dalfox pada `firstname`
  (5 tool requests); constant dan HTML-escaped patched fixtures menghasilkan tidak
  ada lead. Escaped fixture menemukan signature false lead raw `<` dan memverifikasi
  perbaikannya.
  Harness: `python3 scripts/train-parameter-dalfox.py`.
- [x] Paired lead-only XSS reflection lesson pada DVWA authenticated low/impossible:
  low memantulkan `<` dan menghasilkan satu stable lead; impossible memakai token
  segar per request, meng-encode output, dan menghasilkan nol lead. Scan
  `cbe8099b572180dc930b4ea9` / `92f6eeaf66dd3c6d095f8da2`; harness
  `python3 scripts/train-parameter-dvwa-xss.py`. Ini mengukur fuzzer/reflection
  signal, bukan automatic XSS verdict; verifier `none` sengaja dipakai untuk pair
  ini. bWAPP high tetap bukan patched control.
- [x] Tambah pasangan app-level authenticated POST XSS di VulnNodeApp: `/reflected-xss`
  menghasilkan satu potential reflection lead, sedangkan `/xss-exercise` sanitizer
  control menghasilkan nol; scan `a61c80965874f96314b31852` (46 request, 1 rps).
  Harness `scripts/train-vulnnode-xss-pair.py` juga menguji secara langsung markup
  yang diterima kedua endpoint dan memastikan cookie tak muncul di output/artifact.
  Latihan ini menemukan dan memperbaiki metadata bug: form POST yang eksplisit
  diizinkan serta benar-benar dijadwalkan kini dicatat eligible. Regression test
  menutup perilaku itu. Surface bukan klaim bahwa semua field telah diuji.
- [x] Setelah perubahan, `make check` (vet + race suite), `make build`, benchmark
  67/67, dan tujuh app curriculum lulus seed-reach gate; summary
  `20261101T151951-curriculum`. Semua scan parsial dan bukan hasil clean.
- [x] Dalfox token-aware: kandidat dengan `token_source_url` mendaftarkan exact
  same-origin route + selected parameter ke gateway. Tiap matching Dalfox GET
  mengambil token baru lewat Anubis fetcher; preflight dan target menghabiskan tool
  serta global budget. Gagal refresh atau request ke route terikat tanpa parameter
  terpilih tepat sekali membatalkan subprocess sebelum request upstream. Gateway
  tests memeriksa fresh value berbeda, parameter preservation, budget, redaction
  dan validasi route. DVWA harness
  `scripts/train-token-dalfox.py` menghasilkan stable lead dan Dalfox traffic
  (`a30b972191405fb26bb3c0e7`, 9 tool requests, satu potential). Catatan batas:
  endpoint XSS security=low dalam integration scan tidak mewajibkan token; properti
  refresh di situ dibuktikan lewat gateway unit test, bukan klaim proteksi app.
- [x] Setelah gateway token-aware: `make check`, build, benchmark 67/67 dan
  curriculum tujuh app lulus seed-reach gate, summary
  `20261101T153450-curriculum`. Semua scan parsial; hasil bukan klaim clean.
- [x] Implementasikan corpus SecLists berdasarkan kelas bug, bukan sebagai satu
  daftar payload global. XSS memakai satu polyglot alert-only pinned dan lead raw
  HTML stabil hanya diteruskan ke Dalfox; paired DVWA low/impossible menghasilkan
  satu lead/potential pada low dan nol pada patched. Hash, ID, GET scalar, Dalfox,
  dan limit satu dikunci di selector/validator. Harness:
  `python3 scripts/train-seclists-xss.py`; scan IDs
  `268ed4af87f0a379d83000fd` / `06aa9684126eada5d5cf4b4f`. SQLi generic payload
  lists tetap tidak direplay; sqlmap menentukan probes terkontrol. Detail:
  [arsitektur](architecture.md#wordlist-and-payload-provenance).
- [x] Setelah perubahan: focused tests, `make check` (vet + full race), build,
  benchmark 67/67 dan seven-app curriculum lulus seed-reach; summary
  `20261101T184345-curriculum`. Semua scan tetap partial, bukan clean results.
- [x] Wordlist jobs di-schedule round-robin: satu kandidat per entry per putaran;
  regression test membuktikan urutan A1,B1,A2,B2.
- [x] Pertahankan provenance: manifest memuat pin commit upstream, path, SHA-256,
  lisensi, attribution, kategori dan ukuran; tidak clone seluruh repo.
- [x] Manager tests membuktikan HTTP 503, context cancellation dan hash mismatch
  tidak mengganti list valid; tamper terdeteksi oleh verify.
- [x] Tambahkan kontrol patched negatif path traversal serta scan-level budget
  exhaustion test untuk accounting `untried`/budget stop.
- [x] Scan cancellation test memastikan kandidat yang tidak terkirim dihitung
  sebagai untried dan membedakan stop cancellation dari request-budget exhaustion.
- [x] Report summary regression memverifikasi hitungan tampil tanpa marker/payload.
- [x] Tidak ada manifest/list/job otomatis untuk username/password brute force,
  password spraying, web shell, evasion, destructive atau DoS. Candidate path
  discovery menolak traversal/encoding dan action-like path seperti logout/delete.
- [x] Tegaskan SecLists sebagai upstream corpus per kelas bug dengan manifest
  allowlist, dan bedakan fuzzing LFI dari credential brute force yang tidak
  masuk roadmap. Lihat [arsitektur](architecture.md#wordlist-and-payload-provenance).

Acceptance: dua run dengan manifest/hash yang sama menghasilkan kandidat dengan
urutan sama; list corrupt/unpinned ditolak; budget berhenti sesuai limit; seluruh
candidate dan skipped count tercatat; positive/patched LFI fixture tidak bocor
isi canary dan tidak menghasilkan temuan pada kontrol negatif.



## 3. Latihan lab per modul — matriks dibuat, sebagian modul masih gap

- [x] Dotenv retrieval kini info observation, bukan `verified/high`, sampai operator
  memeriksa sensitivitas dan validitas nilai. Positive dan redirect-entry tetap
  mereproduksi file, sementara patched/HTML/soft-404 controls tidak memberi dotenv
  observation. Secret canary tidak bocor. `make build check`, corpus 63/63, dan
  curriculum tujuh app lulus; summary `20261101T052309-curriculum`.
- [x] `.DS_Store` probe menolak magic-only blob; kini memeriksa header, batas
  allocator, block table, entri `DSDB`, dan master block sebelum observasi exposure.
  Fixture positif terstruktur dan kontrol malformed diuji; validasi `make build check`,
  corpus 67/67, serta tujuh lab lulus. Bukan parser penuh record Finder.

- [x] Matriks aplikasi/modul, session, method, kontrol positif, kontrol patched,
  expected/observed, scan ID, evidence path dan alasan gap:
  [lab-coverage-matrix.md](lab-coverage-matrix.md).
- [x] Curriculum dijalankan untuk tujuh aplikasi: Juice Shop, VulnerableApp, DVWA
  low/impossible, VulnNodeApp, bWAPP, WebGoat dan WebWolf. Seed WebGoat/WebWolf
  tercapai dengan fixture account; semua hasil dan coverage gap dicatat di matriks.
- [x] Tambahkan dan jalankan integrated managed-tool replay tujuh lab dengan
  Katana/Nuclei/Dalfox/Semgrep/DOM SAST, 1 thread, 1 rps, max 90 request/app, tanpa
  update tool/template; cookie CLI/artifact leak checks lulus. Semua tujuh run berada
  di bawah cap dan tetap `partial`. VulnNodeApp mengulang known verified SQLi `id`;
  Dalfox hanya berjalan pada query targets dan terhenti sesuai sub-budget di DVWA/
  bWAPP. Juice Shop Semgrep parser gap dan DVWA DOM parser gap waktu itu tetap. Summary
  `20261101T231854-tools-seven`, rincian di [matriks](lab-coverage-matrix.md).
  Nuclei fallback template SHA-256 kini tercatat pada ketujuh tool-run.
  Replay ulang `20261101T232913-tools-seven` mengonfirmasi cap dan leak checks; DOM
  SAST DVWA juga partial karena parser gagal; hasil itu historis dan sudah
  diselesaikan untuk grammar `with` pada replay 2026-11-02. Scan IDs ada di matriks.
- [x] WebGoat SQL Injection lesson 2 `/WebGoat/SqlInjection/attack2`: fixture
  login lalu explicit POST read-only `SELECT` menguji differential truthy/falsy.
  Anubis mencatat satu potential Boolean SQLi pada lesson rentan serta 0 SQLi pada
  kontrol PreparedStatement `/WebGoat/SqlInjectionMitigations/attack10a`; 22 request
  (1 crawl + 21 verify), curl PoC tersedia, cookie leak checks lulus. Summary
  `20261101T051614-webgoat-sqli`; scan `433c4c0b082f871132e9c269`. Positive tetap
  potential, bukan verified. Pair kontrol positif/negatif selesai untuk SQLi response-based. Harness: `python3 scripts/train-webgoat-sqli.py`.
- [~] API/method lesson VulnerableApp: Authentication LEVEL_8 POST eksplisit
  melalui request-file mendapat HTTP 200 JSON; GET 405 yang expected tidak lagi
  membuat coverage gate seed jika POST eksplisit berhasil. LEVEL_9 secure control
  diuji dengan dua username dan generic error yang sama; tidak ada temuan. Ini
  validasi request/method, bukan validasi detector username-enumeration.
- [x] Pisahkan refleksi JSON API dari refleksi HTML: echo marker pada respons
  JSON kini `observation` informasional, bukan `potential`; respons HTML tetap
  menghasilkan lead `potential`. Pasangan synthetic positif/no-echo lulus dengan
  API matrix 1/0/0/1 dan canary `apiKey` tidak bocor. Summary
  `anubis-data/training/api-json-echo-20261101.json`. Belum ada pasangan app-level
  JSON API di tujuh Docker lab; automatic API-input discovery tetap tidak aktif.
- [x] bWAPP SQLi GET/Search positif dan security-level-high negatif, serta SQLi
  POST/Search positif dan high negatif, dijalankan dengan session fixture. Action
  POST hanya berjalan setelah `--post-form` eksplisit; hasil dan controls ada di
  matriks lab.
- [x] Temuan dari SQLmap yang terus mencoba setelah budget ditolak direproduksi:
  gateway sekarang membatalkan konteks subprocess pada penolakan budget; satu
  regression test memastikan proses tool berhenti.
- [~] bWAPP XSS GET dan POST sudah punya low/high targeted controls; POST low kini
  menghasilkan 2 kandidat unik (bukan 4 duplikat), high 0, tetapi eksekusi browser
  tetap manual dan crawl penuh masih dibatasi page budget.
- [~] VulnNodeApp `/blind-sqli` menerima JSON POST eksplisit; parser dan bounded
  SQLi JSON replay bekerja, tetapi lab response tidak menghasilkan DB-error atau
  differential yang lolos threshold. Blind/time-based SQLi belum ada.
- [~] Juice Shop `/rest/user/login` menerima explicit JSON POST; dummy invalid
  credentials mendapat 401 dan Anubis berhenti dengan access gap tanpa memodifikasi
  body. Ini menguji guard saja; authenticated API/write route belum diuji.
- [x] WebGoat SQLi paired positive/PreparedStatement negative control (lesson IDs di
  atas).
- [x] Tambahkan lesson endpoint-specific VulnerableApp (bukti di §2A).
- [x] WebWolf authenticated JWT API POST read-only transport lesson: harmless local
  encode, valid decode dan malformed decode controls; Anubis reached `/jwt/decode`
  with imported session and 200 response. Cookie/JWT dummy secrets absent from
  output/artifacts. No finding expected or claimed.
- [~] WebWolf app-specific SSRF lesson remains open: host-generated receiver check
  (`scripts/test-webwolf-callback.py`) is not proof that WebWolf triggers outbound
  requests. Anubis OAST collect/inject/correlate is implemented and has a separate
  loopback SSRF fixture, but this app lesson and public-provider routing remain
  unvalidated. Jangan kirim callback berulang yang hanya menambah inbox noise.
- [x] Tambah index katalog OpenAPI 3/Swagger 2 yang dibatasi: same-origin only,
  250 paths/1.000 methods, concrete scoped GET tanpa path parameter saja yang
  masuk crawler; metode lain dan path berparameter menjadi ineligible surfaces.
  Synthetic positive/negative engine tests lulus; tujuh lab tidak menyediakan
  dokumen katalog yang dikenali, jadi app-level positive masih terbuka. Opt-in
  `--api-catalog` mencari empat path katalog umum per origin dengan GET. Sweep
  `20261101T235947-api-catalog-seven` berada di 6–25 request per app, semua partial,
  tanpa catalog hit atau eligible write method; tetap coverage gap, bukan clean API.
- [x] Ekstrak nested JSON `href/url/uri/endpoint/link` sebagai navigasi saja;
  query-bearing, cross-origin, protocol-relative, arbitrary text dan action path
  difilter. Cap 12 level/100 unique; coverage issue mencatat filter/limit. Synthetic
  engine control positif/negatif lulus; app-level positive masih terbuka.
- [x] Lanjutkan API lessons hanya dengan request reversible dan session fixture;
  jangan mengirim method/body yang belum memiliki kontrol lab jelas.
  Lesson API JSON nyata dijalankan pada pasangan VulnerableApp
  (`ErrorBasedSQLInjectionVulnerability/LEVEL_2` vs
  `UnionBasedSQLInjectionVulnerability/LEVEL_3`): satu SQLi `verified` pada
  positif, nol pada kontrol, content-type `application/json` tercatat, echo JSON
  tidak pernah dipromosikan (scan `c321c5a082b19cb40724516e`). Refleksi halaman
  error HTML pada endpoint rentan tetap `potential` karena Anubis mengirim
  `Accept` browser-like; ini bukan XSS terverifikasi.
- [x] Untuk bug engine yang ditemukan, buat reproducer lokal sebelum memperbaiki:
  (a) header injection lewat interpolasi, (b) probe SQL kehilangan token preflight,
  (c) form GET yang butuh nilai tombol submit. Ketiganya punya uji regresi.
- [x] Managed Dalfox v3 install melalui checksum sidecar, version probe dan flag
  adapter v3 telah diverifikasi. JSONL `meta` + finding records diparse; emitted
  payload URL tetap scoped dan PoC curl dibangun dari URL itu, status tetap potential.
- [x] Sediakan `--dalfox-target` untuk verifikasi eksplisit tanpa ketergantungan
  pada kandidat built-in; target harus memiliki query dan lolos scope. bWAPP low
  menghasilkan Dalfox candidates. Historical high-level run tanpa temuan bukan
  kontrol negatif yang valid; endpoint tetap memantulkan marker mentah pada level high.
- [x] Nuclei exact-template `git-config` diuji end-to-end melalui CLI di fixture
  loopback `gitconfig-exposed` / `gitconfig-patched-404`: positive mengeluarkan satu
  Nuclei potential, patched 404 tidak mengeluarkan finding; masing-masing satu
  request. Result mengikat versi/hash binary, hash template, requests/allowance,
  durasi dan jumlah findings pada satu tool run. Ini fixture pair terkontrol, bukan
  bukti akurasi luas pada production app.
- [x] Semgrep managed adapter diuji pada fixture JS positif/patched: source
  `location.hash -> innerHTML` menghasilkan satu potential, `DOMPurify.sanitize`
  tidak. Timeout rule dinaikkan dari default 5 ke 10 detik; regression argument
  test lulus. Batas per file kini 4 MiB, di bawah budget JavaScript global
  16 MiB; adapter v3 mencegah reuse hasil dengan batas lama. Scan Juice Shop
  `d429416696d79c34271bdce7` memilih `main.js` 1.24 MB sebagai input Semgrep,
  tetapi parser tetap mengembalikan syntax error sehingga stage partial. Ini
  memperbaiki skip batas ukuran, bukan gap parsing atau cakupan SAST-nya. Diagnosis
  langsung Semgrep 1.183.0 memberi `Syntax error` code 3 dan nol result; `--no-strict`
  maupun `--experimental` tidak memperbaikinya. Evaluasi ESLint 10.14.0 + plugin
  Mozilla `no-unsanitized` 4.1.5 berhasil parse dan memberi 7 sink warnings pada
  Juice Shop; positive `innerHTML` fixture 1 warning dan patched `textContent` 0.
  Karena ini tidak membuktikan taint, integrasi harus menghasilkan `potential`,
  mempertahankan coverage Semgrep `partial`, dan dikalibrasi pada tujuh app sebelum
  aktif. Jangan tandai stage clean saat parser Semgrep gagal. Semgrep 1.183.0 juga
  gagal parse fixture JavaScript `static {}` (termasuk `--experimental`); formatter
  membuat bundle parse sebagian saja. Error bertag kini dilaporkan sebagai
  `PartialParsing` beserta jumlah skipped token ranges dan line/column yang
  dipetakan ke aset asli (maksimum tiga lokasi ditampilkan). Espree 9.4.1 tersedia
  di host ini dan menerima static block, tapi itu parser saja tanpa taint verifier;
  belum dijadikan dependency Anubis. Juice Shop tujuh-app sweep (`summary.json` di
  run `20261101T204813-semgrep-seven`) memilih 9 asset, menganalisis 8, melewati
  `main.js` 1,242,633 byte dan melaporkan satu timeout parser. Setelah cap dinaikkan,
  `main.js` masuk analisis tetapi syntax error tetap membuat stage partial; tidak ada
  finding dari replay ini. Coverage error mengubah stage status menjadi `partial` dan
  tidak dapat di-resume. Large bundle Semgrep taint analysis masih gap, bukan hasil
  negatif.
- [x] Tambahkan managed parser-based DOM sink stage sebagai fallback independen:
  pinned ESLint 10.14.0 + `eslint-plugin-no-unsanitized` 4.1.5, npm lock/integrity
  dan config hash dipin, Node user-local, npm scripts dinonaktifkan, tanpa sudo.
  Stage terpisah dan fingerprint mengikat tool/config/input; output sink pattern
  hanya `potential`, tidak mengklaim taint atau eksekusi. No-JS menjadi `skipped`,
  parse/size failures menjadi `partial`; source dan pesan raw linter tidak masuk
  artifact. Fixture vulnerable/patched passed; tujuh lab dilatih dengan fixture
  auth cookies serta CLI/artifact leak checks. Replay 2026-11-02 menambahkan narrow
  classic-script retry untuk DVWA `dvwaPage.js`; semua tujuh DOM SAST stages kini
  complete, lihat matriks dan [technical handoff](dom-sast.md). Belum ada browser execution.
- [x] Triage manual line locations dari 27 sink leads pada tujuh lab terhadap JS
  loopback: 10 berada di path/file konvensional vendor; beberapa lokasi Juice Shop
  merupakan helper/template yang memakai sanitizer; enam VulnerableApp sink merujuk
  challenge data dari API atau template fetch. Tidak ada finding yang disuppress;
  tinjauan ini bukan taint proof atau pengukuran FP rate. Lihat matriks.
- [x] Tambahkan SAST dari `sourcesContent` source map hanya setelah map lolos
  signature + same-directory soft-404 control + repeated response. Ekstraksi hanya
  inline `.js/.mjs/.cjs/.jsx`, tanpa fetch terhadap path yang tertulis di map;
  maksimum 100 source/4 MiB per map dan tetap di dalam global JavaScript cap 16 MiB.
  Source path tidak masuk ke input identity mentah, source code tidak masuk artifact
  atau tool-audit output, dan fingerprint cache memakai identity hash dengan adapter
  v2 (untuk source-map input). VulnNodeApp source map vendor dianalisis 11 input tanpa finding. Harness
  `python3 scripts/train-sourcemap-semgrep.py` menghasilkan satu potential untuk
  source-map XSS fixture dan nol pada patched `DOMPurify.sanitize` control; source
  text leak check lulus. Ini menambah cakupan source-map inline, bukan menyelesaikan
  Juice Shop bundle 1.24 MB.
- [x] Dalfox v3 menggunakan GET dan parameter dari URL eksplisit, melewati discovery
  agar tidak mencoba POST ke form hasil crawl. bWAPP low menghasilkan 4 Dalfox
  potential dengan 30 request tool dan 0 POST denial; run tetap partial karena
  jatah tool berhenti di 30 request. Hasil: `aad3535874869361955571e1`.
- [x] Buat kontrol patched XSS yang benar-benar ter-escape untuk Dalfox. Fixture
  loopback `7877891317a5e54c17e1032c` mengembalikan nilai HTML-escaped; Dalfox
  mengirim 30 request tool dan tidak menghasilkan finding. Jangan menganggap bWAPP
  `security_level=high` sebagai kontrol negatif: endpoint `/xss_get.php` tetap
  memantulkan marker mentah setelah sesi disetel high.
- [x] Batas tool default satu pertiga `--max-requests`; cancellation menampilkan
  request terpakai, cap efektif dan alasan gateway. `--tool-max-requests N` kini
  memungkinkan cap absolut per scan; cap tetap dijaga di gateway, dibagi fair antar
  phase, dan dijepit agar tidak melewati budget global/verifier reserve. Hasil
  merekam cap efektif. Unit/gateway tests lulus; curriculum tujuh lab
  `20261101T202044-curriculum` 7/7 seed, 688 request; benchmark 67/67.
- [x] Pertahankan source-map sebagai observation dan XSS reflection sebagai
  potential.
- [x] Catat tool/version/template snapshot, request spend dan limit. `toolchain`,
  `requests_by_stage`, `requests_by_tool`, cap global/per-phase, serta `tool_runs`
  kini mengikat status, versi/hash binary, hash template, request/allowance, durasi,
  dan jumlah findings. Per-scan managed tool selection menghilangkan tools yang
  tidak dipakai. CLI Nuclei positive/patched fixture pair diverged as expected.

## 4. OAST: implementasi loopback selesai; provider publik masih bersyarat

- [x] Local WebWolf receiver `/WebWolf/landing/{nonce}` menerima callback kontrol dari
  host dan nonce unik muncul di authenticated `/WebWolf/requests`; nonce kontrol yang
  tidak dikirim tidak muncul. Harness: `python3 scripts/test-webwolf-callback.py`. Ini
  hanya menguji receiver lokal, bukan callback dari target atau integrasi Anubis.
- [x] `oast listen` menulis summary event terstruktur, deduplicated dan dibatasi;
  raw event stream dibuang setelah proses, summary mode 0600, status timeout/cancel
  dibedakan. Event `full-id` kini dicocokkan exact dengan payload yang dibuat sesi
  tersebut dan summary menyimpan payload index 1-based, jumlah generated/matched,
  serta batas file/baris untuk sesi Interactsh itu sendiri. Ini terpisah dari
  korelasi Anubis scan/request, yang sekarang ditangani oleh `oast_probe`, `oast
  serve`, dan `oast correlate`.
- [~] Gunakan provider yang dipilih operator; jelaskan data yang dikirim. Lokal:
  kolektor loopback `oast serve` (default) hanya menyimpan method, path prefix,
  nama query key, peer dan waktu; nilai/header/body dibuang dan bind non-loopback
  ditolak. Eksternal: `oast listen` untuk Interactsh tetap tersedia dan hanya
  polling keluar. Pemilihan provider publik tetap keputusan operator; routing
  publik belum diuji di host ini.
- [x] Buktikan callback terkontrol benar-benar diterima (bukan hanya proses client
  berjalan). Uji provider unavailable, timeout, cancellation, duplicate.
  `scripts/train-oast-ssrf.py`: kolektor Anubis menerima hit nyata dari fixture
  SSRF-like dan scan mencatat `matched_tokens=1`; kontrol non-fetching nol temuan.
  Unit test menutup file hit tidak ada, timeout, cancellation, duplikat, kap
  per-token, dan unknown/expired.
- [x] Rancang korelasi callback → scan/request dengan nonce unik dan expiry.
  Diimplementasikan: token 128-bit terikat `scan_id`+`request_id`+method+parameter,
  TTL default 600 s (maks 3600), registry privat 0600, dan `Correlate` yang
  mengagregasi duplikat serta menolak token kedaluwarsa.
- [x] Pisahkan event collector dari verdict. `oast serve` hanya mengumpulkan,
  `oast correlate` (dan stage CLI setelah scan) memutuskan, dan tidak ada jalur
  yang menaikkan callback menjadi `verified`. Harness loopback positif/patched:
  `scripts/train-oast-ssrf.py`; `make verify` mengulangnya.

Belum dikerjakan: validasi callback lintas-jaringan dengan provider publik yang
dipilih operator. Ini dibutuhkan untuk blind OAST pada target yang tidak bisa
mencapai collector lokal; tidak memblokir supervised scan biasa tanpa OAST.

## 5. Browser XSS tetap opsional

- [x] Verifikasi browser tetap manual; refleksi tetap `potential`
  (bWAPP 4 kandidat, DVWA 1 kandidat pada sesi ini).
- [ ] Jika browser ditambahkan, buktikan semua traffic (subresource + redirect)
  lewat boundary scope/session/budget; periksa source/config Dalfox.
- [ ] Tambahkan positive execution control, escaped/negative control, cancellation
  dan containment test sebelum menaikkan verdict.

## 5A. DOM SAST parser coverage

- [x] Tambahkan config classic-script terpisah dengan lock/hash/version identity;
  fallback hanya untuk diagnostic `'with' in strict mode`, rerun hanya file itu,
  dan pertahankan partial pada error lain/fallback gagal.
- [x] Adapter tests membuktikan fallback sukses menghasilkan hasil parser, audit
  kedua invocation tetap sanitized, diagnostic/source tidak bocor, serta script dan
  module config digests tervalidasi.
- [x] Ulangi authenticated DOM SAST curriculum tujuh lab. Semua stage complete;
  DVWA `dvwaPage.js` kini selesai, total sink lead sama dengan baseline dan tetap
  `potential`. Summary `20261102T001026-dom-sast-seven`.
- [x] Tambah fixture scanner positive/negative dengan classic-script `with` dan
  unsafe DOM sink untuk membuktikan aturan tetap bekerja setelah fallback; tambah
  test fallback error/cancellation serta module-only syntax mixed dengan `with`.
  Empat adapter test baru + aset `legacy-sink.js`/`legacy-safe.js` pada harness
  nyata; scan `9a067f3b320530f7fd47e73a` menyelesaikan 4 input dengan satu
  `potential` pada masing-masing file tidak aman dan nol pada kedua kontrol.
- [x] Evaluasi parser support untuk modern minified bundle yang masih gagal di
  Semgrep/ESLint tanpa memaksa `sourceType` guessing. Pertahankan coverage partial
  untuk diagnosis yang belum tertangani; jangan mengubah sink leads menjadi verified XSS.
  Hasil: Semgrep 1.183.0 gagal parse `main.js` Juice Shop 1.242.633 byte (code 3,
  tanpa span, nol result; `--timeout 180` tidak menolong), sementara ESLint DOM
  SAST mem-parse aset yang sama dan memberi 7 sink `potential`
  (scan `1c4b98c9f4ee486493695a53`). Fixture minified sintetis menghasilkan
  `PartialParsing` berposisi pada Semgrep dan parse bersih pada ESLint. Coverage
  Semgrep tetap `partial`; tidak ada promosi verdict.

## 6. Portabilitas dan recovery lanjutan

- [~] Fresh data home pada host Linux, user UID 1000, `tools install all` selesai
  tanpa menjalankan sudo; latest clean-home replay
  `anubis-data/training/fresh-install-20261101.json`
  memasang dan mendeteksi 10/10 tool, dengan semua 10.817 entri dimiliki UID 1000
  dan data home mode `0700` (~791 MB). Snapshot historis mendeteksi 9/9 tool dan
  default data home mendeteksi 10/10 termasuk DOM SAST. `managed-lab` hanya memiliki
  7/10;
  Subfinder/dnsx/httpx belum dipasang di sana dan tidak dibutuhkan untuk lab scan saat
  ini. Dalfox v3.2.4 serta legacy v2 import kini sama-sama dideteksi tanpa probe
  jaringan. `templates update` menghasilkan snapshot 14.126 file dengan hash
  terkunci, dan scan Nuclei fixture lokal berhasil. Ini belum membuktikan
  portabilitas OS/host yang terisolasi; install memerlukan koneksi ke release/tool
  registries, tetapi semua file managed tetap user-local. First normal scan dari
  empty home juga diuji: 5 dependency sesuai plan + 14.126 template terpasang otomatis,
  scan loopback 20/30 request dan tool reserve terjaga; summary
  `anubis-data/training/first-run-auto-update-20261101.json`.
- [x] Ukur wall/CPU/peak RSS/process I/O, request spend per stage, dan ukuran data
  home per service pada fixed seven-lab baseline. Summary
  `20261101T192111-curriculum`; measurements are Anubis process only, not Docker
  target containers or host-wide utilization. See the resource table in the lab
  matrix. Not a capacity guarantee.
- [~] Semgrep Juice Shop pada scan `d429416696d79c34271bdce7` memilih `main.js`
  1.24 MB untuk analisis setelah batas per-file naik ke 4 MiB; parser 1.183.0
  mengembalikan syntax error dan stage partial, jadi parser/large-bundle SAST tetap
  gap. Corpus valid 67/67; tujuh-app builtin-only curriculum terbaru mencapai 7/7
  seed (`20261101T214115-curriculum`). Semgrep lintas tujuh aplikasi sebelumnya
  mencakup 16 input dengan 15 analyzed; replay terbaru
  `20261101T204301-curriculum` tetap lolos seluruh seed; spot check memastikan
  `/main.js.map` adalah SPA soft-404 dan bundle tidak menyebut `sourceMappingURL`.
  Ini menolak source map sebagai solusi untuk bundle Juice Shop, bukan menyelesaikan
  gap parser.
- [x] Tes isolasi cache, redacted frontier, origin/port fairness dan quota tool tetap
  lolos (`python3 scripts/test-checkpoint-resume.py`, suite race).
- [x] Desain fingerprint stage-artifact untuk resume tool stage. Kontrak schema,
  input hash, authenticated/stateful exclusion, reuse eligibility dan acceptance
  tests: [tool-stage-resume.md](tool-stage-resume.md).
- [x] Implementasi opt-in `--resume-semgrep`: metadata stage pada result, fingerprint
  scope/tool/rules/URL+body, refetch aset JS queryless, auth/stateful exclusion,
  output digest, cache miss fail-closed, dan report lineage. Unit package lulus;
  parent→child lulus di VulnNodeApp: `c508f46f66fbc5627b9548b6` →
  `266614ffd4db5fca71ac84b0`; child refetch 3 JS URLs, reuses the one parent asset,
  and analyzes 2 newly discovered assets. `result.json` records `reused_from` and
  a reusable combined output. Output tamper, fingerprint
  changes, unsafe URLs dan auth/stateful contexts ditolak di unit tests. Lihat
  [tool-stage-resume.md](tool-stage-resume.md). Large/partial Semgrep stages tidak
  reusable.
- [x] Per-scan dependency plan: builtin-only pins zero external tools; normal
  scans select Semgrep plus enabled Katana/Nuclei/Dalfox, Subfinder for wildcard
  scope, and sqlmap for explicit SQLmap targets. The 2026-11-04 shared-toolchain
  design replaces the historical per-scan snapshots with version pins; skipped
  tools and Nuclei templates are not updated. Tests/race pass, seven-app
  curriculum `20261101T200259-curriculum` reaches 7/7 seeds (688 requests, all
  partial). A normal local scan with only Semgrep enabled recorded only Semgrep in
  `toolchain` and its scan snapshot (`3672b379aa1dd639d2424500`).

## 6A. Distribusi dan operasi nyata (sesi 2026-11-02 lanjutan)

- [x] Kebijakan TLS eksplisit: verifikasi default aktif; `--tls-ca FILE` mengganti
  root store untuk scan itu (PKI internal), `--tls-insecure` dicatat sebagai bukti
  terdegradasi. Keduanya berlaku juga untuk egress tool lewat gateway. Peer tanpa
  kepercayaan gagal tertutup: nol endpoint + issue `fetch`, bukan hasil bersih.
  Provenance tercatat di `result.json` (`tls_custom_ca` /
  `tls_verification_disabled`) dan issue stage `tls`.
- [x] Gate pipeline eksplisit `--fail-on none|verified|any`; hasil selalu
  dipersist/dicetak sebelum exit code diterapkan; observation tidak memicu gate.
- [x] Provenance build: `VERSION`, `anubis version`/`version --json` dengan
  version+commit+build date+go, `-trimpath` dan ldflags.
- [x] Distribusi: `make release` menghasilkan
  `dist/anubis_<versi>_linux_amd64.tar.gz` (binary, README, LICENSE, VERSION) dan
  `SHA256SUMS`; diuji dengan ekstraksi bersih + init + doctor + scan builtin.
- [x] `LICENSE` (MIT) ditambahkan agar artefak bisa didistribusikan; pemilik repo
  dapat menggantinya.
- [x] Uji kondisi jaringan nyata (`internal/scan/realism_test.go`): TLS
  self-signed (gagal tertutup / CA kustom / insecure tercatat), rantai redirect
  dalam scope, redirect luar scope tidak diambil, 429 + Retry-After, body 2 MiB
  terpotong, gzip tetap memberi discovery, WAF 403 hanya coverage, handler
  menggantung dibatasi deadline, dan transport gateway memakai kepercayaan yang
  sama.
- [x] `docs/operations.md` (runbook operator) dan `docs/readiness.md` (matriks
  go/no-go + gap) ditulis; README menandai status "supervised beta".
- [x] `make verify` diperluas: artefak rilis + checksum + provenance binary ikut
  diperiksa.
- [ ] Belum: validasi provider OAST publik, eksekusi browser, taint bundle
  minified, distribusi multi-platform/tertanda, dan pengukuran FP/FN pada target
  nyata. Ini yang membatasi status "conditional".

## 7. Sebelum menyerahkan kembali

- [x] `make build check` hijau; benchmark sintetis terbaru berlabel 69/69
  (`Verified 15/0/0/38`, reflection `5/0/0/4`, API echo `1/0/0/1`, coverage `2/0/0/3`).
- [x] Ulangi curriculum tujuh service setelah perubahan sesi ini; semua seed
  tercapai (7/7), 688 request, dan seluruh scan `partial`.
  Summary `20261102T005412-curriculum`.
- [x] Ulangi lab yang terdampak (enam service + DVWA impossible) dan catat request
  budget serta leak check (harness memeriksa nilai cookie tidak muncul di output
  CLI maupun artefak).
- [x] Perbarui README (bagian detektor), `progress.md`, `hermes.md`,
  `lab-coverage-matrix.md`, `labs.md`, `architecture.md`, `checkpoints.md`, dan
  checklist ini.
- [x] `git diff --check` bersih; tidak ada artefak ignored yang di-force-add.
- [x] Sediakan dan jalankan gate kesiapan operasi: `make verify`
  (`scripts/verify-readiness.sh`) mencakup build, vet+race, benchmark 0-failed,
  inventory tool di data home, isolasi checkpoint/resume, fixture DOM SAST
  classic-script, dan fixture OAST collect/correlate. Hasil host ini: `all
  readiness gates passed`.
- [x] Buat commit checkpoint lokal. Tidak push/publish.

Kontrak tetap: Anubis membantu pentester. Akuisisi session, reproduksi akhir,
penilaian impact, screenshot serta laporan/submission tetap milik operator.
