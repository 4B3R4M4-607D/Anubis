# Review referensi THORN dan BLACK-RECON

Tanggal: 2026-10-31. Review dilakukan **setelah** checkpoint pekerjaan aktif
`c322a2d` selesai (build/vet/race lulus). Hanya membaca source lokal; tidak
menjalankan scanner/installer referensi, mengubah repo referensi, atau menyalin
source ke Anubis. Ini bukan audit menyeluruh kedua proyek.

## Referensi yang benar-benar dibaca

- `/home/aberama/Tools/thorn/thorn.py`: deskripsi CLI, `_stratified_cap`,
  `_capped`, `Ctx.save_state`, `stage_signature`, `should_run`, `record_coverage`,
  `_dedup_params`, `_baseline`, `_body_similarity`, encoding/JSON reflection guards.
- `/home/aberama/Tools/blackrecon/AGENTS.md` dan README, lalu
  `core/evidence.py`, `core/cache.py`, `core/workflow_replay.py`,
  `core/auth_session.py`, serta indeks model/orchestrator/test.

README/AGENTS berisi tujuan desain dan klaim fitur; review tidak menganggap
jumlah engine/test atau confidence score sebagai hasil benchmark Anubis.
Instruction repo BLACK-RECON berlaku untuk pekerjaan di repo tersebut, bukan
mengganti desain Anubis. Anubis tetap runtime zero-token dan operator-assisted.

## Konsep yang layak diadopsi dengan implementasi Go sendiri

| Referensi | Konsep nyata | Adaptasi untuk Anubis | Acceptance test |
| --- | --- | --- | --- |
| THORN `_stratified_cap`, `_capped` | Slot dibagi antar-host dan limit dicatat | Fair queue per **origin**, lalu keluarga parameter; seed tetap reproducible. Catat planned/attempted/completed/skipped per stage. | Satu origin besar tidak menghabiskan semua slot; origin berbeda port tetap terpisah. |
| THORN `stage_signature`, `should_run` | Stage dapat diulang ketika input berubah | Fingerprint scope/OOS, policy, adapter/config/version, template hash, input-body hash dan session-generation ID nonrahasia. | Mengubah policy/tool/session membatalkan reuse stage yang sesuai. |
| THORN `save_state`, `mark` | State dengan status, tools, outputs, waktu | SQLite transaction + journal request/phase; interrupted/inconclusive berbeda dari completed. | Kill/restart tidak menganggap request POST ambigu sudah aman untuk diulang. |
| THORN `_baseline` | Kontrol soft-404 dibagi antar-pemeriksaan | Baseline discovery dapat dibagi hanya dalam origin/path/session yang sama, dengan TTL. Verifier confirmation tetap request baru. | Kontrol discovery boleh reuse; konfirmasi tidak menjadi dua salinan respons cache. |
| THORN `_dedup_params` | Mengurangi URL query berulang | Key memakai origin, path, method, input location, parameter shape, body type dan session context. Keep representative values bila semantik berbeda. | GET/POST, port, role dan object-selector tidak ter-merge. |
| BLACK-RECON EvidencePool/models | Fakta memiliki provenance; hints dibedakan dari finding | Evidence IDs, request-context IDs, timestamp, source tool/mode, control references, contradictions; severity terpisah dari confidence. | Dua tool yang memakai respons sama tidak dihitung sebagai dua bukti independen. |
| BLACK-RECON ResponseCache | TTL/LRU dan pengurangan request | Cache terbatas discovery/public-static saja; key menyertakan auth/body/headers relevan. Jangan cache nonce, mutating request, atau verifier repeat. | Tidak ada cache leak antar-session; POST tidak disimpulkan dari respons GET. |
| BLACK-RECON AuthSessionPool | Session label konsisten antar-engine | Session-context label dan generation; origin/path isolation tetap di HTTP boundary. Nilai credential tidak masuk model/output. | Refresh satu sesi tidak mengganti sesi lain; tidak ada forwarding ke discovered origin. |
| BLACK-RECON WorkflowDefinition | Langkah terurut, extraction, assertion | Typed steps di atas RequestSpec; extractor input/JSON-path terbatas, expected status + success assertion + fresh token. | Workflow stop pada assertion gagal; nilai dari respons bukan perintah shell atau ekspansi target bebas. |

## Hal yang tidak boleh diangkat mentah-mentah

- THORN `sh` memakai `shell=True`. Anubis tetap argument arrays tanpa shell
  untuk tool; quoting bukan alasan menghilangkan model runner yang ada.
- THORN contoh `_dedup_params` dan `_baseline` mengelompokkan hostname/path;
  pemisahan scheme/port/session harus dipertahankan oleh Anubis.
- Param-set superset tidak selalu ekuivalen: flag tambahan dapat mengubah mode
  endpoint. Tidak semua query pada `.js`/static asset hanya cache buster.
- Similarity dua ribu karakter atau string “JSON” hanya sinyal. Jangan menjadikan
  skor similarity sebagai bukti XSS aman atau disclosure terverifikasi.
- `save_state` yang dibaca melakukan read/merge di bawah lock tetapi menulis
  JSON langsung; Anubis tidak menyalin asumsi atomicity dari deskripsi fitur.
- BLACK-RECON `ResponseCache._make_key` memakai method/URL/params tetapi tidak
  body atau auth headers. Pola itu berisiko mencampur respons antar-konteks bila
  dipakai secara umum untuk assessment authenticated.
- BLACK-RECON `CredentialSet.build_session` mengatur `verify=False` dan memasang
  cookie sederhana tanpa domain/path pada session. Anubis mempertahankan TLS
  validation dan cookie/origin boundary, bukan menyalin default tersebut.
- `WorkflowRequest.interpolate` melakukan replacement string. Anubis perlu
  escaping sesuai lokasi (query, form, JSON, header) dan scope recheck setelah
  substitution; expected status saja tidak membuktikan keberhasilan workflow.
- EvidencePool yang dibaca menambahkan atom langsung; itu belum menjamin
  redaksi. Semua model Anubis tetap melewati sanitization/persistence boundary.
- LLM runtime, stealth/evasion, arbitrary attack-tree probability, infrastructure
  scope expansion dan notification hooks tidak diadopsi dari referensi ini.
  Desain Anubis tidak memerlukan elemen tersebut untuk manfaat di atas.
- Badge lisensi README tidak diperlakukan sebagai bukti izin menyalin semua
  source. Review ini mengambil konsep, tanpa copy source; status lisensi setiap
  komponen perlu diverifikasi sebelum ada rencana reuse kode/dependency.

## Prioritas saat review awal (sebagian sudah selesai; lihat roadmap aktif)

1. Evidence/VerificationAttempt IDs + provenance + contradiction records.
   Korelasikan built-in/Dalfox/sqlmap pada request context yang sama tanpa
   menggabungkan verdict otomatis atau menghilangkan payload/control evidence.
2. Fair scheduling per origin dan quota per adapter. Kurangi pengulangan issue
   ketika quota sudah tercapai; tampilkan alasan limit satu kali dengan counts.
3. Typed WorkflowSpec yang memperluas token-source RequestSpec sekarang.
   Mulai dengan assertion dan extraction terbatasi pada fixture, lalu bandingkan
   baseline dan kontrol. Session-cookie renewal terpisah dari form nonce refresh.
4. Resume stage secara transaksional dengan fingerprint lengkap. Request POST
   yang interrupted tetap butuh klasifikasi ulang, tidak auto replay.
5. Cache discovery yang sadar konteks setelah tes isolasi tersedia. Tidak
   memakai response cache untuk menyatakan repeated verification berhasil.

Review ini sendiri tidak menggabungkan fitur. Continuation 2026-11-01 sudah
mengimplementasikan evidence/correlation IDs, fair scheduling/quota, typed workflow,
GET frontier recovery dan cache discovery terbatas. Lihat
[implementasi dan bukti](provenance-workflow-resume.md). Kontraknya lebih sempit:
belum ada contradiction resolution, provenance HTTP lengkap, session renewal atau
resume artifact tool dengan fingerprint lengkap. Tidak ada source referensi yang
disalin/dijalankan. Akses terblokir/unsupported tetap bukan false negative detector.


## Re-review 2026-11-01

Scope: source lokal yang tersedia pada tanggal ini. THORN tidak memiliki metadata
Git di path yang diperiksa; BLACK-RECON HEAD `a59780c` (`JS Engine Analysis`)
dan working tree-nya memiliki perubahan lain. Re-review ini memeriksa ulang
`thorn.py` bagian `_stratified_cap`, `stage_signature`, `record_coverage`,
`_dedup_params`, `_baseline`, runner `sh`; serta BLACK-RECON
`core/evidence.py`, `core/cache.py`, `core/workflow_replay.py` dan
`core/auth_session.py`. File inti Blackrecon tersebut bertimestamp 2026-06-02;
perubahan working tree lain tidak diasumsikan sebagai fitur tervalidasi.
Tidak ada tool yang dijalankan dan tidak ada source referensi yang diubah.

Pada pass lanjutan setelah feedback operator, inventory repo juga dibaca: THORN
adalah satu pipeline besar di `thorn.py` dengan stage discovery, fetch/adaptive
rate, OOB, DAST dan verification; BLACK-RECON memisahkan `core/`, banyak
`engines/`, pipeline YAML/DSL, preflight, resource/rate/retry, browser, serta
lapisan CVER econ. Ini memperbaiki keterbatasan review awal yang terlalu berpusat
pada empat modul BLACK-RECON. Review ini tetap bukan audit baris-per-baris atas
semua engine atau semua dependency.

Temuan review:

- **THORN stratified cap** memberi slot round-robin antar hostname ketika hasil
  discovery dipangkas. Ini mengurangi bias urutan, tetapi bucket memakai hostname,
  bukan origin (scheme/port), dan urutan antarhost diacak dengan seed. Adopsi yang
  cocok: sampling kandidat deterministik per origin **dan keluarga input** dengan
  catatan planned/attempted/skipped. Fair queue Anubis saat ini merotasi origin
  untuk crawl, tetapi belum menyatakan bahwa quota verifier memberi porsi adil
  untuk tiap parameter/family. Periksa kode kerja terbaru sebelum implementasi
  karena SQLi candidate cap masih sedang dikembangkan di working tree.
- **THORN stage signature** hanya hash target mentah, nama stage, dependency files,
  wordlists, dan source tree untuk stage tertentu. Tidak mencakup policy, tool/
  template version, session generation atau semua konfigurasi. Konsep invalidasi
  stage berguna, tetapi sidik-jari itu belum cukup aman untuk resume authenticated
  Anubis. Resume GET saat ini memang membuat run baru dan tidak reuse tool stage;
  pertahankan batas tersebut sampai fingerprint lengkap tersedia.
- **THORN coverage manifest** adalah pola yang berguna: tulis berapa banyak item
  yang diuji dibanding total dan alasan cap. Anubis sudah mencatat gap/budget,
  namun roadmap sebaiknya menyamakan coverage accounting untuk setiap tahap
  candidate generation, filtering, verifier dan tool adapter.
- **THORN param dedup** mereduksi URL berdasar himpunan nama parameter dan
  mengutamakan superset. Implementasi mengelompokkan `(hostname, path)` tanpa
  scheme/port/method/session; query parameter tambahan juga dapat mengubah
  semantik endpoint. Ambil hanya ide untuk mengurangi kandidat duplikat, dengan
  key Anubis yang mempertahankan origin, method, bentuk body, session context dan
  selector. Jangan buang kandidat non-ekuivalen hanya karena namanya subset.
- **THORN baseline/similarity** dapat menghemat kontrol soft-404. Kontrol berbasis
  host/path dan kemiripan body merupakan petunjuk discovery saja; jangan dipakai
  untuk menegaskan confirmation vulnerability. Cache baseline harus tetap
  ber-context dan verifier confirmation harus mengirim request baru.
- **BLACK-RECON EvidencePool** merupakan koleksi atom/hint dan pencarian menurut
  tipe/tag/severity, tetapi `add_evidence` sendiri hanya append. Manfaat yang
  dapat diambil adalah query/filter evidence untuk analyst; integritas provenance,
  redaksi dan korelasi tetap harus ditegakkan pada boundary Anubis. Evidence IDs
  dan correlation groups Anubis sudah mencakup sebagian alur ini.
- **BLACK-RECON workflow** menunjukkan bentuk data untuk urutan langkah,
  extraction dan diff. Interpolasi mengganti string langsung dan request berjalan
  melalui `requests`; Anubis perlu mempertahankan encoding per lokasi, scope,
  request budget, secret scrubber, dan aturan POST no-retry yang sudah diterapkan.
  Ide perbandingan workflow valid-vs-tampered dapat dipertimbangkan hanya dengan
  fixture reversible, assertion efek yang eksplisit, dan dua konteks sesi yang
  operator sediakan.
- **BLACK-RECON auth pool** mendukung banyak label sesi dan callback login, tetapi
  `build_session` mematikan TLS verification (`verify=False`) dan mengatur cookie
  sederhana tanpa domain/path. Session pool berlabel menarik untuk masa depan,
  namun harus mempertahankan TLS verification, origin scoping, credential
  redaction, dan pemisahan akun yang eksplisit. Auto-login tidak masuk prioritas.
- **BLACK-RECON cache** tetap memiliki risiko utama yang tercatat sebelumnya:
  key response cache yang ditinjau mencakup method/URL/query, bukan body atau
  auth context. Anubis cache discovery JS/CSS yang sempit per run lebih aman;
  jangan mengubahnya jadi response cache global.
- **Arsitektur pipeline BLACK-RECON** memperlihatkan manfaat memisahkan engine
  dari orkestrasi dan mendefinisikan pipeline melalui DAG/YAML. Untuk Anubis,
  konsep yang relevan adalah capability contract per stage: input yang dibutuhkan,
  request budget, output, status dan gap. Adopsi bertahap pada manifest coverage;
  jangan mengadopsi semua engine luasnya karena banyak yang mencakup OSINT,
  infrastruktur dan integrasi eksternal di luar target Anubis.
- **Resource/rate/retry utilities BLACK-RECON** memberi gambaran satu kontrol
  lintas engine. Anubis sudah punya boundary HTTP terpusat; yang layak dipelajari
  adalah melaporkan throttling/retry/cancellation per stage, bukan menambah
  limiter independen di adapter yang dapat melampaui rate global.
- **WorkflowDiffer / workflow fuzzer** mengusulkan pembandingan alur valid dan
  variasi. Ini bisa memberi nilai pada lab BAC/CSRF kelak, tetapi hanya dengan
  akun/role fixture operator, state baseline dan cleanup yang dapat diverifikasi.
  Jangan kirim variasi ke program bounty secara default atau menyimpulkan bypass
  dari perbedaan response saja.
- **Headless/browser engines dan JS analysis** di Blackrecon menunjukkan pilihan
  DOM/runtime analysis. Untuk Anubis, gunakan sebagai dasar evaluasi kebutuhan,
  bukan langsung menambah browser. Validasi proxy containment, subresource egress,
  browser state dan kontrol eksekusi tetap jadi gerbang.
- **THORN pipeline yang luas** menggabungkan banyak stage dan tools, tetapi juga
  memuat penggunaan `shell=True`, opsi evasion/WAF bypass, port scanning dan
  active payload families. Pola yang relevan adalah stage registry/coverage;
  fitur evasion, infra expansion dan stage agresif tidak sesuai kontrak Anubis.

Urutan plan setelah re-review: (1) lengkapi accounting dan fairness kandidat per
origin/input-family; (2) perluas kontrol workflow dan secret canary; (3) validasi
OAST callback nyata; (4) ukur portability; (5) baru pertimbangkan multi-session
pool atau resume stage. Browser tetap off sampai containment dibuktikan. Ini
adalah review arsitektur source, bukan validasi kualitas keseluruhan kedua proyek.
