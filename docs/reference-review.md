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
