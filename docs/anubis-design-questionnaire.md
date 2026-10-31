# Anubis — Pertanyaan Desain Inti

Catatan 31 Oktober 2026: jawaban di bawah adalah rekaman keputusan awal. Arahan
terbaru operator memperluas Anubis agar menerima sesi autentikasi melalui `-H`
atau `--headers-file`. Batas desain terkini ada di [anubis-plan.md](anubis-plan.md);
pernyataan awal tentang pengecualian authenticated scanning sudah digantikan.

Jawab singkat juga tidak masalah. Kalau setuju dengan saran yang diberikan, cukup tulis `setuju`.

## 1. Tujuan

Q: Dalam satu kalimat, Anubis mau jadi apa?

Saran: Bot security assessment 0-token untuk mencari dan memverifikasi vulnerability unauthenticated pada scope yang diizinkan.

A: Anubis akan menjadi tools scanner yang meringankan beban bug hunter dan pentester, tidak menggantikan hanya meringankan seperti melakukan enumerasi yang biasa nya dilakukan oleh pentester da bughunter, anubis melakukan nya secara otomatis dan sekaligus melakukan DAST & SAST. Sekenario yang diharapkan adalah orang orang menggunakan anubis, memasukan domain target, menjalankan cron dan mendapatkan bug setiap minggu/hari hanya dengan modal bot anubis ini. Tentu saja scope nya diizinkan karena ini aadalah bugbounty bukan mass exploit.

Q: Siapa pengguna utama Anubis?

Saran: Pengguna pribadi dan bug-bounty hunter yang sudah paham security.

A: Pengguna utama nya adalah saya sendiri sebagai seorang bughunter, CTF player, Pentester dan red teamer. Alasan saya ingin menciptakan anubis adalah karena saat ini saya sudah sangat sibuk dan waktu bug hunting saya berkurang, jadi saya akan tetap melakukan CTF, pentest dan bugbounty secara bersamaan dan yang melakukan bug hunting cukup bot anubis ini, saya cukup validasi temuan.

Q: Apa yang sengaja tidak akan dikerjakan Anubis?

Saran: Authenticated testing, business logic, BAC/IDOR, social engineering, dan post-exploitation.

A: yang paling utama adalah reverse engineer berat yang membutuhkan kinerja kognitif, BAC/IDOR masih bisa dia kerjakan ketika endpoint terdampak bisa di akses unauthenticated,contoh nya seperti `/admin` yang bisa di akses tanpa login dan sebgai nya. Anubis berfokus ke web aplikasi, dia tidak mengerjalan infra, apk ataupun IOS.

## 2. Target dan keselamatan

Q: Input target apa saja yang harus didukung versi pertama?

Contoh: satu URL, root domain, wildcard domain, atau file berisi daftar target.

A: Semua, saya mau anubis support semua jenis scope, wildcard, single, input file as target, jika bentuk domain seperti ini: example.com (tidak ada bintang) ini scope single domain, jika seperti: *.example.com (ada bintang) ini scope wildcard, si anubis akan hapus bintang nya dan mulai sub domain discovery (example.com itu sendiri masuk ke scope pengujian), selanjutnya ada OOS (Out of scope) domain, tinggal pasang di command line atau di flag tertentu anubis, anubis atu remove subdomain ynag unauthenticated itu dari scope pengujian, OOS juga bisa read file as OOS.

Q: Seberapa agresif default scan-nya?

Saran: Safe; ada rate limit, tidak menghapus data, tidak membuat akun, tidak mengirim email/SMS, dan tidak melakukan aksi yang sulit dibatalkan.

A: Ini super bebas, tidak ada batasan bagi anubis untuk POST/GET/DELETE/PUT request karena fakta dilapangan PUT/DELETE itu sulit ditemukan kalau unauthenticated, kalau METHOD PUT/DELTE enable itu bisa jadi temuan. Yang penting adalah thread, kasih anubis thread untuk menentukan thread seberapa aggressive rate request nya.

Q: Berapa batas default scan per target?

Isi perkiraan durasi, request per detik, concurrency, atau jumlah request. Kalau belum tahu, tulis `tentukan nanti dari benchmark`.

A: Penentu nya ada di flag thread. Itu adlah penentu satu satu nya.

Q: Kalau target redirect ke domain di luar scope, Anubis harus bagaimana?

Saran: Catat redirect tetapi jangan diikuti untuk scanning.

A: beri label not follow redirect

## 3. Tools dan runtime

Q: Tool apa saja yang wajib ada pada versi pertama?

Saran: httpx, Katana, Nuclei, Dalfox, dan custom checks milik Anubis. Semgrep menyusul setelah pipeline DAST stabil.

A: Semua tools opoen source, yang repo nya di urus, terbukti masih worth it sampai sekarang, dan bisa cover pentest web aplikasi/

Q: Apakah Anubis boleh otomatis mengunduh tool yang belum terpasang?

Saran: Ya, ke direktori Anubis sendiri tanpa sudo, setelah persetujuan pertama.

A: Boleh, isolasi tools dia di directory yang dia buat sendiri

Q: Bagaimana aturan update tool dan template?

Saran: Binary tool memakai versi yang sudah dites; update manual. Nuclei templates dicek otomatis setiap tujuh hari.

A: tahu wpscan? dia setiap run auto update databases, gw mau anubis auto check version dari setiap tools nya setiap run, dia auto update by default, beri flag --no-update supaya anubis tidak auto update apapun saat run.

Q: Platform pertama yang wajib didukung apa?

Saran: Ubuntu/Debian Linux x86_64 tanpa sudo. Platform lain menyusul.

A: Turunan debian seperti ubuntu dan kali

Q: Kalau suatu fitur butuh sudo atau dependency yang tidak tersedia, apa yang dilakukan?

Saran: Nonaktifkan fitur tersebut, jelaskan alasannya, lalu lanjutkan scan dengan capability yang tersedia.

A: Lanjutkan sampai selesai prosedure sudo nya, kalau ternyata butuh sudo. Biar lah user input sudo password, tapi tetap usahakan untuk di hindari hal hal seperti ini.

## 4. Hasil scan

Q: Hasil seperti apa yang harus ditampilkan secara default?

Saran: Verified dan high-confidence findings. Observation mentah tetap tersedia jika pengguna ingin melihatnya.

A: Observasi, verified finding, potential finding taro di 3 file md berbeda.

Q: Vulnerability apa yang paling penting untuk punya verifier khusus pada versi pertama?

Saran urutan awal: XSS, open redirect, exposed files/misconfiguration, known CVE, lalu SQL injection dan SSRF.

A: well known exploit aja dulu, tapi hasil akhir nya adalah cover seluruh WSTG checklist (kecuali authenticated exploit)

Q: Evidence apa yang wajib disimpan untuk setiap finding?

Saran: Tool/rule version, request dan bagian response yang relevan, alasan finding dianggap valid, serta cara reproduksi. Secret harus di-redact.

A: Yang paling penting, jantung dari report adalah POC yang jelas yang bisa di reproduce, saya gak terlalu butuh sama Screenshot, yang penting POC nya gak perlu GUI, cli via curl aja cukup.

Q: Kalau salah satu tool error, apakah seluruh scan harus gagal?

Saran: Tidak. Lanjutkan tool lain, tandai scan sebagai partial, dan tampilkan error mentah plus penjelasan Anubis.

A: Tampilkan error mentah sebelum lanjut ke tahap selanjutnya.

## 5. Interface dan penyimpanan

Q: Interface versi pertama mau seperti apa?

Saran: CLI sebagai interface utama, dengan localhost web UI read-only sebagai fitur tambahan.

A: CLI & localhost web UI, setelah binary anubis di jalankan, dia buka UI di 127.0.0.1:6969,resource yang di tampilkan adalah setiap finding yang ditemukan oleh anubis yang sudah di store di db sql nya. UI bukan untuk menjalankan operasi anubis, melainkan hanya mengelola dan membaca report supaya lebih nyaman aja.

Q: Format output apa yang wajib tersedia?

Saran: Terminal, JSONL, Markdown, dan HTML report.

A: HTML report, paling minimal markdown, tapi ini bisa di baca dari UI nya jadi store ke db aja biar user baca dari UI 6969, setelah anubis selesai cukup kasih summary nya aja, kasih matriks, berapa finding, high atau low, berpaa lama durasi, berapa banyak taregt dan sebagai nya, detail lebih lanjut bisa di baca di UI.

Q: Berapa lama hasil scan dan artifact disimpan?

Saran: Sampai pengguna menghapusnya, tetapi ada batas ukuran dan perintah cleanup.

A: Sampai pengguna menhapus nya, batas ukuran biar user yang tanggung.

## 6. Batas versi pertama

Q: Lima fitur yang wajib ada agar Anubis V0 sudah berguna apa saja?

A: Bisa di "Lepas Liarkan"

1. Bisa menemukan finding valid, minimalisir FN/FL
2. Report readable oleh manusia, POC jelas bisa di reproduce.
3. Operator tinggal masukin URL dan tinggal untuk mengerjakan hal lain, operator kembali hanya untuk baca report.
4. Ada auto throtolle, 429 503 dan sebagai nya dia retry request.
5. yang jelas ringan, masalah nya gw punya burpsuite profesional, kalau ternyata anubis lebih berat dari java nya si burpsuite, kenapa gak pake burpsuite aja gw?

Q: Fitur apa yang boleh ditunda setelah V0?

A: -

Q: Berapa jam coding maksimum yang mau dialokasikan untuk V0?

A: -

Q: Lengkapi kalimat berikut: `Anubis V0 dianggap selesai ketika ...`

A: bisa di gunakan untuk menemukan finding atau "Bisa dilepas liarkan"

## 7. Lima keputusan terakhir

Q: Apakah setuju tool V0 dikunci ke Subfinder, dnsx, httpx, Katana, Nuclei, Dalfox, Semgrep, dan custom Anubis checks? Tool lain ditambahkan setelah pipeline ini stabil.

A: Setuju

Q: Untuk PUT/DELETE, apakah Anubis hanya mendeteksi dan menguji secara non-destruktif, atau boleh mengirim request yang benar-benar dapat mengubah/menghapus data? Saran: deteksi dan verifikasi non-destruktif; aksi destruktif tidak dijalankan otomatis.

A: Setuju

Q: Scan yang dijalankan lewat cron tidak bisa meminta password sudo. Apakah setuju scan tidak pernah meminta sudo, sedangkan instalasi dependency sistem hanya boleh melalui command terpisah `anubis doctor --fix-system` yang dijalankan manual?

A: Setuju

Q: Apakah UI dijalankan terpisah lewat `anubis serve`, supaya cron scan tidak bentrok pada port 6969? Scan hanya menulis database dan mencetak alamat UI jika server sedang aktif.

A: Nah ini boleh, untuk menyalakan server anubis punya command terpisah.

Q: Apakah setuju V0 fokus pada discovery, exposed files/misconfiguration, known CVE, XSS, open redirect, dan static JS findings; SQLi, SSRF/OAST, dan seluruh WSTG coverage menjadi milestone berikutnya?

A: Setuju.
