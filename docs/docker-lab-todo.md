# TODO host: deploy lab Docker Anubis

Jalankan dari terminal host sebagai `aberama`, bukan terminal sandbox Codex.
Docker tersedia di sesi Codex tetapi koneksi daemon ditolak dengan `operation
not permitted`. Tidak ada container/image yang sudah dibuat oleh sesi ini.

## 1. Masuk workspace dan cek akses

```bash
cd /home/aberama/Tools/Anubis
docker version
docker compose version
```

Jika bagian Server gagal, kirim error-nya. Jangan mengubah permission socket atau
menghentikan service lain. Compose ini tidak membutuhkan sudo dari Anubis.

## 2. Cek port sebelum start

```bash
bash lab/docker/preflight.sh
```

Script memvalidasi Compose dan mencoba bind port sementara, tanpa menjalankan
container. Kalau satu port terpakai, **berhenti dan pilih port lain**. Nomor tinggi
tidak otomatis berarti kosong. Pengecekan ini tidak mengunci port setelah selesai;
kalau Docker kemudian melaporkan bentrok, jangan hentikan service pemilik port.

| Aplikasi | Host port default | URL awal |
| --- | ---: | --- |
| Juice Shop | 38101 | http://127.0.0.1:38101/ |
| DVWA | 38102 | http://127.0.0.1:38102/setup.php |
| VulnerableApp | 38103 | http://127.0.0.1:38103/VulnerableApp |
| WebGoat | 38104 | http://127.0.0.1:38104/WebGoat/ |
| WebWolf | 38105 | http://127.0.0.1:38105/WebWolf/ |
| bWAPP | 38106 | http://127.0.0.1:38106/install.php |
| VulnNodeApp | 38107 | http://127.0.0.1:38107/ |

Semua port bind ke `127.0.0.1`. Database tidak mempublish port. Network lab bersifat
internal untuk aplikasi/database, dengan proxy `edge` di bridge ingress agar
localhost publishing bekerja. Tidak memakai host network, tidak memount Docker socket atau direktori
host yang sensitif. Container diberi batas RAM/CPU dan tidak auto-restart.

Jika perlu mengganti port, export variabel lalu **ulangi preflight**. Contoh:

```bash
export JUICE_PORT=39101
export DVWA_PORT=39102
export VULNERABLEAPP_PORT=39103
export WEBGOAT_PORT=39104
export WEBWOLF_PORT=39105
export BWAPP_PORT=39106
export VULNNODE_PORT=39107
bash lab/docker/preflight.sh
```

Gunakan terminal yang sama untuk command berikutnya agar variabel tetap berlaku.

## 3. Start tiga aplikasi utama dulu

```bash
docker compose -f lab/docker/compose.yaml pull edge juice-shop dvwa dvwa-db webgoat
docker compose -f lab/docker/compose.yaml up -d juice-shop dvwa dvwa-db webgoat edge
docker compose -f lab/docker/compose.yaml ps -a
```

Kolom `PORTS` tampil pada `edge`, bukan container aplikasi. Proxy mempublish
38101–38107; backend opsional yang belum berjalan akan memberi 502. Ini tidak
berarti aplikasi opsional sudah dijalankan. Baca `docs/docker-core-repair.md` jika
pernah menjalankan Compose versi lama yang hanya memakai network internal.

Juice Shop/DVWA/WebGoat memakai image proyek yang didokumentasikan upstream.
WebGoat dapat memerlukan beberapa menit untuk startup. DVWA mungkin perlu
inisialisasi lewat halaman setup. Jangan menganggap aplikasi crash hanya karena
request pertama gagal; cek log dahulu. Login atau setup manual lab tidak mengubah
scope target. Anubis sekarang menerima sesi autentikasi yang disediakan operator
melalui `-H` atau `--headers-file`; tidak melakukan setup/reset/login otomatis.

## 4. Tambahkan VulnerableApp

```bash
docker compose -f lab/docker/compose.yaml --profile extended pull vulnerableapp
docker compose -f lab/docker/compose.yaml --profile extended up -d vulnerableapp
```

Ini menjalankan komponen Java standalone di port container 9090. Tidak menarik
seluruh stack facade, Ollama, atau model AI. Routing/UI versi terbaru perlu
dikonfirmasi dari hasil startup; kirim log jika URL di atas tidak sesuai.

## 5. Opsional: bWAPP legacy

```bash
docker compose -f lab/docker/compose.yaml --profile legacy pull bwapp
docker compose -f lab/docker/compose.yaml --profile legacy up -d bwapp
```

Image `raesene/bwapp` adalah paket komunitas yang legacy, bukan image resmi
ITSEC GAMES/OWASP. Jalankan belakangan; ketidakcocokan image lama dicatat sebagai
masalah lab, bukan FN Anubis. Coba `/install.php` dan `/bWAPP/install.php` jika
path awal berbeda. Jangan melakukan reset database berulang jika sudah ada data.

## 6. Opsional: VulnNodeApp dari source

```bash
mkdir -p lab/docker/sources
git clone https://github.com/4auvar/VulnNodeApp.git lab/docker/sources/VulnNodeApp
git -C lab/docker/sources/VulnNodeApp rev-parse HEAD
docker compose -f lab/docker/compose.yaml --profile source build vulnnodeapp
docker compose -f lab/docker/compose.yaml --profile source up -d vulnnode-db vulnnodeapp
```

Jika folder source sudah ada, jangan clone/overwrite; cukup kirim commit SHA-nya.
Build memakai `lab/docker/vulnnodeapp.Dockerfile`, salinan resep upstream yang
memperbaiki `RUN COPY` menjadi instruksi `COPY`. Checkout upstream tetap utuh;
`.git` dan `node_modules` host tidak disertakan dalam build context. SQL fixture
hanya dipasang ke volume database lab yang baru. Form login memakai email:
`fixture@example.invalid` / `labpass` (username database-nya `labuser`). Ini akun
fixture lokal, bukan untuk target nyata. Build dan login sudah diuji pada commit
`3393db1ae7813128067c8d243985b9cef57abcb1`.

## 7. Cek HTTP ringan dan kumpulkan hasil

Sesuaikan nomor port kalau tadi diganti:

```bash
curl --noproxy '*' --max-time 10 -sS -o /dev/null -w 'Juice Shop: %{http_code}\n' http://127.0.0.1:38101/
curl --noproxy '*' --max-time 10 -sS -o /dev/null -w 'DVWA: %{http_code}\n' http://127.0.0.1:38102/setup.php
curl --noproxy '*' --max-time 10 -sS -o /dev/null -w 'WebGoat: %{http_code}\n' http://127.0.0.1:38104/WebGoat/
docker compose -f lab/docker/compose.yaml --profile extended --profile legacy --profile source ps -a
docker compose -f lab/docker/compose.yaml --profile extended --profile legacy --profile source logs --no-color --tail 100
```

Kirim ke gue: hasil preflight, port yang akhirnya dipakai, output `ps -a`, kode
HTTP, dan log service yang error. Tidak perlu mengirim cookie, token atau password
host. Image digest juga berguna agar hasil lab dapat diulang:

```bash
docker image inspect bkimminich/juice-shop:latest ghcr.io/digininja/dvwa:latest webgoat/webgoat:latest --format '{{.Id}} {{json .RepoDigests}}'
```

Image tetap disimpan. Bila ingin pause, gunakan `docker compose -f
lab/docker/compose.yaml --profile extended --profile legacy --profile source stop`.
Jangan jalankan prune, `down -v`, atau menghapus image/volume.

## Setelah container sehat

Pengujian memetakan bagian yang dapat dijangkau dengan konteks sesi yang diberikan,
menambahkan known-positive dan patched-negative cases, lalu membandingkan hasil.
Challenge yang belum terjangkau karena login, metode, atau kebutuhan workflow
dicatat sebagai gap coverage; tidak diklaim sudah diuji atau dihitung sebagai FN.

Lab ini bukan satu-satunya benchmark. Corpus juga harus mencakup detail yang mudah
terlewat: cookie flags, security headers, CORS, redirect chains, JS/source maps,
debug exposure, soft-404, dan perilaku CDN/cache. Belum semua detector tersebut
diimplementasikan; finding receh tetap dibedakan dari dampak yang bisa dilaporkan.

## Referensi upstream

- [Juice Shop Docker](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html)
- [DVWA Compose](https://github.com/digininja/DVWA/blob/master/compose.yml)
- [OWASP WebGoat](https://github.com/OWASP/www-project-webgoat/blob/master/tab_start.md)
- [OWASP VulnerableApp](https://owasp.org/projects/vulnerableapp)
- [bWAPP community Dockerfile](https://github.com/raesene/bWAPP/blob/master/Dockerfile)
- [VulnNodeApp source/setup](https://github.com/4auvar/VulnNodeApp)
