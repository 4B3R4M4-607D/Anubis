# Perbaikan port tiga lab utama

Penyebab yang sesuai dengan output: aplikasi hanya terhubung ke Docker network
`internal`. Network ini tidak menyediakan default gateway untuk host-port
publishing. Compose menerima mapping, tetapi kolom `PORTS` tetap kosong.

Compose sekarang memakai satu proxy Nginx `edge` di network ingress biasa dan
network internal. Aplikasi/database tetap hanya di network internal. Semua host
port tetap bind ke `127.0.0.1`, dengan nomor yang sama: Juice Shop 38101, DVWA
38102, WebGoat 38104, WebWolf 38105. Listener untuk aplikasi opsional tetap
tersedia, tetapi backend opsional tidak akan dijalankan pada langkah ini.

Jalankan dari terminal host:

```bash
cd /home/aberama/Tools/Anubis
bash lab/docker/repair-core.sh
```

Script memeriksa konflik port, menarik image Nginx, menerapkan konfigurasi pada
tiga aplikasi utama plus database DVWA dan proxy, lalu mengumpulkan diagnosis.
Container aplikasi dapat dibuat ulang karena mapping-nya berubah; volume DVWA
dan semua image dipertahankan. State sementara Juice Shop/WebGoat di writable
layer container dapat ter-reset saat recreate. Tidak ada `down`, `prune`,
penghapusan volume, atau perubahan service di luar project `anubis-labs`.

Harapannya kolom `PORTS` muncul di container **edge**. Container aplikasi tidak
lagi mempublish port langsung; ini disengaja. Jangan menilai dari `docker ps`
saja: cek kode HTTP melalui proxy juga.

WebGoat `unhealthy` belum bisa disimpulkan dari status itu saja. Script menunggu
startup secara bounded dan mengambil healthcheck output serta log aplikasi.
Jika masih gagal, kirim folder hasil di `lab/docker/results/` atau isinya:

- `containers.txt`
- `edge-ports.json`
- `webgoat-health.json`
- `http-checks.json`
- bagian error dari `startup.log`

Untuk mengambil diagnosis ulang tanpa mengubah container:

```bash
bash lab/docker/diagnose-core.sh
```

Jika port sudah diganti lewat environment, pakai terminal/variabel yang sama.
Preflight memang menolak port yang sudah dipublish. Setelah edge berhasil
berjalan, gunakan `diagnose-core.sh` saja; jangan menjalankan repair berulang
tanpa memeriksa state.

Referensi: [penjelasan default-gateway dan proxy oleh maintainer Docker](https://github.com/moby/moby/discussions/53256).
