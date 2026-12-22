# Panduan Agen - security-vps

Script pengamanan awal VPS Ubuntu/Debian baru (`setup.sh`, dijalankan pemilik
sebagai root) dan audit `cek-keamanan.sh` (hanya membaca). Lihat `README.md`.

## Aturan anti-terkunci

- Agen **tidak** menjalankan `setup.sh` tanpa `--dry-run`: script mengubah SSH
  dan firewall, butuh root, dan uji login dari luar hanya bisa dilakukan pemilik.
- Kalau mengubah script, pertahankan:
  - pindah port **dua tahap** (port 22 + port baru dulu; konfigurasi akhir dan
    penutupan port 22 hanya setelah login lewat port baru terbukti),
  - `sshd -t` sebelum menerapkan, verifikasi `sshd -T` dan `ss` sesudahnya,
  - rollback **tidak pernah** menghapus `00-hardening.conf` dan tidak pernah
    mengaktifkan lagi `PasswordAuthentication` atau `PermitRootLogin`,
  - key root baru dinonaktifkan setelah login user + sudo terbukti,
  - `AllowUsers` hanya di konfigurasi transisi (langkah 6) dan akhir, tidak di
    konfigurasi awal/rollback (`KONF_AWAL`); karena `AllowUsers` dari beberapa
    file digabung, `sshd -T | grep ^allowusers` harus persis isi baris
    `AllowUsers` di `00-hardening.conf` (user tambahan pemilik dipertahankan),
  - `sshd -T` tidak menampilkan blok `Match`: semua `yes` untuk login
    berbasis password dan `PermitRootLogin`/`PermitEmptyPasswords` di file SSH
    lain diubah jadi `no` (hanya ke arah lebih ketat), juga `PermitRootLogin`
    dengan key (`prohibit-password` dkk.) di dalam blok `Match`, dan
    `cek-keamanan.sh` menandai yang tersisa,
  - transisi + uji login hanya boleh dilompati kalau `00-hardening.conf` **sama
    persis** dengan konfigurasi akhir; jangan dilonggarkan (langkah 3/7
    dilewati saat port 22 tutup, langkah 10 hanya bertanya),
  - Ubuntu memakai socket activation (`daemon-reload` + restart `ssh.socket`),
    Debian `systemctl restart ssh`.
- Dua mode (`/etc/security-vps/mode`; tanpa file = `publik`). Mode `publik`
  tidak boleh berubah perilakunya karena perubahan untuk mode `tailscale`:
  semua kode baru di balik `MODE=tailscale`, dan dry-run/audit mode publik
  dibandingkan dengan versi sebelumnya. Mode hanya dipilih di VPS baru;
  migrasi publik <-> tailscale tidak didukung.
- Mode `tailscale`, pertahankan:
  - nol port masuk publik: tidak membuka UDP 41641 dan tidak menjadikannya
    opsi; di `tailscale0` hanya port SSH, tanpa opsi port tambahan (teruji:
    rantai `ts-input` Tailscale menerima lalu lintas tailnet sebelum UFW, jadi
    pembatas tailnet adalah policy-nya; yang dijamin UFW adalah internet),
  - aturan 22/tcp publik hanya sementara selama setup dan dihapus (langkah 8)
    setelah login lewat tailnet terbukti dari log dengan IP asal tailnet
    (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) ke alamat di `tailscale0`; uji itu hanya dilewati kalau
    konfigurasi akhir sama persis dan port publik sudah tertutup (`TS_AKHIR`),
  - port SSH selalu 22 (tidak ditanya, tanpa pindah port; opsi port custom
    dihapus karena tidak menambah keamanan dan tidak pernah teruji),
  - tanpa Tailscale SSH (`--ssh=false`), tanpa `ListenAddress 100.x`, tanpa
    menyimpan auth key, `--accept-dns=false`,
  - `tailscaled` aktif saat boot dan key expiry mati diperiksa sebelum port
    publik ditutup; fail2ban dilewati otomatis,
  - policy tailnet milik pemilik: script hanya menampilkan contoh.
- Uji perubahan dengan `bash -n` dan `--dry-run`; sebutkan apa yang belum diuji
  di VPS sungguhan (tabel "Teruji" di README).
- Jangan mengubah firewall di panel provider atas nama pemilik.
- Jangan membuat, menebak, atau menyimpan password atas nama pemilik.

## Konvensi

- Komunikasi dalam bahasa Indonesia.
- Git: jangan commit kecuali diminta, jangan push, jangan menambah remote.
- Repo ini untuk publik (GitHub): jangan menulis data pemilik (IP, nama user,
  port SSH asli, hostname, email, nama tailnet, nama MagicDNS, IP Tailscale)
  di file mana pun (termasuk README, CLAUDE.md, contoh) maupun pesan commit.
  Pakai placeholder (`USER`, `PORT`, `IP-VPS`, `NAMA-MAGICDNS-VPS`,
  `IP-TAILSCALE`, `EMAIL-ANDA`) di dokumen dan nilai contoh di template
  (`namauser`, `2222`; nilainya selalu diganti `setup.sh`). Contoh policy
  tailnet memakai `group:admin` dengan `EMAIL-ANDA`.
- Pembuat commit selalu `phpunix <phpunix@users.noreply.github.com>`. Kalau
  identitas git belum diatur: `git -c user.name=phpunix -c
  user.email=phpunix@users.noreply.github.com commit ...`. Jangan pakai email
  login Claude Code atau tebakan git dari hostname (`user@hostname`): metadata
  commit ikut publik saat di-push.
