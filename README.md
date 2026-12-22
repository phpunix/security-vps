# security-vps

Pengamanan awal untuk setiap VPS **Ubuntu/Debian baru** (atau habis reinstall)
yang diserahkan provider dengan akses `root` + SSH key. Satu script interaktif,
dijalankan sekali sebagai root sebelum VPS dipakai untuk proyek apa pun.

Dua mode akses SSH, dipilih di awal (khusus VPS baru, tidak bisa diganti
setelah setup):

| Mode | SSH bisa dicapai dari | Firewall | fail2ban |
|---|---|---|---|
| `publik` (default) | internet, port pilihanmu | UFW: hanya port SSH (rate-limit) | ya |
| `tailscale` | hanya tailnet (MagicDNS / IP `100.x`), lihat [Mode Tailscale](#7-mode-tailscale) | UFW: nol port masuk dari internet; di `tailscale0` hanya port SSH | tidak perlu |

Tabel di bawah menjelaskan mode `publik`; mode `tailscale` sama kecuali baris
SSH, Firewall, dan Brute-force.

| Bagian | Hasil |
|---|---|
| User | user non-root pilihanmu (grup `sudo`), login hanya dengan SSH key |
| SSH | port pilihanmu, root login mati, password login mati, X11 & agent forwarding mati, sesi "hantu" diputus ~3 menit |
| Firewall | UFW: tolak semua koneksi masuk kecuali port SSH (rate-limit) |
| Brute-force | fail2ban: jail `sshd`, `sshd-lambat` (serangan pelan), `recidive` (pelaku berulang, semua port), ban bertingkat |
| Lainnya | swap, update keamanan otomatis (layanan yang masih memakai library lama di-restart otomatis oleh `needrestart`), key root dinonaktifkan |

**Teruji** (VPS Hetzner dan BeroHost, dari awal sampai selesai,
`cek-keamanan.sh` 0 AWAS):

| OS | OpenSSH | Catatan |
|---|---|---|
| Ubuntu 24.04 | 9.6 | socket activation (`ssh.socket`), sudo klasik |
| Ubuntu 26.04 | 10.2 | socket activation, `sudo` = sudo-rs |
| Debian 13 | 10.0 | `ssh.service` biasa, UFW & fail2ban dipasang dari nol; image BeroHost menyalakan LLMNR/mDNS (port 5355), dimatikan otomatis di langkah 5 |

Versi terbaru (`AllowUsers`, `yes` jadi `no` di file SSH provider, override
cloud-init) teruji di BeroHost untuk ketiga OS di atas, Debian 13 juga
setelah reboot. Image BeroHost membawa `PermitRootLogin yes` dan
`PasswordAuthentication yes` dari provider; keduanya diubah jadi `no`. Di
Ubuntu 24.04 juga teruji: run ulang di atas setup versi lama (wajib lewat
transisi + uji login lagi) dan run ulang dengan user tambahan di `AllowUsers`
(dipertahankan). Zona waktu (langkah 1) teruji di Debian 13. Versi dengan
`needrestart`, daftar default, nama user/port wajib diketik, dan zona waktu
bebas teruji dari awal di Hetzner Debian 13 (0 AWAS), dan sebagai run ulang di
atas setup versi lama di BeroHost Debian 13 (0 AWAS). Pemeriksaan
`needrestart -b` di `cek-keamanan.sh` teruji di BeroHost Debian 13 dalam kondisi
bersih; kondisi kernel/layanan yang tertunda baru diuji dengan output
needrestart tiruan, dan belum diuji di Ubuntu.

**Mode tailscale** (port 22, `tag:server`) teruji dari awal di UpCloud Ubuntu
24.04 (Tailscale 1.106): 0 AWAS, juga setelah reboot (login lewat tailnet
langsung bisa). Node ber-tag otomatis tanpa key expiry. Dari luar tailnet SSH
ke IP publik timeout. `tailscale ping` tersambung langsung (bukan DERP) walau
UDP 41641 tidak dibuka. `nmap` dari tailnet: hanya port SSH dan peerapi
`tailscaled` (port acak di IP Tailscale) yang terbuka, port lain *closed*
(bukan *filtered*): UFW tidak menyaring lalu lintas tailnet, pembatasnya policy
tailnet (lihat [bagian 7](#7-mode-tailscale)). Tailscale Services dengan aplikasi
di `127.0.0.1` juga teruji tanpa aturan UFW tambahan (lihat
[Akses aplikasi](#akses-aplikasi-opsional-di-luar-hardening)). Mode tailscale
juga teruji dari awal di Vultr Debian 13 (Tailscale 1.106, 0 AWAS; catatan
image Vultr di [bagian 3](#3-alur-script)), dan di UpCloud Ubuntu 26.04
(Tailscale 1.106, 0 AWAS) dengan Device Approval aktif: `tailscale up` menunggu
sampai VPS di-Approve di admin console, lalu script lanjut sendiri. Mode publik
tidak berubah (dry-run dan audit identik dengan versi sebelumnya, kecuali
pertanyaan mode dan file `/etc/security-vps/mode`).

Versi terbaru (tampilan baru dengan tanda `(default)`, bukti login tailnet yang
juga mencocokkan alamat `tailscale0`) teruji dari awal dalam mode tailscale di
UpCloud Debian 13 (Tailscale 1.106): 0 AWAS, login lewat tailnet tetap bisa
setelah reboot, dan `ping` dari VPS ke IP Tailscale PC admin gagal (policy tanpa
grant dari tag VPS). Baru diuji dengan simulasi: rollback saat restart SSH
gagal, penghapusan whitelist lama saat run ulang, pencabutan aturan UFW sisa,
penanganan blok `Match`, deteksi Funnel tanpa `--bg` dan `authorized_keys2`,
serta mode publik di versi ini.

Juga teruji (Hetzner, versi sebelumnya): uji login port baru yang gagal
(port 22 tetap bisa dipakai, tidak terkunci), menjalankan ulang dari kondisi
setengah jadi, reboot pasca-setup di ketiga OS, dan ban dari IP asing. Image
dengan user bawaan cloud (`ubuntu`/`admin`, mis. AWS/Oracle) belum diuji.

```
security-vps/
├── setup.sh               script utama (root, interaktif)
├── cek-keamanan.sh        audit keamanan, hanya membaca
├── files/
│   ├── 00-hardening.conf  -> /etc/ssh/sshd_config.d/
│   ├── jail.local         -> /etc/fail2ban/
│   ├── sshd-lambat.local  -> /etc/fail2ban/jail.d/
│   └── fail2ban.local     -> /etc/fail2ban/ (riwayat ban 30 hari)
└── CLAUDE.md              aturan kalau dikerjakan bersama Claude Code
```

Repo ini tidak berisi rahasia (tanpa key, IP, atau password), jadi aman dibuat
publik. Whitelist IP yang kamu pilih saat setup hanya tersimpan di VPS.

---

## 1. Sebelum mulai

- **Login root dengan SSH key** dari PC sudah bisa (`ssh root@IP-VPS`). Key ini
  yang nanti disalin ke user baru.
- **Firewall di panel provider** (kalau ada, mis. Hetzner Cloud Firewall):
  selama setup izinkan TCP **22 dan port baru** (yang akan kamu ketik di script).
- Tahu cara membuka **web console** (VNC/serial) di panel provider. Itu jalan
  darurat kalau SSH bermasalah, dan memakai **password root**: simpan, atau
  ganti saat script menawarkan.
- Jalankan **secepatnya** setelah VPS jadi: sebelum script mematikannya, root
  masih bisa dicoba lewat password oleh bot.

## 2. Pasang dan jalankan

Di sesi root VPS baru (`ssh root@IP-VPS`). **Sesi root ini jangan ditutup**
sampai script selesai.

**Dengan git** (Ubuntu biasanya sudah ada; Debian minimal kadang belum):

```bash
command -v git >/dev/null || apt-get -o DPkg::Lock::Timeout=300 install -y git
git clone https://github.com/phpunix/security-vps.git
cd security-vps
bash setup.sh --dry-run    # lihat alurnya dulu, tidak mengubah apa pun
bash setup.sh
```

**Tanpa git** (unduh arsip):

```bash
curl -fsSL https://github.com/phpunix/security-vps/archive/refs/heads/main.tar.gz | tar xz
mv security-vps-main security-vps && cd security-vps && bash setup.sh
```

(Versi arsip tidak bisa di-`git pull`; untuk update, unduh ulang atau pakai git.)

**Dari PC** (repo private, atau tanpa internet ke GitHub):

```bash
scp -r security-vps root@IP-VPS:/root/      # di PC
bash /root/security-vps/setup.sh            # di sesi root VPS
```

## 3. Alur script

Nama user dan port SSH wajib diketik (tanpa default, Enter kosong ditanya
ulang). Pertanyaan lain punya default; cukup tekan Enter untuk memakainya.
Nilai yang dipakai langsung tampil di baris pertanyaan (dan di log) dengan
tanda `(default)`. Perbedaan mode `tailscale`: lihat
[bagian 7](#7-mode-tailscale).

| Pertanyaan | Default |
|---|---|
| Mode akses SSH | `1` = publik (ketik `1` atau `2` = tailscale; hanya ditanya di VPS baru; run ulang memakai mode yang tercatat) |
| Nama user non-root | tidak ada, **wajib diketik** |
| Port SSH | tidak ada, **wajib diketik** (1024-65535) |
| Swap | `4G` (`0` = tanpa swap; tidak ditanya kalau swap sudah ada) |
| Whitelist IP | IP yang sedang kamu pakai, **terdeteksi otomatis** dari sesi SSH yang menjalankan script (juga lewat `sudo`). Kalau tidak terdeteksi (mis. web console): tanpa whitelist. `-` = tanpa whitelist |
| Zona waktu | `Asia/Jakarta` (`-` = tidak diubah). Boleh diketik bebas: nama kota (`Makassar`, `new york`), `WIB`/`WITA`/`WIT`, `UTC`, selisih jam bulat (`GMT+7`, `UTC-5`), atau nama lengkap (`Asia/Singapore`); huruf besar/kecil bebas, isian yang tidak dikenal ditanya ulang |

Lalu:

| Langkah | Isi |
|---|---|
| 1 | Matikan login password SSH dulu (masih port 22, root tetap bisa dengan key), pasang zona waktu (sebelum layanan lain menulis log, supaya log memakai satu zona), tunggu apt bebas, update sistem, pasang `needrestart` dan (kalau perintah `last` belum ada, mis. Debian 13) `wtmpdb`. Kalau butuh reboot: reboot, login root, jalankan ulang |
| 2 | Buat user + password (untuk sudo), salin key root (tanpa opsi `command=` cloud-init; kalau key lebih dari satu, kamu memilih), tegakkan izin `~/.ssh` |
| 3 | **Uji login user di port 22** dari terminal baru di PC |
| 4 | Swap |
| 5 | UFW: port 22 (sementara) + port baru, rate-limit, whitelist opsional. Debian: `ptrace_scope` dan `kptr_restrict` dinyalakan seperti bawaan Ubuntu |
| 6 | Hardening SSH: listen di port 22 **dan** port baru (dua tahap); hanya user baru yang boleh login SSH (`AllowUsers`); `yes` untuk login password/root di file SSH lain (mis. `50-cloud-init.conf`, `PermitRootLogin yes` dari provider) jadi `no`, cloud-init dicegah menyalakan login password lagi |
| 7 | **Uji login user di port baru** dari terminal baru di PC |
| 8 | Konfigurasi akhir (hanya port baru), tutup port 22 |
| 9 | fail2ban + uji ban dan uji deteksi login gagal |
| 10 | **Konfirmasi**, lalu nonaktifkan key root |
| 11 | Update keamanan otomatis; `needrestart` me-restart otomatis layanan yang masih memakai library lama (di Debian diatur script; reboot untuk kernel tetap manual) |
| 12 | Verifikasi akhir dengan `cek-keamanan.sh` |

**Di langkah 3 dan 7** script berhenti dan meminta kamu menguji dari PC:

```bash
ssh -p PORT USER@IP-VPS          # (langkah 3: tanpa -p, port 22)
sudo true && echo SUDO OK
```

Biarkan sesi uji itu **terbuka**, lalu jawab `ya`. Jawaban saja tidak cukup:
script memeriksa log sistem bahwa user itu benar-benar login dengan key di
port yang diuji dan menjalankan `sudo true`. Uji "root harus ditolak"
(`ssh -p PORT root@IP-VPS`) cukup **sekali**: tiap percobaan dihitung
kegagalan oleh fail2ban.

**Kalau uji port baru gagal** (biasanya firewall panel belum membuka port
itu): jawab `tidak`. Port 22 tetap bisa dipakai (`ssh USER@IP-VPS`); perbaiki
penyebabnya lalu jalankan ulang script dengan **port yang sama**.

Pengaman lain:

- Setiap perubahan SSH divalidasi (`sshd -t`, nilai efektif `sshd -T`, port
  benar-benar listen). Gagal -> konfigurasi dikembalikan, script berhenti.
  Rollback tidak pernah menghapus hardening.
- Status tiap aksi tampil `[✓] BERHASIL` / `[✗] GAGAL`; kalau berhenti, alasannya
  ditulis di baris `BERHENTI`.
- Menjalankan ulang aman: langkah yang sudah beres dilewati. Mengganti port
  atau user utama setelah setup selesai ditolak (bisa mengunci); user yang
  kamu tambahkan sendiri di baris `AllowUsers` dipertahankan. Kalau
  `00-hardening.conf` berbeda dari versi script ini (versi lama, atau diubah
  tangan), run ulang lewat transisi + uji login langkah 7 lagi.
- **User bawaan cloud** (`ubuntu`/`debian`/`admin`, dibuat sebagian provider
  dengan key-mu dan sering dengan sudo tanpa password): mulai langkah 6
  `AllowUsers` menolak login SSH mereka; script menyebutkannya di langkah 0.
  Sudo tanpa password (`NOPASSWD`) miliknya tidak diubah script:
  `cek-keamanan.sh` menandainya `AWAS` beserta cara memperbaikinya.
  - Fitur "SSH lewat browser" provider yang login dengan user bawaan (mis. EC2
    Instance Connect, SSH-in-browser GCP) ikut tertutup. Console VNC/serial
    tidak terpengaruh karena tidak lewat SSH.
  - Hapus sesi tersimpan di klien (MobaXterm, Dolphin, VS Code, rsync) yang
    masih memakai root atau user bawaan: tiap percobaannya dihitung login
    gagal dan bisa membuat IP-mu ke-ban.
- **Login password/root di file provider:** `PasswordAuthentication yes` di
  `50-cloud-init.conf`, atau `PermitRootLogin yes` yang ditambahkan provider
  di `sshd_config`, sebenarnya sudah kalah oleh `00-hardening.conf`, tapi
  aktif lagi kalau file itu hilang, dan di dalam blok `Match` tetap berlaku
  (tidak terlihat di `sshd -T`). Script mengubahnya jadi `no` (di blok
  `Match` juga `PermitRootLogin prohibit-password` dkk.) dan memasang
  `ssh_pwauth: false` untuk cloud-init, supaya tidak ditulis ulang saat
  cloud-init menganggap VPS sebagai instance baru.
- **Image Vultr (Debian 13):** vendor-data provider berisi `ssh_pwauth: true`
  yang mengalahkan file di `/etc/cloud` (script menampilkannya sebagai info);
  kalau cloud-init menganggap instance baru, `50-cloud-init.conf` bisa ditulis
  `yes` lagi, tapi sshd tetap `no` karena `00-hardening.conf` dibaca lebih
  dulu, dan `cek-keamanan.sh` menandainya. Image juga memasang
  `pam_pwquality` dengan `enforce_for_root` (password berbasis kata kamus
  ditolak), dan user bawaan `linuxuser` (password terkunci, grup `sudo`, tidak
  ada di `AllowUsers` jadi tidak bisa login SSH); hapus kalau tidak dipakai:
  `sudo deluser --remove-home linuxuser`.
- **Whitelist IP (opsional):** IP yang sedang kamu pakai bisa dibebaskan dari
  rate-limit UFW dan ban fail2ban, berguna untuk SFTP dari file manager
  (Dolphin dsb.) yang membuka banyak koneksi sekaligus. IP VPN biasanya dipakai
  bersama banyak orang; mereka ikut lolos (login tetap wajib key). Ketik `-`
  kalau tidak mau. Saat run ulang, whitelist lama yang berbeda ditampilkan dan
  script bertanya apakah mau dicabut (dari UFW dan fail2ban).

## 4. Setelah selesai

```bash
ssh -p PORT USER@IP-VPS
cat ~/security-vps-log/*.log                     # log semua run, tanpa sudo
sudo reboot                                    # lalu login lagi:
cd ~/security-vps && sudo -v && ./cek-keamanan.sh; echo "EXIT=$?"
```

Hasil harus `0 AWAS` (`EXIT=0`). Repo ikut disalin ke `~/security-vps` (milik
user), dan log tiap run tersimpan di `/root/security-vps-log/` + salinannya di
`~/security-vps-log/`.

Lalu:

- **Firewall panel provider:** hapus aturan port 22, sisakan hanya TCP port
  SSH baru (IPv4 + IPv6). Firewall panel memblok sebelum paket sampai ke VPS,
  jadi tetap melindungi walau UFW bermasalah; pakai bersama UFW + fail2ban.
  Jangan batasi sumbernya ke IP VPN (IP berganti -> terkunci). Kalau suatu saat
  ganti port SSH, ubah di panel **dulu**.
- **Klien SSH di PC** (`~/.ssh/config`):

  ```
  Host nama-vps-bebas
      HostName IP-VPS
      User USER
      Port PORT
      IdentityFile ~/.ssh/id_ed25519
      IdentitiesOnly yes
      AddKeysToAgent yes
  ```

  Nama `Host` bebas; login cukup `ssh nama-vps-bebas`. Tanpa config:
  `ssh -p PORT -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes USER@IP-VPS`.
  `~/.ssh/id_ed25519` adalah nama default OpenSSH; ganti kalau key privat di
  PC-mu bernama lain. `IdentitiesOnly` membuat ssh hanya menawarkan key itu:
  terlalu banyak key di agent berakhir "Too many authentication failures", yang
  dihitung login gagal oleh fail2ban.

  Hapus sesi `root` lama di klien SSH-mu: percobaan login root yang terus
  ditolak bisa membuat IP-mu sendiri ke-ban.
- Aplikasi web sebaiknya listen di `127.0.0.1` dan diakses lewat tunnel SSH
  (`ssh -L 8080:127.0.0.1:8080 nama-vps-bebas`), supaya tidak perlu membuka port lain.
- **Docker melewati UFW** (kedua mode): port yang dibuka dengan `-p` diatur
  Docker lewat aturan firewall-nya sendiri, jadi bisa terbuka ke internet walau
  UFW menolak semua koneksi masuk. Selalu tulis `127.0.0.1` di depannya:

  ```bash
  docker run -p 127.0.0.1:8080:80 ...   # aman: hanya dari VPS itu sendiri
  docker run -p 8080:80 ...             # JANGAN: terbuka ke internet
  ```

  Di `docker-compose.yml`: `"127.0.0.1:8080:80"`, bukan `"8080:80"`. Setelah
  memasang aplikasi, jalankan `cek-keamanan.sh` lagi: port seperti itu umumnya
  muncul sebagai AWAS di "Port yang terbuka ke luar". Firewall panel provider
  yang menutup port lain juga menahannya.

## 5. Pemeriksaan rutin dan update

```bash
cd ~/security-vps && sudo -v && ./cek-keamanan.sh   # mis. sebulan sekali
sudo fail2ban-client status sshd
sudo grep -E ' Ban | Unban ' /var/log/fail2ban.log | tail -20
last -n 10 -a                                          # kalau tidak ada: sudo apt install wtmpdb
```

Perhatikan "Login 7 hari terakhir": semua login harus memakai key-mu, dari IP
yang kamu kenali.

`cek-keamanan.sh` memeriksa (mode publik; mode tailscale lihat
[bagian 7](#7-mode-tailscale)): root/password login mati (juga tidak ada `yes`
tersisa di file SSH lain), `AllowUsers` (atau `AllowGroups`), keepalive, izin key,
key di `authorized_keys2` (juga dibaca sshd; setup tidak pernah mengisinya),
sudo tanpa password hanya untuk root, aturan UFW (hanya port SSH), port 22
tertutup, port yang terbuka ke luar, jail fail2ban aktif dengan port yang benar
dan **deteksinya terbukti**, riwayat ban bertingkat, update, serta kernel dan
layanan yang masih memakai versi lama (`needrestart -b`, hanya membaca).
Percobaan login gagal dihitung per koneksi, tanpa uji dari localhost. Kode
keluar: `0` semua OK, `1` ada AWAS, `2` bagian root dilewati (lupa `sudo -v`),
`3` AWAS hanya soal reboot (kernel baru, atau layanan yang masih memakai
library lama).

Memperbarui script di VPS yang sudah di-setup:

```bash
cd ~/security-vps && git pull
sudo bash setup.sh        # opsional; jawab port yang SAMA, langkah yang beres dilewati
```

## 6. Kalau terjadi masalah

| Masalah | Penyelesaian (lewat web console provider kalau SSH tidak bisa) |
|---|---|
| Port baru tidak bisa dihubungi | Cek firewall panel provider dulu (port diizinkan?), lalu `sudo ss -tlnp`, `sudo ufw status` |
| Terkunci, SSH tidak bisa | Console sebagai root: `ufw allow 22/tcp`, `sed -i 's/^Port .*/Port 22/' /etc/ssh/sshd_config.d/00-hardening.conf`, lalu Ubuntu `systemctl daemon-reload && systemctl restart ssh.socket` / Debian `systemctl restart ssh`. **Jangan** hapus `00-hardening.conf` (default provider bisa berarti root + password aktif lagi) |
| IP sendiri ke-ban | `sudo fail2ban-client unban IP-KAMU`; alasannya: `sudo grep IP-KAMU /var/log/fail2ban.log` |
| `sshd -t` error | Jangan restart apa pun; perbaiki file yang disebut di pesan error |
| `BAD PASSWORD: ... dictionary check` saat isi password | Image memasang `pam_pwquality` (mis. Vultr). Pakai passphrase beberapa kata acak atau password dari password manager; script mengulang sampai berhasil |
| Lupa password sudo user | Console provider sebagai root: `passwd USER` |
| User baru (mis. `deploy`) ditolak SSH padahal key benar | `AllowUsers`: tambahkan namanya di baris `AllowUsers` di `/etc/ssh/sshd_config.d/00-hardening.conf`, lalu `sudo sshd -t && sudo systemctl reload ssh`. Log: `User deploy ... not listed in AllowUsers`. Run ulang `setup.sh` mempertahankan user tambahan ini |
| `AWAS` sudo tanpa password (`NOPASSWD`) | Biasanya user bawaan cloud di `/etc/sudoers.d/90-cloud-init-users`. Hapus barisnya: `sudo visudo -f FILE`; user yang tidak dipakai: `sudo deluser --remove-home NAMA` (setelah login user-mu + sudo terbukti) |
| Script berhenti di tengah | Baca baris `BERHENTI` dan log (`/root/security-vps-log/`), perbaiki, jalankan ulang |
| `AWAS` perlu reboot / layanan masih memakai library lama | `sudo needrestart -r a` me-restart layanan yang aman di-restart; sisanya (mis. `dbus`, `systemd-logind`) dan kernel baru: `sudo reboot`, lalu jalankan `cek-keamanan.sh` lagi |
| Mode tailscale: SSH lewat tailnet tidak bisa | Lihat [bagian 7](#7-mode-tailscale), "Kalau tailnet bermasalah" |

## 7. Mode Tailscale

SSH hanya bisa dicapai lewat tailnet: **nol port masuk dari internet**, termasuk
UDP 41641 (koneksi langsung Tailscale tetap jalan lewat NAT traversal, atau
lewat relay DERP). Di interface `tailscale0` UFW hanya mengizinkan port SSH.
Khusus VPS baru; VPS yang sudah di-setup mode publik tetap mode publik.

**Sebelum mulai**, selain [bagian 1](#1-sebelum-mulai):

- PC/HP admin sudah terhubung ke tailnet.
- Policy tailnet (admin console > Access controls) mengizinkan akunmu memasang
  tag VPS. Script tidak mengubah policy; contoh (ganti `EMAIL-ANDA`):

  ```json
  "groups":    { "group:admin": ["EMAIL-ANDA"] },
  "tagOwners": { "tag:server": ["group:admin"] },
  "grants":    [{ "src": ["group:admin"], "dst": ["tag:server"], "ip": ["*"] }]
  ```

  Tidak ada grant dengan `src: tag:server`: VPS tidak bisa memulai koneksi ke
  rumah, PC, atau HP, tapi tetap bisa di-SSH dari perangkat admin.

**Perbedaan alur** dengan mode publik:

| Langkah | Mode tailscale |
|---|---|
| 0 | Tanya tag (default `tag:server`, beberapa dipisah koma). Port SSH selalu **22** (tidak ditanya, tanpa pindah port: SSH tidak terlihat dari internet, jadi port lain tidak menambah keamanan). Whitelist IP tidak ditanya |
| 4b | Pasang Tailscale dari repo apt resminya (`pkgs.tailscale.com`, tanpa `curl \| sh`), `tailscale up --advertise-tags=TAG --accept-dns=false --ssh=false`: buka URL login yang tampil di browser (Device Approval aktif: Approve VPS di admin console, Machines; script menunggu). Auth key tidak dipakai/disimpan. Diperiksa: Running, tag sesuai, `tailscaled` aktif saat boot, key expiry mati (node ber-tag biasanya otomatis), Tailscale SSH mati, shields-up mati |
| 5 | UFW: 22/tcp publik **sementara** (sesi setup masih lewat internet) + `allow in on tailscale0` untuk port SSH |
| 7 | Uji login lewat tailnet: `ssh USER@NAMA-MAGICDNS-VPS`. Script memeriksa log bahwa login datang dari IP tailnet (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) ke alamat `tailscale0` |
| 8 | Hapus aturan 22/tcp publik: tidak ada port masuk dari internet |
| 9 | fail2ban dilewati otomatis |
| 11 | Paket `tailscale` ikut update otomatis (`/etc/apt/apt.conf.d/52unattended-tailscale`) |

Tidak dipakai, dengan sengaja: Tailscale SSH (`--ssh`, melewati sshd sehingga
`AllowUsers`, key-only, dan log tidak berlaku), `ListenAddress 100.x` di sshd
(saat boot sshd bisa start sebelum `tailscale0` punya IP, lalu gagal bind).

**Verifikasi** dari PC yang terhubung ke tailnet (juga ditampilkan di akhir
script):

```bash
tailscale ping NAMA-MAGICDNS-VPS          # atau IP 100.x VPS
nmap -Pn -p 1-65535 NAMA-MAGICDNS-VPS
ssh USER@IP-VPS                           # dari luar tailnet: harus timeout
```

- `tailscale ping`: `via DERP(...)` = lewat relay, `via IP:port` = langsung.
  Keduanya normal (info).
- `nmap`: yang terbuka port SSH dan satu port acak milik `tailscaled`
  (*peerapi*, listen di IP Tailscale saja; cek: `sudo ss -tlnp | grep PORT`).
  Port lain *closed*, bukan *filtered*: rantai netfilter `ts-input` milik
  Tailscale menerima lalu lintas `tailscale0` sebelum UFW, jadi **aturan UFW
  tidak menyaring lalu lintas tailnet**; pembatasnya policy tailnet (hanya
  `group:admin`). Dari internet tetap diblokir UFW. Akibatnya aplikasi yang
  listen di `0.0.0.0` bisa dicapai perangkat admin di tailnet: tetap pakai
  `127.0.0.1` (lihat Akses aplikasi). Port lain yang terbuka dicatat sebagai
  info, bukan masalah keamanan.

`cek-keamanan.sh` di mode ini memeriksa: tidak ada aturan UFW publik, di
`tailscale0` hanya port SSH, socket `tailscaled` dikenali (bukan AWAS), node
Running dengan tag yang benar, key expiry dan Tailscale SSH mati, paket
`tailscale` ikut update otomatis, web client Tailscale (port 5252) mati. Login
dari IP publik ditampilkan sebagai info (wajar selama setup). Konfigurasi
Tailscale Serve/Services ditampilkan sebagai info (daftar service dan
endpoint-nya); **Funnel** (aplikasi dibuka ke internet publik lewat relay
Tailscale, melewati UFW) ditandai AWAS.

### Akses aplikasi (opsional, di luar hardening)

Script tidak memasang apa pun untuk ini. Untuk membuka aplikasi web hanya ke
tailnet tanpa membuka port tambahan, pakai Tailscale Services (urutan sama
dengan panduan resmi Tailscale; teruji, lihat akhir bagian):

1. Aplikasi listen di `127.0.0.1` saja (tidak terlihat dari internet maupun
   langsung dari tailnet).
2. Admin console, Services, **Define a Service**: nama `NAMA`, endpoint
   `tcp:443`. Lakukan sebelum langkah 3; kalau terbalik, host tidak muncul di
   console sampai `tailscaled` di VPS di-restart.
3. Di VPS (host sudah ber-tag dari langkah 4b):

   ```bash
   sudo tailscale serve --service=svc:NAMA --https=443 127.0.0.1:PORT
   ```

   Pesan "approval from an admin is required" memang selalu muncul.
4. Admin console, halaman Service `NAMA`, tab Hosts: dalam 1-2 menit host
   tampil "Needs approval"; klik **Approve**.
5. Dari PC: `curl https://NAMA.NAMA-TAILNET.ts.net/`. Timeout di menit-menit
   pertama itu wajar; tunggu beberapa menit (teruji: sekitar 3 menit, tanpa
   restart).

UFW tidak perlu diubah: Service punya IP tailnet sendiri, dan lalu lintas
tailnet tidak disaring UFW (lihat hasil `nmap` di atas). Jangan menambah aturan
`tailscale0` selain port SSH; `cek-keamanan.sh` menandainya AWAS.

Teruji (UpCloud Ubuntu 24.04 dan Vultr Debian 13, Tailscale 1.106,
`http.server` di `127.0.0.1:8080`): `curl` lewat nama Service berhasil tanpa
aturan UFW tambahan. `nmap` ke nama Service:
443 *open*, 8080 *filtered*; ke nama mesin: 443 dan 8080 *closed* (serve hanya
melayani IP Service, aplikasi tidak terlihat di IP mesin). `cek-keamanan.sh`
tetap 0 AWAS dan menampilkan endpoint Service sebagai info.

Keterangan policy saat uji (pemakaian pribadi pemilik): `group:admin` hanya
perangkat fisik admin (PC, HP, router), dengan grant ke `"dst": ["*"]`. VPS
ber-tag `tag:server` bukan milik admin dan tidak punya grant sebagai `src`,
jadi VPS tidak bisa memulai koneksi ke perangkat admin; IP Service juga hanya
menerima koneksi masuk. Dengan grant hanya ke `"dst": ["tag:server"]` (contoh
di bagian ini), akses ke Service belum diuji: Service punya IP sendiri,
terpisah dari IP VPS.

Membersihkan Service: `sudo tailscale serve drain svc:NAMA`, lalu `sudo
tailscale serve clear svc:NAMA`; hapus Service di admin console kalau tidak
dipakai lagi.

**Kalau tailnet bermasalah** (tailscaled mati, akun Tailscale bermasalah), SSH
tidak bisa dicapai. Lewat web console provider sebagai root:

| Masalah | Penyelesaian |
|---|---|
| `tailscaled` mati / node logout | `systemctl restart tailscaled`, `tailscale status`; kalau perlu login ulang: `tailscale up --advertise-tags=tag:server --accept-dns=false --ssh=false` |
| Butuh SSH publik sementara | `ufw limit 22/tcp` (izinkan juga di firewall panel), perbaiki tailnet, lalu `ufw delete limit 22/tcp` |
| Ganti tag | `tailscale up --force-reauth --advertise-tags=TAG --accept-dns=false --ssh=false`, lalu ubah `TAGS=` di `/etc/security-vps/mode` |
