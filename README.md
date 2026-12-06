# GameVault - Secure Game Release & Publishing Management System

GameVault adalah aplikasi web manajemen publikasi dan rilis game indie tercontainerisasi dengan antarmuka bergaya **itch.io**, dibangun menggunakan **Python 3.12, Flask, SQLite, dan Docker** serta menerapkan kontrol keamanan *end-to-end* (Authentication, RBAC, Least Privilege, Secret Management, dan Container Hardening).

---

## Arsitektur & Struktur Proyek

```text
gamevault/
├── app.py                  # Aplikasi utama Flask, RBAC, upload/download, logging, & SQLite
├── requirements.txt        # Dependensi Python minimal (Flask==3.1.0)
├── Dockerfile              # Multi-control hardened image (python:3.12-slim + non-root user)
├── .dockerignore           # Pengecualian secret, database lokal, dan file dev
├── .gitignore              # Pengecualian .env dan data/ dari Git repository
├── .env.example            # Template environment variable (nilai kosong)
├── static/
│   ├── icon.svg            # Aset ikon UI GameVault
│   └── style.css           # Stylesheet bergaya itch.io
└── templates/
    ├── base.html           # Layout utama, navbar, & flash auto-dismiss (3 detik)
    ├── login.html          # Halaman login bergaya itch.io
    ├── dashboard.html      # Halaman Browse Games (RBAC-filtered)
    ├── game_detail.html    # Halaman detail rilis, verifikasi SHA-256, & unduhan aman
    ├── admin.html          # Creator Dashboard (khusus ADMIN)
    ├── form_game.html      # Form Create/Edit rilis game (.zip + cover image)
    └── 403.html            # Halaman HTTP 403 Access Denied
```

---

## Fitur Utama

1. **Authentication & Session Security (`/login`, `/logout`):**
   - Password disimpan dalam bentuk hash menggunakan `werkzeug.security.generate_password_hash` dan diverifikasi dengan `check_password_hash`.
   - Cookie sesi mengaktifkan `SESSION_COOKIE_HTTPONLY = True` dan `SESSION_COOKIE_SAMESITE = "Lax"`.
   - Mendukung konfigurasi akun tambahan dari `.env` melalui `EXTRA_USERS`.
2. **Browse Games Dashboard (`/dashboard`) & Detail Rilis (`/games/<id>`):**
   - Pencarian (`?q=`) dan filter berdasarkan genre serta status rilis, lengkap dengan gambar sampul dan verifikasi digest `SHA-256`.
   - **Least Privilege:** Role `USER` hanya dapat melihat dan mengunduh rilis berstatus `Published` (`WHERE status = 'Published'`); rilis `Draft` tidak pernah dikembalikan dari database untuk `USER`.
3. **Creator Dashboard & CRUD (`/admin`, `/admin/add`, `/admin/edit/<id>`, `/admin/delete/<id>`):**
   - Dilindungi oleh decorator `@login_required`, `@admin_required`, dan token CSRF.
   - Mendukung unggah paket `.zip` langsung (validasi arsip ZIP + perhitungan `SHA-256` otomatis, maks. 250 MB) atau URL eksternal, serta unggah gambar sampul (`PNG`, `JPG`, `WEBP`, `GIF` dengan validasi *magic bytes*, maks. 10 MB).
   - Jika `USER` mengakses endpoint admin, detail `Draft`, maupun file unduhan/sampul `Draft`, server langsung mengembalikan **HTTP 403** (`403.html`).
4. **Zero-Trust Security Logging (`stdout`):**
   - Mencatat `LOGIN SUCCESS`, `LOGIN FAILED`, `LOGOUT`, `ACCESS DENIED (403)`, `DOWNLOAD`, dan `ADMIN ACTION` (`CREATE`, `UPDATE`, `DELETE`) dengan timestamp UTC ke `stdout`.

---

## Screenshot Aplikasi

### 1. Halaman Login
Tampilan halaman login bergaya itch.io dengan autentikasi sesi `HttpOnly`.

![Halaman Login](screenshot/login.png)

### 2. Dashboard Admin (`/dashboard` - Role `ADMIN`)
Admin dapat melihat seluruh rilis game (baik `Published` maupun `Draft`), mengakses menu **Creator Dashboard** & **Upload Game**, serta mengelola rilis.

![Dashboard Admin](screenshot/dashboard-admin.png)

### 3. Dashboard User (`/dashboard` - Role `USER` / Least Privilege)
Penerapan *Least Privilege*: akun `USER` hanya dapat melihat rilis berstatus `Published`, filter status terkunci ke `Published Only`, dan menu admin disembunyikan.

![Dashboard User RBAC](screenshot/dashboard-user-rbac.png)

### 4. Akses Ditolak (`HTTP 403 Access Denied`)
Saat `USER` mencoba mengakses halaman atau endpoint admin secara langsung via URL (`/admin` atau `/admin/add`), server menolak dengan **HTTP 403** dan mencatat kejadian ke log keamanan.

![Akses Ditolak 403](screenshot/access-denied-403.png)

### 5. Creator Dashboard (`/admin`)
Panel manajemen khusus `ADMIN` yang menampilkan ringkasan statistik (*Total Releases*, *Published*, *Drafts*) serta tabel aksi **View**, **Edit**, dan **Delete**.

![Creator Dashboard](screenshot/creator-dashboard.png)

### 6. Form Upload / Tambah Rilis Game (`/admin/add`)
Form pembuatan/pembaruan rilis game yang mendukung unggah gambar sampul dan paket `.zip` langsung dengan perhitungan checksum `SHA-256` otomatis.

![Upload Game](screenshot/upload-game.png)

### 7. Halaman Detail Rilis (`/games/<id>`)
Menampilkan banner sampul, catatan rilis, digest `SHA-256` untuk verifikasi integritas paket, dan tombol unduhan aman berproteksi RBAC (`/download/<id>`).

![Detail Rilis Game](screenshot/game-detail.png)

---

## Cara Menjalankan dengan Docker

1. Salin `.env.example` menjadi `.env` dan isi nilai kredensial:
   ```bash
   cp .env.example .env
   ```
   Variabel wajib:
   - `FLASK_SECRET_KEY`
   - `ADMIN_USERNAME`
   - `ADMIN_PASSWORD`
   - `USER_USERNAME`
   - `USER_PASSWORD`

   Variabel opsional:
   - `EXTRA_USERS` - Akun tambahan dipisahkan koma dengan format `username:password:ROLE` (`USER` atau `ADMIN`), misalnya:
     `EXTRA_USERS=player2:Pass2#2026!:USER,editor1:Pass3#2026!:ADMIN`

2. Build Docker Image:
   ```bash
   docker build -t gamevault-app .
   ```

3. Jalankan Container:
   ```bash
   docker run -d --name gamevault-container -p 5000:5000 --env-file .env gamevault-app
   ```

4. Akses melalui browser:
   ```text
   http://localhost:5000
   ```

---

## Security Audit Matrix

| No | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|----|-------|--------|---------------|------|------------------|--------|
| 1 | User Account | Credential theft / brute force | Password plaintext atau lemah | High | Password hashing (`werkzeug.security`) + cookie `HttpOnly`/`SameSite=Lax` & logging | Fixed |
| 2 | Database (`games`) | Unauthorized access / data leakage | Tidak ada otorisasi per peran | High | RBAC (`ADMIN` vs `USER`) & query filter `WHERE status = 'Published'` | Fixed |
| 3 | Source Code | Secret leakage | Password/secret ditulis hard-code | High | Environment variables (`os.environ.get`) + `.env.example` + `.gitignore`/`.dockerignore` | Fixed |
| 4 | Container Runtime | Privilege escalation | Container berjalan sebagai `root` | Medium | Base image `python:3.12-slim` + non-root user `appuser` (UID 1000) | Fixed |
| 5 | Admin Endpoints | Unauthorized operation & CSRF | Akses endpoint admin tanpa kontrol peran | High | `@login_required`, `@admin_required` (HTTP 403), & CSRF token | Fixed |
| 6 | File Assets (`.zip` & Cover) | Malicious upload, XSS, & akses Draft | Ekstensi palsu & file unduhan terbuka langsung | High | Validasi `zipfile.is_zipfile()`, cek *magic bytes* gambar (tolak SVG), & RBAC `/download`/`/covers` | Fixed |

---

## Zero Trust Mini Analysis

- **Authentication:** Setiap pengguna wajib terautentikasi via `/login` sebelum mengakses route aplikasi (`/dashboard`, `/games/<id>`, `/download/<id>`, `/covers/<id>`, `/admin/*`).
- **Authorization:** Setiap request ke endpoint sensitif diverifikasi ulang di server menggunakan `@admin_required` dan pemeriksaan kepemilikan status rilis (`Published` vs `Draft`).
- **Least Privilege:** Akun `USER` hanya memperoleh akses *read-only* terhadap rilis `Published`, sedangkan proses container dijalankan sebagai `appuser` (non-root) dengan image minimalis `python:3.12-slim`.
- **Verification:** Input form divalidasi (URL `http/https`, panjang field, status valid, dan checksum SHA-256 64-hex), upload `.zip` & gambar sampul diverifikasi integritas/formatnya, ditambah proteksi CSRF token serta header keamanan HTTP (`X-Content-Type-Options`, `X-Frame-Options`).
- **Monitoring/Logging:** Seluruh event autentikasi, penolakan akses (`403`), unduhan, dan perubahan data admin dicatat secara real-time ke `stdout` agar dapat diaudit lewat `docker logs gamevault-container`.
