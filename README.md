# GameVault - Secure Game Release & Publishing Management System

GameVault adalah aplikasi web manajemen publikasi dan rilis game indie tercontainerisasi dengan antarmuka bergaya **itch.io**, dibangun menggunakan **Python 3.12, Flask, SQLite, dan Docker** serta menerapkan kontrol keamanan *end-to-end* (Authentication, RBAC, Least Privilege, Secret Management, dan Container Hardening).

---

## Arsitektur & Struktur Proyek

```text
gamevault/
├── app.py                  # Aplikasi utama Flask, RBAC, logging, & SQLite
├── requirements.txt        # Dependensi Python minimal (Flask==3.1.0)
├── Dockerfile              # Multi-control hardened image (python:3.12-slim + non-root user)
├── .dockerignore           # Pengecualian secret, database lokal, dan file dev dari build context
├── .gitignore              # Pengecualian .env dan data/ dari Git repository
├── .env.example            # Template environment variable (nilai kosong)
├── icon.svg                # Ikon GameVault bergaya storefront indie
├── static/
│   ├── icon.svg            # Aset ikon UI
│   └── style.css           # Stylesheet bergaya itch.io
└── templates/
    ├── base.html           # Layout utama & navbar
    ├── login.html          # Halaman login bergaya itch.io
    ├── dashboard.html      # Halaman Browse Games (RBAC-filtered)
    ├── game_detail.html    # Halaman detail rilis & verifikasi SHA-256
    ├── admin.html          # Creator Dashboard (khusus ADMIN)
    ├── form_game.html      # Form Create/Edit rilis game (khusus ADMIN)
    └── 403.html            # Halaman HTTP 403 Access Denied
```

---

## Fitur Utama

1. **Authentication & Session Security (`/login`, `/logout`):**
   - Password disimpan dalam bentuk hash menggunakan `werkzeug.security.generate_password_hash` dan diverifikasi dengan `check_password_hash`.
   - Cookie sesi mengaktifkan `SESSION_COOKIE_HTTPONLY = True` dan `SESSION_COOKIE_SAMESITE = "Lax"`.
2. **Browse Games Dashboard (`/dashboard`):**
   - Pencarian dan filter berdasarkan genre serta status rilis.
   - **Least Privilege:** Role `USER` hanya dapat melihat rilis berstatus `Published` (`WHERE status = 'Published'`); rilis `Draft` tidak pernah dikembalikan dari database untuk `USER`.
3. **Creator Dashboard & CRUD (`/admin`, `/admin/add`, `/admin/edit/<id>`, `/admin/delete/<id>`):**
   - Dilindungi oleh decorator `@login_required` dan `@admin_required` serta token CSRF.
   - Jika `USER` mengakses endpoint admin atau rilis `Draft`, server langsung mengembalikan **HTTP 403** (`403.html`).
4. **Zero-Trust Security Logging (`stdout`):**
   - Mencatat `LOGIN SUCCESS`, `LOGIN FAILED`, `LOGOUT`, `ACCESS DENIED (403)`, dan `ADMIN ACTION` (`CREATE`, `UPDATE`, `DELETE`) dengan timestamp UTC ke `stdout`.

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
| 1 | User Account | Credential theft / brute force | Password plaintext atau lemah | High | Password hashing (`werkzeug.security`) + validasi login & logging | Fixed |
| 2 | Database (`games`) | Unauthorized access / data leakage | Tidak ada otorisasi per peran | High | RBAC (`ADMIN` vs `USER`) & query filter `WHERE status = 'Published'` | Fixed |
| 3 | Source Code | Secret leakage | Password/secret ditulis hard-code | High | Environment variables (`os.environ.get`) + `.env.example` + `.gitignore`/`.dockerignore` | Fixed |
| 4 | Container Runtime | Privilege escalation | Container berjalan sebagai `root` | Medium | Base image `python:3.12-slim` + non-root user `appuser` (UID 1000) | Fixed |
| 5 | Admin Endpoints | Unauthorized operation & CSRF | Akses endpoint admin tanpa kontrol peran | High | `@login_required`, `@admin_required` (HTTP 403), & CSRF token | Fixed |

---

## Zero Trust Mini Analysis

- **Authentication:** Setiap pengguna wajib terautentikasi via `/login` sebelum mengakses route aplikasi (`/dashboard`, `/games/<id>`, `/admin/*`).
- **Authorization:** Setiap request ke endpoint sensitif diverifikasi ulang di server menggunakan `@admin_required` dan pemeriksaan kepemilikan status rilis (`Published` vs `Draft`).
- **Least Privilege:** Akun `USER` hanya memperoleh akses *read-only* terhadap rilis `Published`, sedangkan proses container dijalankan sebagai `appuser` (non-root) dengan image minimalis `python:3.12-slim`.
- **Verification:** Input form divalidasi (URL `http/https`, panjang field, status valid, dan checksum SHA-256 64-hex), ditambah proteksi CSRF token serta header keamanan HTTP (`X-Content-Type-Options`, `X-Frame-Options`).
- **Monitoring/Logging:** Seluruh event autentikasi, penolakan akses (`403`), dan perubahan data admin dicatat secara real-time ke `stdout` agar dapat diaudit lewat `docker logs gamevault-container`.
