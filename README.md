# VortexAIO Pro v2.0

![Version](https://img.shields.io/badge/Version-v2.0-FF00FF?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Termux%20(Non--Root)-00C853?style=for-the-badge&logo=linux&logoColor=white)
![UI](https://img.shields.io/badge/TUI-Rich%20Neon-00E5FF?style=for-the-badge)

**VortexAIO Pro v2.0** adalah *All-in-One (AIO) Penetration Testing & Bug Bounty CLI Framework* berbasis Python 3 yang dirancang modular, patuh terhadap *scope* & *rate-limit*, dan berjalan lintas-platform di **Kali Linux** maupun **Android Termux (Non-Root)**.

Dengan antarmuka terminal neon (`rich`) dan **Human-Readable Vulnerability Translator**, setiap hasil pemindaian mentah diterjemahkan menjadi ringkasan risiko berbahasa Indonesia (`KRITIS`, `TINGGI`, `SEDANG`, `RENDAH`, `INFO`) beserta penjelasan dampak dan rekomendasi mitigasi praktis.

---

## Ringkasan Fitur v2.0

| Fitur | Modul / Utilitas | Ringkasan Kemampuan |
| :--- | :--- | :--- |
| **Session & Compliance Manager** | `utils/config.py`, Menu `[S]` | Mengelola profil global **Normal / Stealth / Paranoid** (rate-limit, concurrency, delay), custom auth header (`Cookie`, `Authorization Bearer`, `X-Bug-Bounty`, `User-Agent`), serta integrasi proxy lokal **Burp Suite / Caido** (`.vortex_session.json`). |
| **Scope Guard** | `SESSION.is_in_scope()` | Validasi target otomatis menggunakan aturan *wildcard* **In-Scope** & **Out-of-Scope** sebelum mengirim trafik pada modul aktif, harvester, pipeline, dan bounty pro. |
| **Auto-WAF/CDN Fingerprint & Auto-Stealth** | `utils/waf.py` | Deteksi pasif signature 8 provider WAF/CDN (Cloudflare, Akamai, AWS WAF/CloudFront, Imperva, Sucuri, Fastly, ModSecurity, F5 BIG-IP). Pada **Deep Pipeline v2**, jika WAF terdeteksi dan sesi masih `NORMAL`, mode otomatis diturunkan ke `STEALTH`. |
| **Deep Harvester & OWASP URL Classifier** | `modules/harvester.py`, `utils/classifier.py`, Menu `[H]` | Integrasi `katana`, `gau`, dan `arjun` plus mesin klasifikasi offline yang membuang aset statis, melakukan deduplikasi, dan memilah URL ke 8 kategori (`all_clean`, `js_files`, `api_endpoints`, `sqli`, `xss`, `ssrf_redirect`, `lfi`, `idor`). |
| **JS Bundle Secret-Leak & Route Auditor** | `modules/harvester.py` | Analisis statis bundle `.js` untuk mengekstrak rute API internal, mendeteksi referensi `.js.map` terbuka, serta mengidentifikasi kebocoran secret/token (AWS, Google API, Stripe, JWT, Slack, GitHub, Private Key) dengan *masking* aman di terminal. |
| **Hardened Target Audit (Bounty Pro)** | `modules/bounty_pro.py`, Menu `[B]` | **403/401 Bypass Engine** (mutasi path & header bypass seperti `X-Original-URL`, `X-Forwarded-For`) serta **CORS Misconfiguration Auditor** (cek refleksi `Origin` + `Access-Control-Allow-Credentials: true`). |
| **Web Vuln & Fuzzing v2** | `modules/web.py`, Menu `[2]` | `nuclei`, `ffuf` dengan **auto-calibration (`-ac`)** untuk menyaring *soft-404*, `sqlmap` terintegrasi sesi, serta `dalfox` untuk pemindaian XSS (Reflected / DOM / Blind) dari single URL maupun file `candidates_xss.txt`. |
| **Deep Pipeline v2 (1-Klik)** | `modules/pipeline.py`, Menu `[6]` | Orkestrator audit web 6-tahap (`Asset Discovery` → `WAF & Auto-Stealth` → `Harvest & OWASP Triage` → `JS Audit` → `CORS / Nuclei / Dalfox` → `Executive Report`) dengan *graceful fallback* jika tool belum terpasang, dukungan `Ctrl+C` laporan parsial, serta output `pipeline_summary.md` & `.txt`. |
| **Human-Readable Translator & Tool Health** | `utils/analyzer.py`, `utils/runner.py`, Menu `[7]` & `[8]` | Penerjemah output tool ke tabel bahasa Indonesia, dashboard status 17 tools + *smart installer hints* sesuai OS, serta pembaca riwayat laporan langsung dari terminal. |

---

## Struktur Folder Proyek

```text
vortex-aio-pro/
├── main.py                  # Entry point, banner v2.0, Session Status Bar, menu utama & report viewer
├── requirements.txt         # Dependensi Python (rich, requests, urllib3)
├── utils/
│   ├── __init__.py
│   ├── config.py            # SessionConfig, preset Normal/Stealth/Paranoid, Scope Guard, builder flag tool
│   ├── waf.py               # Detektor pasif WAF/CDN (requests/urllib) & renderer tabel hasil
│   ├── classifier.py        # Deduplikasi & klasifikasi URL offline ke kategori OWASP (.txt)
│   ├── runner.py            # Deteksi OS/Termux, resolusi binary ~/go/bin, eksekutor Ctrl+C-safe, save_report
│   └── analyzer.py          # Parser & penerjemah log Nmap/Nuclei/SQLMap/FFUF/Dalfox/Recon/Hydra/APK/OSINT/JS
├── modules/
│   ├── __init__.py
│   ├── recon.py             # Modul [1]: Subfinder, HTTPX (Scope Guard + tech-detect), Nmap (Auto Root/Non-Root)
│   ├── web.py               # Modul [2]: Nuclei, FFUF (-ac), SQLMap, Dalfox XSS
│   ├── bruteforce.py        # Modul [3]: Hydra interaktif (SSH, FTP, HTTP-POST-FORM)
│   ├── apk_scan.py          # Modul [4]: APK Static Scanner (apktool + parser Manifest & hardcoded secret)
│   ├── osint.py             # Modul [5]: Sherlock, Exiftool, Whois, Dig (SPF/DMARC)
│   ├── pipeline.py          # Modul [6]: Deep Pipeline v2 (Orkestrator 6-tahap + laporan .md & .txt)
│   ├── harvester.py         # Modul [H]: Katana, GAU, Arjun, Classifier offline, JS Auditor & Full Combo
│   └── bounty_pro.py        # Modul [B]: 403/401 Bypass Engine & CORS Misconfiguration Auditor
└── reports/                 # Output laporan otomatis (.txt) dan folder sesi harvest/pipeline
```

---

## Panduan Instalasi

### 1. Dependensi Python (`requirements.txt`)

Pastikan Python **3.9+** telah terpasang, lalu instal dependensi inti:

```bash
pip install -r requirements.txt
```

Isi `requirements.txt`:
- `rich>=13.7.0`
- `requests>=2.31.0`
- `urllib3>=1.26.0`

---

### 2. Instalasi di Kali Linux

```bash
# 1. Clone repository & siapkan virtual environment Python
git clone https://github.com/wsaktih/vortex-aio-pro.git
cd vortex-aio-pro
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Instal paket sistem & CLI keamanan dari apt
sudo apt update && sudo apt install -y \
  golang-go nmap ffuf sqlmap hydra apktool \
  libimage-exiftool-perl whois dnsutils sherlock arjun wafw00f

# 3. Instal Go security tools (ProjectDiscovery, GAU, Dalfox)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
CGO_ENABLED=1 go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/hahwul/dalfox/v2@latest

# Pastikan ~/go/bin masuk PATH (VortexAIO juga otomatis mendeteksi ~/go/bin)
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
source ~/.bashrc

# Update template Nuclei
nuclei -ut
```

> **Catatan Bentrok `httpx` di Kali Linux:** Paket Python `httpx` sering terpasang di `/usr/bin/httpx`. VortexAIO Pro memprioritaskan binary ProjectDiscovery di `~/go/bin/httpx` atau `httpx-toolkit` secara otomatis.

---

### 3. Instalasi di Android Termux (Non-Root)

> Gunakan Termux versi resmi dari **F-Droid** atau **GitHub Releases** (bukan Google Play Store).

```bash
# 1. Update sistem & siapkan izin penyimpanan
pkg update && pkg upgrade -y
termux-setup-storage

# 2. Instal paket dasar, compiler, & tools CLI
pkg install -y \
  python git golang clang make openssl curl wget \
  nmap exiftool whois dnsutils openjdk-17

# 3. Instal Hydra (tersedia di tur-repo)
pkg install -y tur-repo && pkg install -y hydra

# 4. Instal Go security tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
CGO_ENABLED=1 go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/hahwul/dalfox/v2@latest

echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
source ~/.bashrc
nuclei -ut

# 5. Instal dependensi Python & tools berbasis Python
git clone https://github.com/wsaktih/vortex-aio-pro.git
cd vortex-aio-pro
pip install -r requirements.txt
pip install sqlmap arjun sherlock-project wafw00f

# 6. Opsional (untuk Modul [4] APK Static Scanner): instal wrapper apktool
curl -sL https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -o "$PREFIX/bin/apktool"
chmod +x "$PREFIX/bin/apktool"
```

---

### 4. Menjalankan Aplikasi

```bash
# Kali Linux (dengan venv)
cd vortex-aio-pro
source .venv/bin/activate
python3 main.py

# Android Termux
cd vortex-aio-pro
python main.py
```

---

## Panduan Menu & Penggunaan

| Menu | Nama Fitur | Fungsi Utama |
| :---: | :--- | :--- |
| **`1`** | **Recon & Network Scan** | Enumerasi subdomain (`subfinder`), probing host aktif/tech stack (`httpx` terintegrasi Scope Guard & profil sesi), dan port/service/NSE scan (`nmap` otomatis `-sT` pada non-root). |
| **`2`** | **Web Vuln & Fuzzing** | Pemindaian kerentanan (`nuclei`), directory/parameter fuzzing dengan auto-calibration soft-404 (`ffuf -ac`), uji SQL Injection (`sqlmap`), serta XSS scanner (`dalfox` single URL atau file `candidates_xss.txt`). |
| **`3`** | **Online Brute-Force** | Pengujian kredensial terotorisasi menggunakan `hydra` untuk layanan SSH, FTP, dan `HTTP-POST-FORM`. |
| **`4`** | **APK Static Scanner** | Dekompilasi file `.apk` menggunakan `apktool` dan audit otomatis `AndroidManifest.xml` serta indikasi *hardcoded secrets*. |
| **`5`** | **OSINT & Footprinting** | Pelacakan jejak username (`sherlock`), ekstraksi metadata & GPS (`exiftool`), lookup domain (`whois`), dan pengecekan DNS/SPF/DMARC (`dig`). |
| **`6`** | **Deep Pipeline v2 (1-Klik)** | Orkestrator audit keamanan web 6-tahap terpadu dengan Scope Guard, WAF Auto-Stealth, graceful tool fallback, ketahanan `Ctrl+C`, dan laporan eksekutif `.md` + `.txt`. |
| **`7`** | **Riwayat Laporan** | Menelusuri dan membaca file laporan `.txt` tersimpan di direktori `reports/`. |
| **`8`** | **Tool Health & Installer** | Memeriksa status `READY`/`MISSING` seluruh 17 tool eksternal beserta perintah instalasi khusus Kali/Termux. |
| **`H`** | **Deep Harvester & JS Auditor** | Crawling (`katana`), arsip URL historis (`gau`), parameter discovery (`arjun`), klasifikasi URL OWASP offline, audit bundle JS, dan *Full Asset Audit Combo*. |
| **`B`** | **Hardened Target Audit** | Pengujian akses kontrol pada endpoint `401`/`403` (*403/401 Bypass Engine*) dan audit konfigurasi lintas-origin (*CORS Misconfiguration Auditor*). |
| **`S`** | **Session, Auth, Proxy & Scope** | Mengatur mode **Normal / Stealth / Paranoid**, `Cookie` / `Bearer` / `X-Bug-Bounty` / `User-Agent`, proxy **Burp/Caido**, daftar **In-Scope / Out-of-Scope**, dan tes cepat **WAF/CDN Detector**. |
| **`0`** | **Keluar** | Menutup VortexAIO Pro v2.0 dengan aman. |

---

### Contoh Alur Audit End-to-End (Rekomendasi v2.0)

1. **Konfigurasi Kepatuhan & Scope (Menu `[S]`):**
   - Tambahkan pola domain resmi ke **In-Scope** (misal `*.staging.example.com`) dan kecualikan endpoint sensitif/produksi ke **Out-of-Scope** (misal `prod.example.com`).
   - Opsional: set header `X-Bug-Bounty`, `Cookie`/`Authorization` sesi staging, atau arahkan proxy ke Burp Suite (`http://127.0.0.1:8080`).
   - Jalankan **Tes Cepat WAF/CDN Detector** untuk melihat apakah target memakai Cloudflare/Akamai/AWS WAF.
2. **Jalankan Deep Pipeline v2 (Menu `[6]`):**
   - Masukkan target (`https://app.staging.example.com`), pilih mode cakupan (`Single Target URL` atau `Full Domain Audit`), pilih profil `Nuclei`, dan tentukan apakah `Dalfox` dijalankan.
   - Pipeline akan mengeksekusi **Stage 1 → Stage 6** secara berurutan (mengaktifkan **Auto-Stealth** bila WAF terdeteksi di mode `NORMAL`, memilah endpoint OWASP ke `classified/`, mengaudit maks 20 file `.js`, menguji CORS + Nuclei + Dalfox opsional).
3. **Pendalaman Manual Terarah (Opsional via Menu `[H]`, `[2]`, `[B]`):**
   - Gunakan `classified/candidates_xss.txt` di Menu `[2] -> [4] Dalfox XSS` atau uji parameter tersembunyi di Menu `[H] -> [4] Arjun`.
   - Jika menemukan endpoint `401`/`403` atau API sensitif, verifikasi lebih lanjut melalui Menu `[B]` (*403 Bypass* & *CORS Checker*).
4. **Tinjau Laporan Eksekutif:**
   - Buka folder sesi `reports/pipeline_<target>_<timestamp>/`:
     - `pipeline_summary.md` & `pipeline_summary.txt` (ringkasan status 6 tahap, aset, statistik severity, & lokasi artefak)
     - `classified/` (`all_clean_urls.txt`, `api_endpoints.txt`, `js_files.txt`, `candidates_*.txt`)
     - `stage4_js_audit.txt`, `stage5_cors.txt`, `stage5_nuclei.txt`, `stage5_dalfox.txt`
   - Laporan individual modul lain juga dapat dibaca langsung lewat **Menu `[7]`**.

---

## Catatan Kepatuhan & Etika Penggunaan

> **PERINGATAN PENTING:** VortexAIO Pro v2.0 dikembangkan **khusus untuk keperluan pengujian keamanan yang sah dan terotorisasi**, meliputi:
> - Program **Bug Bounty** resmi sesuai aturan dan ruang lingkup (*scope*) tertulis,
> - Audit aplikasi **staging / internal** dengan izin eksplisit pemilik sistem,
> - **Lab lokal** dan latihan **Capture The Flag (CTF)**.
>
> Selalu aktifkan **Scope Guard** (Menu `[S]`), hormati kebijakan *rate-limit* (`STEALTH`/`PARANOID`), dan sertakan header identifikasi program (seperti `X-Bug-Bounty`) bila dipersyaratkan. Segala bentuk penggunaan di luar otorisasi tertulis sepenuhnya menjadi tanggung jawab pengguna.
