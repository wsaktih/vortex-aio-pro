# VortexAIO Pro

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Termux%20(Non--Root)-00C853?style=for-the-badge&logo=linux&logoColor=white)
![UI](https://img.shields.io/badge/TUI-Rich%20Neon-FF00FF?style=for-the-badge)

**VortexAIO Pro** adalah *All-in-One (AIO) Pentest & Bug Bounty CLI Framework* berbasis Python 3 yang dirancang modular dan lintas-platform untuk keperluan latihan CTF, lab keamanan lokal, dan otomasi alur kerja *pentesting*.

Dibangun dengan antarmuka terminal modern (`rich`) dan dilengkapi **Human-Readable Vulnerability Translator** yang menerjemahkan log mentah hasil pemindaian menjadi ringkasan berbahasa Indonesia yang mudah dipahami.

---

## Fitur Utama

- **Human-Readable Vulnerability Translator (`utils/analyzer.py`):** Otomatis mem-parsing log mentah dari berbagai tool menjadi tabel ringkasan berbahasa Indonesia lengkap dengan tingkat bahaya (`KRITIS`, `TINGGI`, `SEDANG`, `RENDAH`, `INFO`), penjelasan sederhana, dan langkah tindak lanjut.
- **Deteksi Lingkungan Otomatis:** Mengenali secara otomatis apakah dijalankan di **Kali Linux** atau **Android Termux (Non-Root)**—menyesuaikan flag `nmap` (`-sT` untuk non-root vs `-sS` untuk root), penanganan `httpx-toolkit` di Kali, serta path wordlist default.
- **Auto-Check Dependency & Smart Installer Hint:** Mengecek ketersediaan 12 tool secara otomatis pada dashboard utama dan menampilkan perintah instalasi yang sesuai dengan OS jika ada binary yang belum terpasang.
- **Auto-Save Report & Viewer:** Menyimpan output mentah beserta ringkasan bahasa manusia secara otomatis ke folder `reports/` dengan format `<nama_tool>_<target>_<timestamp>.txt` dan dapat dibaca langsung dari menu aplikasi.
- **Penanganan `Ctrl+C` Bersih:** Menghentikan subprocess pemindaian dengan aman tanpa membuat aplikasi crash.

---

## Arsitektur Proyek

~~~text
vortex-aio-pro/
├── main.py                # Banner neon, dashboard status tools, menu utama & report viewer
├── requirements.txt       # Dependensi Python (rich)
├── utils/
│   ├── runner.py          # Eksekutor command, deteksi OS/Termux, dependency check, auto-save log
│   └── analyzer.py        # Mesin parser & penerjemah temuan kerentanan ke bahasa Indonesia
├── modules/
│   ├── recon.py           # Subfinder, HTTPX, & Nmap
│   ├── web.py             # Nuclei, FFUF, & SQLMap
│   ├── bruteforce.py      # Hydra interaktif (SSH, FTP, HTTP-POST-FORM)
│   ├── apk_scan.py        # Static Security Scanner untuk file .apk (Apktool + Python parser)
│   ├── osint.py           # Sherlock, Exiftool, Whois, & Dig
│   └── pipeline.py        # Orkestrasi chaining 1-klik (Subfinder -> HTTPX -> Nuclei)
└── reports/               # Penyimpanan otomatis hasil scan & ringkasan
~~~

---

## Modul & Tools yang Didukung

| Menu | Modul | Tools | Kegunaan |
| :--- | :--- | :--- | :--- |
| `1` | **Recon & Network Scan** | `subfinder`, `httpx`, `nmap` | Enumerasi subdomain, cek live host & tech stack, pemindaian port & NSE vuln |
| `2` | **Web Vuln & Fuzzing** | `nuclei`, `ffuf`, `sqlmap` | Pemindaian kerentanan berbasis template, directory fuzzing, pengujian SQL Injection |
| `3` | **Online Brute-Force** | `hydra` | Pengujian kekuatan kredensial interaktif untuk SSH, FTP, dan HTTP-POST-FORM |
| `4` | **APK Static Scanner** | `apktool` + Python Parser | Audit `AndroidManifest.xml` (`debuggable`, `allowBackup`, `cleartext`, `exported`) & deteksi *hardcoded secrets* |
| `5` | **OSINT & Footprinting** | `sherlock`, `exiftool`, `whois`, `dig` | Pelacakan username, ekstraksi metadata/GPS file, lookup domain & DNS (`SPF`/`DMARC`) |
| `6` | **1-Click Auto Pipeline** | `subfinder` -> `httpx` -> `nuclei` | Otomasi *recon* hingga *vulnerability scan* berantai dari satu domain target |

---

## Instalasi

### 1. Kali Linux

~~~bash
# Clone repository
git clone https://github.com/wsaktih/vortex-aio-pro.git
cd vortex-aio-pro

# Buat virtual environment & instal dependensi Python
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Instal tools pendukung
sudo apt update && sudo apt install -y \
  nmap ffuf sqlmap hydra apktool libimage-exiftool-perl \
  whois dnsutils httpx-toolkit subfinder sherlock golang-go

# Instal Nuclei & update template
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -ut
~~~

### 2. Android Termux (Non-Root)

> Gunakan aplikasi Termux dari **F-Droid** atau **GitHub Releases** (bukan Google Play Store).

~~~bash
# Update & izin penyimpanan
pkg update && pkg upgrade -y
termux-setup-storage

# Instal paket inti
pkg install -y python git golang nmap exiftool whois dnsutils curl wget clang make openssl openjdk-17

# Instal Go tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/ffuf/ffuf/v2@latest
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc && source ~/.bashrc
nuclei -ut

# Instal Python tools
pip install rich sqlmap sherlock-project

# Instal Hydra (via tur-repo)
pkg install -y tur-repo && pkg install -y hydra

# Clone & jalankan
git clone https://github.com/wsaktih/vortex-aio-pro.git
cd vortex-aio-pro
python main.py
~~~

---

## Cara Menjalankan

**Kali Linux:**
~~~bash
cd vortex-aio-pro
source .venv/bin/activate
python3 main.py
~~~

**Termux Android:**
~~~bash
cd vortex-aio-pro
python main.py
~~~

---

## Disclaimer

Proyek ini dibuat **khusus untuk tujuan edukasi, latihan CTF, lab lokal, dan pengujian keamanan pada sistem yang memiliki izin resmi**. Segala bentuk penyalahgunaan terhadap target tanpa otorisasi tertulis sepenuhnya menjadi tanggung jawab pengguna.
