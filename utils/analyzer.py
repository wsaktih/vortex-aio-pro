from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from utils.runner import console

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")

SEVERITY_ORDER = {
    "KRITIS": 0,
    "TINGGI": 1,
    "SEDANG": 2,
    "RENDAH": 3,
    "INFO": 4,
}

SEVERITY_STYLE = {
    "KRITIS": "bold white on red",
    "TINGGI": "bold bright_red",
    "SEDANG": "bold yellow",
    "RENDAH": "bold bright_cyan",
    "INFO": "bold bright_green",
}


@dataclass
class Finding:
    title: str
    severity: str       # KRITIS | TINGGI | SEDANG | RENDAH | INFO
    explanation: str    # Penjelasan sederhana bahasa Indonesia
    impact_next: str    # Dampak & langkah lanjut praktis
    evidence: str = ""  # Bukti singkat dari log mentah


def strip_ansi(text: str) -> str:
    """Hilangkan escape code warna terminal dari log mentah."""
    return ANSI_ESCAPE_RE.sub("", text or "")


def _deduplicate_findings(findings: List[Finding]) -> List[Finding]:
    """Hapus temuan duplikat dan urutkan dari bahaya tertinggi ke terendah."""
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.title.lower(), f.severity, f.evidence.lower()[:80])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 99))
    return unique


# ============================================================================
# 1. PARSER NMAP (Network / Port / Service / NSE Vuln)
# ============================================================================
RISKY_PORTS_KB: Dict[int, Tuple[str, str, str]] = {
    21: (
        "SEDANG",
        "Port FTP (21) terbuka untuk transfer file.",
        "Cek apakah Anonymous Login aktif atau gunakan Hydra untuk uji kredensial lemah.",
    ),
    22: (
        "RENDAH",
        "Port SSH (22) terbuka untuk akses remote terminal.",
        "Pastikan autentikasi tidak memakai password lemah; cek versi OpenSSH terhadap CVE.",
    ),
    23: (
        "TINGGI",
        "Port Telnet (23) terbuka. Komunikasi dikirim tanpa enkripsi (plaintext).",
        "Kredensial bisa disadap di jaringan lokal (MITM). Uji login default/bruteforce.",
    ),
    25: (
        "RENDAH",
        "Port SMTP (25) terbuka (mail server).",
        "Uji apakah mendukung user enumeration (VRFY/EXPN) atau open relay.",
    ),
    80: (
        "INFO",
        "Web server HTTP (80) aktif tanpa enkripsi TLS.",
        "Lanjutkan dengan FFUF (directory fuzzing), HTTPX, dan Nuclei.",
    ),
    139: (
        "SEDANG",
        "Port NetBIOS/SMB (139) terbuka untuk berbagi file jaringan.",
        "Cek akses share anonim (smbclient/enum4linux) dan kerentanan SMB.",
    ),
    443: (
        "INFO",
        "Web server HTTPS (443) aktif.",
        "Lanjutkan enum direktori (FFUF), cek tech stack (HTTPX), dan scan Nuclei.",
    ),
    445: (
        "TINGGI",
        "Port SMB (445) terekspos ke jaringan.",
        "Rentan terhadap enumerasi share, relay attack, atau exploit klasik (mis. EternalBlue jika versi lama).",
    ),
    1433: (
        "TINGGI",
        "Database Microsoft SQL Server (1433) terekspos langsung.",
        "Database seharusnya tidak diakses publik. Uji login default (sa) di lab.",
    ),
    3306: (
        "TINGGI",
        "Database MySQL/MariaDB (3306) terbuka ke jaringan.",
        "Berisiko kebocoran data jika kredensial lemah atau root bisa login remote.",
    ),
    3389: (
        "SEDANG",
        "Remote Desktop Protocol / RDP (3389) terbuka.",
        "Target favorit brute-force dan kerentanan BlueKeep pada sistem Windows lama.",
    ),
    5432: (
        "TINGGI",
        "Database PostgreSQL (5432) terekspos langsung.",
        "Uji akses kredensial default (postgres) dan batasi akses hanya ke localhost.",
    ),
    6379: (
        "KRITIS",
        "Redis (6379) terbuka ke jaringan. Redis sering tidak memakai password secara default.",
        "Jika tanpa autentikasi, penyerang bisa membaca data atau menulis SSH key/webshell (RCE).",
    ),
    8080: (
        "INFO",
        "Web server alternatif / proxy / dashboard (8080) aktif.",
        "Sering dipakai untuk panel admin, Tomcat, atau aplikasi dev. Scan dengan Nuclei & FFUF.",
    ),
    27017: (
        "KRITIS",
        "Database MongoDB (27017) terekspos langsung.",
        "MongoDB tanpa autentikasi memungkinkan seluruh isi database dibaca/dihapus langsung.",
    ),
}


def parse_nmap(raw_output: str) -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []

    # Deteksi port terbuka: contoh "80/tcp   open  http    Apache httpd 2.4.41"
    port_pattern = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", re.MULTILINE)
    open_ports = port_pattern.findall(clean)

    for port_str, proto, service, version in open_ports:
        port = int(port_str)
        version_clean = version.strip()
        evidence = f"{port}/{proto} open {service} {version_clean}".strip()

        if port in RISKY_PORTS_KB:
            sev, exp, imp = RISKY_PORTS_KB[port]
            if version_clean:
                exp = f"{exp} Versi terdeteksi: {version_clean}."
            findings.append(
                Finding(
                    title=f"Port {port}/{proto} ({service}) Terbuka",
                    severity=sev,
                    explanation=exp,
                    impact_next=imp,
                    evidence=evidence,
                )
            )
        else:
            findings.append(
                Finding(
                    title=f"Port {port}/{proto} ({service}) Terbuka",
                    severity="INFO",
                    explanation=f"Layanan '{service}' berjalan di port {port}.",
                    impact_next="Identifikasi fungsi layanan dan cari versi software di ExploitDB/CVE.",
                    evidence=evidence,
                )
            )

    # Deteksi script NSE vuln
    if re.search(r"Anonymous FTP login allowed", clean, re.IGNORECASE):
        findings.append(
            Finding(
                title="FTP Anonymous Login Aktif",
                severity="TINGGI",
                explanation="Server FTP mengizinkan siapa saja login tanpa password (user: anonymous).",
                impact_next="Login ke FTP untuk mengecek file sensitif atau apakah direktori bisa di-upload.",
                evidence="Anonymous FTP login allowed",
            )
        )

    vuln_blocks = re.findall(r"(CVE-\d{4}-\d{4,7})", clean, re.IGNORECASE)
    for cve in sorted(set(v.upper() for v in vuln_blocks)):
        findings.append(
            Finding(
                title=f"Indikasi Kerentanan {cve}",
                severity="TINGGI",
                explanation=f"Script NSE Nmap mendeteksi potensi celah keamanan yang terdaftar sebagai {cve}.",
                impact_next=f"Verifikasi versi layanan secara manual dan cek detail {cve} di NVD/ExploitDB.",
                evidence=cve,
            )
        )

    if re.search(r"State:\s*VULNERABLE", clean, re.IGNORECASE):
        findings.append(
            Finding(
                title="NSE Script Mengonfirmasi Status VULNERABLE",
                severity="KRITIS",
                explanation="Salah satu script pemeriksaan kerentanan Nmap melaporkan target berstatus VULNERABLE.",
                impact_next="Baca detail blok 'VULNERABLE' pada log mentah untuk validasi eksploitasi di lab.",
                evidence="State: VULNERABLE",
            )
        )

    if not findings:
        findings.append(
            Finding(
                title="Tidak Ada Port Terbuka Terdeteksi",
                severity="INFO",
                explanation="Host kemungkinan sedang offline, memblokir ping, atau semua port yang discan tertutup/terfilter firewall.",
                impact_next="Coba scan ulang dengan opsi tambahan (mis. -Pn) atau periksa koneksi jaringan.",
            )
        )

    return _deduplicate_findings(findings)


# ============================================================================
# 2. PARSER NUCLEI (Modern Vulnerability Scanner)
# ============================================================================
NUCLEI_SEV_MAP = {
    "critical": "KRITIS",
    "high": "TINGGI",
    "medium": "SEDANG",
    "low": "RENDAH",
    "info": "INFO",
    "unknown": "INFO",
}


def _explain_nuclei_template(template_id: str, severity: str) -> Tuple[str, str]:
    tid = template_id.lower()
    if "cve-" in tid:
        return (
            f"Target cocok dengan signature kerentanan publik ({template_id.upper()}).",
            "Validasi ulang secara manual (PoC aman) untuk memastikan bukan false positive, lalu patching versi software.",
        )
    if any(k in tid for k in ("sqli", "sql-injection")):
        return (
            "Terdeteksi indikasi celah SQL Injection pada parameter aplikasi web.",
            "Verifikasi menggunakan modul SQLMap untuk memastikan apakah database bisa diakses.",
        )
    if "xss" in tid:
        return (
            "Terdeteksi potensi Cross-Site Scripting (XSS) yang memungkinkan injeksi JavaScript.",
            "Uji payload refleksi di browser; dampaknya bisa berupa pencurian cookie/sesi pengguna.",
        )
    if any(k in tid for k in ("lfi", "path-traversal", "traversal")):
        return (
            "Aplikasi berpotensi rentan Local File Inclusion / Path Traversal (membaca file internal server).",
            "Cek apakah file konfigurasi atau /etc/passwd bisa dibaca; segera sanitasi input path file.",
        )
    if any(k in tid for k in ("ssrf", "open-redirect")):
        return (
            "Aplikasi memproses URL dari input user secara tidak aman (SSRF / Open Redirect).",
            "Pada SSRF, penyerang dapat mengakses layanan internal/metadata cloud; pada redirect, bisa dipakai phishing.",
        )
    if any(k in tid for k in ("git", "env", "backup", "config", "ds-store", "exposure")):
        return (
            "File sensitif atau konfigurasi internal terekspos dan bisa diakses langsung lewat web.",
            "Periksa apakah berisi password database, API key, atau source code, lalu blokir akses publik segera.",
        )
    if any(k in tid for k in ("panel", "login", "admin", "phpmyadmin")):
        return (
            "Ditemukan halaman login atau panel administrasi yang terekspos ke publik.",
            "Cek kredensial default, aktifkan rate-limiting/MFA, atau batasi akses hanya lewat VPN/IP internal.",
        )
    if any(k in tid for k in ("cors", "header", "csp", "hsts", "cookie", "ssl", "tls")):
        return (
            "Terdapat kelemahan konfigurasi keamanan HTTP header, CORS, cookie, atau sertifikat TLS.",
            "Perbaiki konfigurasi web server (Nginx/Apache) agar proteksi browser berjalan optimal.",
        )
    if severity in ("KRITIS", "TINGGI"):
        return (
            f"Nuclei mendeteksi celah berisiko {severity.lower()} pada template '{template_id}'.",
            "Periksa URL bukti dan lakukan verifikasi manual segera sebelum eksploitasi atau pelaporan bug bounty.",
        )
    return (
        f"Nuclei mendeteksi temuan informasi/fingerprint '{template_id}'.",
        "Gunakan informasi ini untuk mempersempit serangan/analisis pada teknologi spesifik yang terpakai.",
    )


def parse_nuclei(raw_output: str) -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []

    # Format standar Nuclei: [template-id] [protocol] [severity] target [extra...]
    pattern = re.compile(
        r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[(critical|high|medium|low|info|unknown)\]\s+(\S+)(.*)$",
        re.MULTILINE | re.IGNORECASE,
    )

    for tid, proto, sev_raw, target_url, extra in pattern.findall(clean):
        sev = NUCLEI_SEV_MAP.get(sev_raw.lower(), "INFO")
        explanation, impact_next = _explain_nuclei_template(tid, sev)
        evidence = f"[{proto}] {target_url} {extra.strip()}".strip()
        findings.append(
            Finding(
                title=f"Nuclei: {tid}",
                severity=sev,
                explanation=explanation,
                impact_next=impact_next,
                evidence=evidence,
            )
        )

    if not findings:
        findings.append(
            Finding(
                title="Tidak Ada Kerentanan Terdeteksi oleh Nuclei",
                severity="INFO",
                explanation="Template Nuclei yang dijalankan tidak menemukan kecocokan celah pada target.",
                impact_next="Pastikan template Nuclei sudah terbaru (`nuclei -ut`) atau uji celah logika bisnis secara manual.",
            )
        )

    return _deduplicate_findings(findings)


# ============================================================================
# 3. PARSER SQLMAP (SQL Injection)
# ============================================================================
def parse_sqlmap(raw_output: str) -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []

    params = re.findall(r"Parameter:\s+([^\n]+)", clean)
    types = re.findall(r"Type:\s+([^\n]+)", clean)
    dbms_match = re.search(r"back-end DBMS:\s+([^\n]+)", clean, re.IGNORECASE)
    is_dba = bool(re.search(r"current user is DBA:\s*True", clean, re.IGNORECASE))
    waf_match = re.search(r"WAF/IPS identified as '([^']+)'", clean, re.IGNORECASE)

    if params or re.search(r"sqlmap identified the following injection point", clean, re.IGNORECASE):
        param_str = ", ".join(sorted(set(p.strip() for p in params))) or "Parameter terdeteksi"
        type_str = ", ".join(sorted(set(t.strip() for t in types))) or "SQL Injection"
        dbms_str = dbms_match.group(1).strip() if dbms_match else "Tidak diketahui"

        findings.append(
            Finding(
                title=f"SQL Injection Terkonfirmasi ({param_str})",
                severity="KRITIS",
                explanation=(
                    f"Parameter web rentan terhadap manipulasi query database ({type_str}). "
                    f"Database backend terdeteksi: {dbms_str}."
                ),
                impact_next=(
                    "Penyerang dapat membaca/mengubah seluruh isi database (user, hash password, data sensitif). "
                    "Solusi: wajib gunakan Prepared Statements / Parameterized Query."
                ),
                evidence=f"Param: {param_str} | DBMS: {dbms_str}",
            )
        )

    if is_dba:
        findings.append(
            Finding(
                title="User Database Memiliki Hak Akses DBA (Admin Penuh)",
                severity="KRITIS",
                explanation="Akun database yang dipakai aplikasi web memiliki hak akses tertinggi (Database Administrator).",
                impact_next="Memungkinkan pembacaan/penulisan file server hingga Remote Code Execution (os-shell).",
                evidence="current user is DBA: True",
            )
        )

    if waf_match:
        waf_name = waf_match.group(1)
        findings.append(
            Finding(
                title=f"Web Application Firewall (WAF) Terdeteksi: {waf_name}",
                severity="INFO",
                explanation=f"Target dilindungi oleh WAF/IPS ({waf_name}) yang menyaring payload serangan.",
                impact_next="Untuk latihan bypass di lab, bisa coba opsi tamper script SQLMap atau kurangi kecepatan request.",
                evidence=waf_name,
            )
        )

    if re.search(r"all tested parameters do not appear to be injectable", clean, re.IGNORECASE) or not findings:
        if not any(f.severity == "KRITIS" for f in findings):
            findings.append(
                Finding(
                    title="Parameter Tidak Terindikasi Rentan SQL Injection",
                    severity="INFO",
                    explanation="SQLMap tidak menemukan titik injeksi SQL pada parameter dan level pengujian yang dipakai.",
                    impact_next="Coba uji parameter lain (POST body, header, JSON) atau tingkatkan --level/--risk di lab.",
                )
            )

    return _deduplicate_findings(findings)


# ============================================================================
# 4. PARSER FFUF (Directory / File / Parameter Fuzzing)
# ============================================================================
SENSITIVE_PATHS_KB = [
    (re.compile(r"(\.env|\.git|id_rsa|\.htpasswd|wp-config|database\.sql|dump\.sql)", re.I),
     "KRITIS",
     "File sensitif/rahasia sistem atau repository kode ditemukan dapat diakses publik.",
     "Segera buka di lab untuk cek kebocoran kredensial/API key, lalu blokir akses file dot/backup di web server."),
    (re.compile(r"(backup|\.bak|\.zip|\.tar|\.gz|phpinfo|server-status|debug|actuator)", re.I),
     "TINGGI",
     "File backup, halaman debug, atau info konfigurasi server terekspos.",
     "Bisa membocorkan source code, struktur internal, atau environment variable server."),
    (re.compile(r"(admin|login|dashboard|panel|manager|phpmyadmin|wp-admin|cpanel|portal)", re.I),
     "SEDANG",
     "Endpoint halaman login atau panel administrasi ditemukan.",
     "Uji kelemahan autentikasi, kredensial default, atau cek celah akses tanpa login (Broken Access Control)."),
    (re.compile(r"(api|swagger|graphql|docs|v1|v2|upload|uploads)", re.I),
     "RENDAH",
     "Endpoint API, dokumentasi, atau folder upload terdeteksi.",
     "Periksa endpoint API untuk IDOR/auth bypass, atau cek apakah folder upload membolehkan eksekusi script."),
]


def parse_ffuf(raw_output: str) -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []

    # Format output FFUF: "admin                   [Status: 200, Size: 1234, Words: 50, Lines: 10]"
    line_pattern = re.compile(
        r"^\s*([^\s\[]+?)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+).*?\]",
        re.MULTILINE,
    )

    discovered = line_pattern.findall(clean)
    normal_hits: List[str] = []

    for path, status, size in discovered:
        if path.startswith("::"):
            continue
        status_int = int(status)
        evidence = f"/{path.lstrip('/')} (HTTP {status}, Size {size})"

        matched_sensitive = False
        for regex, sev, exp, imp in SENSITIVE_PATHS_KB:
            if regex.search(path):
                matched_sensitive = True
                # Jika status 403 Forbidden, turunkan 1 tingkat namun tetap dilaporkan
                adj_sev = sev
                if status_int == 403 and sev == "KRITIS":
                    adj_sev = "SEDANG"
                    exp = f"Path sensitif ditemukan namun mengembalikan HTTP 403 (Forbidden). {exp}"
                elif status_int == 403 and sev == "TINGGI":
                    adj_sev = "RENDAH"
                    exp = f"Path menarik ditemukan namun diblokir HTTP 403. {exp}"

                findings.append(
                    Finding(
                        title=f"Path Sensitif Ditemukan: /{path.lstrip('/')}",
                        severity=adj_sev,
                        explanation=exp,
                        impact_next=imp,
                        evidence=evidence,
                    )
                )
                break

        if not matched_sensitive:
            normal_hits.append(evidence)

    if normal_hits:
        preview = ", ".join(normal_hits[:8])
        more = f" (+{len(normal_hits) - 8} lainnya)" if len(normal_hits) > 8 else ""
        findings.append(
            Finding(
                title=f"{len(normal_hits)} Endpoint/Direktori Umum Ditemukan",
                severity="INFO",
                explanation="FFUF menemukan direktori/file aktif yang merespons request HTTP.",
                impact_next="Periksa endpoint tersebut di browser untuk memetakan fitur aplikasi lebih lanjut.",
                evidence=f"{preview}{more}",
            )
        )

    if not findings:
        findings.append(
            Finding(
                title="Tidak Ada Direktori Ditemukan oleh FFUF",
                severity="INFO",
                explanation="Wordlist yang digunakan tidak menemukan path yang valid atau semua respons terfilter.",
                impact_next="Coba ganti wordlist yang lebih lengkap atau sesuaikan filter status/size (-fc / -fs).",
            )
        )

    return _deduplicate_findings(findings)


# ============================================================================
# 4B. PARSER DALFOX (XSS Scanner - Reflected / DOM / Blind)
# ============================================================================
DALFOX_PARAM_RE = re.compile(r"param(?:eter)?s?[:=]\s*([A-Za-z0-9_\-\[\]]+)", re.IGNORECASE)
DALFOX_URL_RE = re.compile(r"https?://\S+")
DALFOX_BLIND_HIT_RE = re.compile(r"(triggered|fired|callback\s*received|blind.*hit)", re.IGNORECASE)
DALFOX_DOM_RE = re.compile(r"\[dom\]|mining-dom|dom[\s-]?based", re.IGNORECASE)


def parse_dalfox(raw_output: str) -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []

    confirmed_lines = [
        ln.strip()
        for ln in clean.splitlines()
        if re.match(r"^\s*\[(POC|V)\]", ln, re.IGNORECASE)
    ]

    for line in confirmed_lines:
        param_match = DALFOX_PARAM_RE.search(line)
        param_str = param_match.group(1) if param_match else "tidak diketahui"
        is_blind_hit = bool(DALFOX_BLIND_HIT_RE.search(line))
        is_dom = bool(DALFOX_DOM_RE.search(line))

        if is_blind_hit:
            findings.append(
                Finding(
                    title="Blind XSS Terkonfirmasi (Callback Diterima)",
                    severity="KRITIS",
                    explanation=(
                        "Payload Blind XSS berhasil dieksekusi di sisi lain (mis. dashboard admin/backoffice "
                        "yang membuka data berisi payload) dan callback diterima dari luar konteks pengujian langsung."
                    ),
                    impact_next=(
                        "Dampak tinggi karena tereksekusi di luar sesi penguji (berpotensi session hijack akun admin). "
                        "Segera dokumentasikan bukti callback (IP, User-Agent, cookie) untuk laporan."
                    ),
                    evidence=_truncate_text(line, 120),
                )
            )
            continue

        if is_dom:
            title = f"DOM-based XSS Terkonfirmasi pada Parameter '{param_str}'"
            explanation = (
                f"Dalfox memverifikasi payload tereksekusi melalui DOM sink pada parameter '{param_str}'."
            )
            impact_next = (
                "Periksa sink DOM (innerHTML/eval/document.write) yang menerima input ini, lalu sanitasi "
                "dengan DOMPurify atau ganti ke textContent."
            )
        else:
            title = f"XSS Terkonfirmasi pada Parameter '{param_str}'" if param_match else "XSS Terkonfirmasi (Dalfox POC)"
            explanation = (
                f"Dalfox memverifikasi payload JavaScript berhasil tereksekusi (reflected) pada parameter '{param_str}'."
            )
            impact_next = (
                "Verifikasi PoC di browser, dokumentasikan screenshot alert/console, lalu laporkan sebagai "
                "Reflected XSS beserta payload lengkapnya."
            )

        findings.append(
            Finding(
                title=title,
                severity="TINGGI",
                explanation=explanation,
                impact_next=impact_next,
                evidence=_truncate_text(line, 120),
            )
        )

    if re.search(r"no\s+(vulnerable|parameter).*(found|detected)", clean, re.IGNORECASE) or not findings:
        if not any(f.severity in ("KRITIS", "TINGGI") for f in findings):
            findings.append(
                Finding(
                    title="Tidak Ada XSS Terkonfirmasi oleh Dalfox",
                    severity="INFO",
                    explanation="Dalfox tidak menemukan payload yang berhasil tereksekusi pada parameter yang diuji.",
                    impact_next=(
                        "Coba mode Deep Mining (--mining-dom --mining-dict) untuk menemukan parameter tersembunyi, "
                        "atau uji manual pada field yang merender input (nama, komentar, header)."
                    ),
                )
            )

    return _deduplicate_findings(findings)


# ============================================================================
# 5. PARSER RECON (Subfinder & HTTPX)
# ============================================================================
INTERESTING_SUBS_RE = re.compile(
    r"(^|\.)(dev|staging|stage|test|uat|beta|admin|panel|vpn|internal|corp|api|db|jenkins|gitlab|jira|portal)\.",
    re.IGNORECASE,
)


def parse_recon(raw_output: str, tool: str = "httpx") -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []
    lines = [ln.strip() for ln in clean.splitlines() if ln.strip() and not ln.startswith("[")]

    if tool.lower() == "subfinder":
        domains = [ln for ln in lines if "." in ln and " " not in ln]
        interesting = [d for d in domains if INTERESTING_SUBS_RE.search(d)]

        if interesting:
            findings.append(
                Finding(
                    title=f"{len(interesting)} Subdomain Menarik (Dev/Staging/Admin/API)",
                    severity="SEDANG",
                    explanation="Subdomain non-produksi (dev/staging/test) atau panel internal sering punya keamanan lebih longgar.",
                    impact_next="Lanjutkan cek host aktif dengan HTTPX lalu lakukan pemindaian Nuclei.",
                    evidence=", ".join(interesting[:6]),
                )
            )

        findings.append(
            Finding(
                title=f"Total {len(domains)} Subdomain Terkumpul",
                severity="INFO",
                explanation="Subfinder berhasil memetakan permukaan serangan (attack surface) dari domain target.",
                impact_next="Filter subdomain yang benar-benar aktif menggunakan modul HTTPX.",
                evidence=", ".join(domains[:5]) + (f" (+{len(domains)-5})" if len(domains) > 5 else ""),
            )
        )
    else:
        # HTTPX: contoh "https://sub.target.com [200] [Admin Login] [Nginx,PHP]"
        live_urls = [ln for ln in lines if ln.startswith(("http://", "https://"))]
        for entry in live_urls:
            if INTERESTING_SUBS_RE.search(entry) or re.search(r"(admin|login|jenkins|grafana|kibana|phpinfo)", entry, re.I):
                findings.append(
                    Finding(
                        title="Live Host Menarik Terdeteksi",
                        severity="SEDANG",
                        explanation="Host web aktif mengarah ke lingkungan dev/staging atau halaman panel administrasi.",
                        impact_next="Prioritaskan host ini untuk scanning Nuclei dan directory fuzzing (FFUF).",
                        evidence=entry[:120],
                    )
                )

        if live_urls:
            findings.append(
                Finding(
                    title=f"{len(live_urls)} Host Web Aktif (Live) Terdeteksi",
                    severity="INFO",
                    explanation="HTTPX berhasil mengonfirmasi host yang aktif beserta status HTTP & teknologi yang digunakan.",
                    impact_next="Gunakan daftar teknologi (tech stack) untuk mencari kerentanan spesifik via Nuclei.",
                    evidence=live_urls[0][:100] + (f" (+{len(live_urls)-1} lainnya)" if len(live_urls) > 1 else ""),
                )
            )
        else:
            findings.append(
                Finding(
                    title="Tidak Ada Host Web Aktif Terdeteksi",
                    severity="INFO",
                    explanation="Target tidak merespons protokol HTTP/HTTPS pada port standar.",
                    impact_next="Periksa kembali nama domain atau coba scan port non-standar dengan Nmap.",
                )
            )

    return _deduplicate_findings(findings)


# ============================================================================
# 6. PARSER HYDRA (Online Brute-Force)
# ============================================================================
def parse_hydra(raw_output: str) -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []

    # Format Hydra: [22][ssh] host: 192.168.1.10   login: admin   password: password123
    cred_pattern = re.compile(
        r"\[(\d+)\]\[([^\]]+)\]\s+host:\s+(\S+)\s+(?:.*?\s+)?login:\s+(\S+)\s+password:\s+(.+)",
        re.IGNORECASE,
    )

    for port, service, host, login, password in cred_pattern.findall(clean):
        findings.append(
            Finding(
                title=f"Kredensial Valid Ditemukan ({service.upper()})",
                severity="KRITIS",
                explanation=(
                    f"Hydra berhasil menebak pasangan username dan password yang sah pada layanan "
                    f"{service.upper()} di {host}:{port}."
                ),
                impact_next=(
                    "Target rentan pengambilalihan akun langsung. Segera ganti dengan password kuat, "
                    "aktifkan rate-limiting/Fail2Ban, dan terapkan 2FA/SSH key."
                ),
                evidence=f"{host}:{port} | user={login} | pass={password.strip()}",
            )
        )

    if not findings:
        findings.append(
            Finding(
                title="Tidak Ada Kredensial Valid Ditemukan",
                severity="INFO",
                explanation="Seluruh kombinasi pada wordlist telah dicoba tanpa kecocokan, atau target memblokir percobaan login.",
                impact_next="Pastikan failure string (untuk HTTP-POST-FORM) sudah akurat, atau coba wordlist lain di lab.",
            )
        )

    return _deduplicate_findings(findings)


# ============================================================================
# 7. PARSER APK STATIC SCANNER (Android Security)
# ============================================================================
def parse_apk(
    raw_output: str,
    structured_findings: Optional[List[Dict[str, str]]] = None,
) -> List[Finding]:
    findings: List[Finding] = []

    # Jalur utama: terima list dict terstruktur langsung dari modules/apk_scan.py
    if structured_findings:
        for item in structured_findings:
            findings.append(
                Finding(
                    title=item.get("title", "Temuan APK"),
                    severity=item.get("severity", "INFO").upper(),
                    explanation=item.get("explanation", "-"),
                    impact_next=item.get("impact_next", "-"),
                    evidence=item.get("evidence", ""),
                )
            )
        return _deduplicate_findings(findings)

    # Fallback jika hanya menerima raw log teks
    clean = strip_ansi(raw_output)
    checks = [
        ("debuggable", "KRITIS", "Aplikasi Android Bersifat Debuggable (android:debuggable=true)",
         "Aplikasi masih mengaktifkan mode debug pada build rilis.",
         "Penyerang dengan akses ADB dapat melampirkan debugger, membaca memori, dan mengekstrak data privat aplikasi."),
        ("allowbackup", "SEDANG", "Backup Data Aplikasi Diizinkan (android:allowBackup=true)",
         "Data privat aplikasi di direktori lokal dapat dicadangkan via ADB backup.",
         "Berisiko kebocoran token sesi atau database SQLite lokal jika perangkat jatuh ke tangan pihak lain."),
        ("cleartext", "SEDANG", "Lalu Lintas HTTP Tanpa Enkripsi Diizinkan (usesCleartextTraffic=true)",
         "Aplikasi mengizinkan komunikasi jaringan melalui HTTP biasa (plaintext).",
         "Data login atau API request rentan disadap melalui serangan Man-in-the-Middle (Wi-Fi publik)."),
        ("exported", "TINGGI", "Komponen Android Diekspor Tanpa Proteksi Permission",
         "Activity/Service/Receiver/Provider bisa dipanggil langsung oleh aplikasi lain di HP yang sama.",
         "Aplikasi jahat di perangkat dapat membypass layar login atau mencuri data dari komponen tersebut."),
    ]
    for keyword, sev, title, exp, imp in checks:
        if keyword in clean.lower():
            findings.append(Finding(title=title, severity=sev, explanation=exp, impact_next=imp))

    if not findings:
        findings.append(
            Finding(
                title="Tidak Ditemukan Kerentanan Statis Umum pada APK",
                severity="INFO",
                explanation="Manifest dan pemindaian pola secret dasar tidak menunjukkan kelemahan umum.",
                impact_next="Lanjutkan analisis dinamis (Frida/Burp Suite) untuk menguji logika API & SSL pinning.",
            )
        )

    return _deduplicate_findings(findings)


# ============================================================================
# 8. PARSER OSINT (Sherlock, Exiftool, Whois, Dig)
# ============================================================================
def parse_osint(raw_output: str, tool: str = "osint") -> List[Finding]:
    clean = strip_ansi(raw_output)
    findings: List[Finding] = []
    t = tool.lower()

    if t == "sherlock":
        hits = re.findall(r"^\[\+\]\s+([^:]+):\s+(https?://\S+)", clean, re.MULTILINE)
        if hits:
            sample = ", ".join(f"{site}" for site, _ in hits[:8])
            findings.append(
                Finding(
                    title=f"Username Ditemukan di {len(hits)} Platform",
                    severity="INFO" if len(hits) < 10 else "RENDAH",
                    explanation="Jejak digital username yang sama terdeteksi aktif di berbagai situs publik.",
                    impact_next="Korelasi profil ini dapat dipakai untuk pemetaan target (recon/social engineering) pada skenario OSINT.",
                    evidence=sample + (f" (+{len(hits)-8} situs)" if len(hits) > 8 else ""),
                )
            )
        else:
            findings.append(
                Finding(
                    title="Username Tidak Ditemukan di Daftar Situs Sherlock",
                    severity="INFO",
                    explanation="Tidak ada akun publik yang cocok dengan username tersebut.",
                    impact_next="Coba variasi username lain atau cek nama asli/email target.",
                )
            )

    elif t == "exiftool":
        gps = re.search(r"GPS Position\s*:\s*([^\n]+)", clean, re.IGNORECASE)
        author = re.search(r"(?:Author|Creator|Artist|Owner Name)\s*:\s*([^\n]+)", clean, re.IGNORECASE)
        device = re.search(r"(?:Camera Model Name|Make|Software)\s*:\s*([^\n]+)", clean, re.IGNORECASE)

        if gps:
            findings.append(
                Finding(
                    title="Kebocoran Lokasi GPS pada Metadata File",
                    severity="TINGGI",
                    explanation="File mengandung koordinat GPS presisi tempat foto/file tersebut diambil.",
                    impact_next="Lokasi fisik pemilik file dapat dilacak di Google Maps. Hapus metadata sebelum publikasi (`exiftool -all= file`).",
                    evidence=f"GPS: {gps.group(1).strip()}",
                )
            )
        if author:
            findings.append(
                Finding(
                    title="Kebocoran Nama Pembuat / Penulis File",
                    severity="RENDAH",
                    explanation="Metadata dokumen menyimpan nama user/penulis yang membuat file tersebut.",
                    impact_next="Nama dapat digunakan untuk menebak format email/username organisasi.",
                    evidence=author.group(0).strip(),
                )
            )
        if device:
            findings.append(
                Finding(
                    title="Informasi Perangkat / Software Terdeteksi",
                    severity="INFO",
                    explanation="Metadata memperlihatkan jenis kamera, HP, atau software pembuat file.",
                    impact_next="Membantu profiling perangkat lunak/OS yang dipakai target.",
                    evidence=device.group(0).strip(),
                )
            )
        if not findings:
            findings.append(
                Finding(
                    title="Metadata Sensitif Tidak Ditemukan",
                    severity="INFO",
                    explanation="File tidak menyimpan koordinat GPS atau identitas penulis yang mencolok.",
                    impact_next="Cek log mentah ExifTool jika ingin melihat properti teknis dasar file.",
                )
            )

    elif t in ("dig", "whois"):
        if t == "dig":
            has_spf = bool(re.search(r"v=spf1", clean, re.IGNORECASE))
            has_dmarc = bool(re.search(r"v=DMARC1", clean, re.IGNORECASE))
            if not has_spf and "TXT" in clean.upper():
                findings.append(
                    Finding(
                        title="Record SPF Tidak Ditemukan pada Query TXT",
                        severity="SEDANG",
                        explanation="Tanpa SPF yang jelas, domain lebih mudah dipalsukan (email spoofing).",
                        impact_next="Verifikasi record TXT & `_dmarc.<domain>` secara spesifik untuk memastikan proteksi email.",
                    )
                )
            if has_spf or has_dmarc:
                findings.append(
                    Finding(
                        title="Proteksi Email DNS (SPF/DMARC) Terdeteksi",
                        severity="INFO",
                        explanation="Domain memiliki konfigurasi record keamanan email pada DNS.",
                        impact_next="Periksa apakah policy menggunakan `-all` / `p=reject` (ketat) atau masih `~all`/`p=none`.",
                    )
                )

        emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", clean)))
        if emails:
            findings.append(
                Finding(
                    title=f"{len(emails)} Alamat Email Terdeteksi di Data Domain",
                    severity="INFO",
                    explanation="Informasi publik domain menampilkan alamat kontak/registrar.",
                    impact_next="Catat sebagai data OSINT atau cek apakah domain menggunakan WHOIS privacy.",
                    evidence=", ".join(emails[:4]),
                )
            )

        if not findings:
            findings.append(
                Finding(
                    title=f"Data {t.upper()} Berhasil Diambil",
                    severity="INFO",
                    explanation="Informasi DNS/WHOIS berhasil ditarik tanpa indikasi kebocoran kritis langsung.",
                    impact_next="Periksa nameserver, IP address, dan registrar pada log mentah untuk tahap recon berikutnya.",
                )
            )

    return _deduplicate_findings(findings)


# ============================================================================
# ENGINE UTAMA: ANALYZE, RENDER KE RICH TUI, & EXPORT TEKS RINGKASAN
# ============================================================================
def analyze_output(
    tool_name: str,
    raw_output: str,
    structured_findings: Optional[List[Dict[str, str]]] = None,
) -> List[Finding]:
    """Routing parser otomatis berdasarkan nama tool."""
    t = tool_name.lower()
    if t == "nmap":
        return parse_nmap(raw_output)
    if t == "nuclei":
        return parse_nuclei(raw_output)
    if t == "sqlmap":
        return parse_sqlmap(raw_output)
    if t == "ffuf":
        return parse_ffuf(raw_output)
    if t == "dalfox":
        return parse_dalfox(raw_output)
    if t in ("subfinder", "httpx"):
        return parse_recon(raw_output, tool=t)
    if t == "hydra":
        return parse_hydra(raw_output)
    if t in ("apk_scan", "apktool", "apk"):
        return parse_apk(raw_output, structured_findings=structured_findings)
    if t in ("sherlock", "exiftool", "whois", "dig", "osint"):
        return parse_osint(raw_output, tool=t)

    return [
        Finding(
            title=f"Scan {tool_name.upper()} Selesai",
            severity="INFO",
            explanation="Output mentah telah direkam tanpa parser spesifik.",
            impact_next="Tinjau log mentah pada folder reports/ untuk analisis lanjutan.",
        )
    ]


def format_plain_summary(tool_name: str, target: str, findings: List[Finding]) -> str:
    """Bangun ringkasan teks polos bahasa Indonesia untuk disimpan ke file report."""
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"Target : {target}",
        f"Modul  : {tool_name.upper()}",
        (
            f"Statistik -> KRITIS: {counts['KRITIS']} | TINGGI: {counts['TINGGI']} | "
            f"SEDANG: {counts['SEDANG']} | RENDAH: {counts['RENDAH']} | INFO: {counts['INFO']}"
        ),
        "",
    ]
    for idx, f in enumerate(findings, 1):
        lines.append(f"{idx}. [{f.severity}] {f.title}")
        if f.evidence:
            lines.append(f"   Bukti      : {f.evidence}")
        lines.append(f"   Penjelasan : {f.explanation}")
        lines.append(f"   Dampak/Next: {f.impact_next}")
        lines.append("")
    return "\n".join(lines)


def render_human_summary(
    tool_name: str,
    target: str,
    findings: List[Finding],
) -> str:
    """Tampilkan ringkasan kerentanan bahasa Indonesia dalam panel & tabel neon Rich."""
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    stats_text = Text()
    stats_text.append(f"Target: ", style="bold white")
    stats_text.append(f"{target}\n", style="bold bright_cyan")
    stats_text.append("Ringkasan Bahaya: ", style="bold white")
    stats_text.append(f" KRITIS: {counts['KRITIS']} ", style="bold white on red")
    stats_text.append("  ")
    stats_text.append(f"TINGGI: {counts['TINGGI']}", style="bold bright_red")
    stats_text.append("  |  ")
    stats_text.append(f"SEDANG: {counts['SEDANG']}", style="bold yellow")
    stats_text.append("  |  ")
    stats_text.append(f"RENDAH: {counts['RENDAH']}", style="bold bright_cyan")
    stats_text.append("  |  ")
    stats_text.append(f"INFO: {counts['INFO']}", style="bold bright_green")

    console.print()
    console.print(
        Panel(
            stats_text,
            title=f"[bold bright_magenta]HUMAN-READABLE VULNERABILITY REPORT ({tool_name.upper()})[/bold bright_magenta]",
            border_style="bright_magenta",
            padding=(0, 2),
        )
    )

    table = Table(
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_magenta",
        show_lines=True,
        expand=True,
    )
    table.add_column("Bahaya", justify="center", width=10)
    table.add_column("Nama Temuan & Bukti", style="bold white", ratio=3)
    table.add_column("Penjelasan Sederhana", style="white", ratio=4)
    table.add_column("Dampak / Langkah Lanjut", style="bright_green", ratio=4)

    for f in findings:
        sev_style = SEVERITY_STYLE.get(f.severity, "bold white")
        sev_badge = Text(f.severity, style=sev_style)

        title_block = Text(f.title, style="bold white")
        if f.evidence:
            title_block.append(f"\n↳ {f.evidence}", style="dim bright_cyan")

        table.add_row(sev_badge, title_block, f.explanation, f.impact_next)

    console.print(table)
    return format_plain_summary(tool_name, target, findings)


def analyze_and_render(
    tool_name: str,
    target: str,
    raw_output: str,
    structured_findings: Optional[List[Dict[str, str]]] = None,
) -> Tuple[List[Finding], str]:
    """
    Satu pintu untuk semua modul:
    1. Parse output mentah menjadi daftar Finding.
    2. Render panel & tabel bahasa Indonesia ke terminal.
    3. Kembalikan (findings, plain_summary_text) untuk disimpan oleh runner.save_report().
    """
    findings = analyze_output(tool_name, raw_output, structured_findings=structured_findings)
    plain_summary = render_human_summary(tool_name, target, findings)
    return findings, plain_summary


# ============================================================================
# 9. RENDERER KLASIFIKASI URL (OWASP TRIAGE) & AUDIT KEAMANAN BUNDLE JS
# ============================================================================
_CLASSIFIER_META: List[Tuple[str, str, str, str, str, str]] = [
    (
        "sqli",
        "KRITIS",
        "Kandidat SQLi (Parameter Query DB)",
        "OWASP A03: Injection",
        "candidates_sqli.txt",
        "Verifikasi penggunaan Prepared Statements / Parameterized Query serta validasi tipe data ketat pada seluruh parameter input.",
    ),
    (
        "ssrf_redirect",
        "TINGGI",
        "Kandidat SSRF & Open Redirect",
        "OWASP A10: SSRF / A01",
        "candidates_ssrf_redirect.txt",
        "Terapkan allowlist domain/skema, blokir akses IP privat/metadata cloud (169.254.169.254), dan validasi target redirect relatif.",
    ),
    (
        "lfi",
        "TINGGI",
        "Kandidat LFI / Path Traversal",
        "OWASP A01: Access Control",
        "candidates_lfi.txt",
        "Pastikan path file divalidasi dengan canonical path (realpath), tolak karakter traversal (../), dan gunakan pemetaan ID/allowlist file.",
    ),
    (
        "idor",
        "TINGGI",
        "Kandidat IDOR / BOLA (Pola ID)",
        "OWASP A01: Access Control",
        "candidates_idor.txt",
        "Uji kontrol otorisasi tingkat objek (object-level authorization) antar akun/sesi berbeda pada setiap ID numerik maupun UUID.",
    ),
    (
        "xss",
        "SEDANG",
        "Kandidat XSS (Reflected / DOM)",
        "OWASP A03: Injection",
        "candidates_xss.txt",
        "Periksa context-aware output encoding, sanitasi HTML/DOM sink, dan penerapan header Content-Security-Policy (CSP) yang ketat.",
    ),
    (
        "api_endpoints",
        "SEDANG",
        "Inventaris Endpoint API & Skema",
        "OWASP API Top 10",
        "api_endpoints.txt",
        "Audit autentikasi token, otorisasi fungsi (BFLA), rate-limiting, serta batasi eksposur publik dokumentasi Swagger/OpenAPI/GraphQL.",
    ),
    (
        "js_files",
        "RENDAH",
        "Bundle JavaScript & Source Map",
        "OWASP A05: Misconfiguration",
        "js_files.txt",
        "Periksa bundle JS secara offline untuk kunci/token hardcoded, pastikan file .js.map tidak aktif di produksi, dan catat rute API internal.",
    ),
    (
        "all_clean",
        "INFO",
        "Total URL Unik Bersih (Non-Statis)",
        "Baseline Permukaan Uji",
        "all_clean_urls.txt",
        "Gunakan daftar URL bersih ini sebagai inventaris dasar cakupan QA setelah pembersihan duplikat dan aset statis.",
    ),
]

_JS_SEV_NORMALIZE: Dict[str, str] = {
    "kritis": "KRITIS",
    "critical": "KRITIS",
    "tinggi": "TINGGI",
    "high": "TINGGI",
    "sedang": "SEDANG",
    "medium": "SEDANG",
    "rendah": "RENDAH",
    "low": "RENDAH",
    "info": "INFO",
    "informational": "INFO",
}

_CRITICAL_SECRET_HINTS = (
    "private key",
    "private_key",
    "rsa",
    "aws",
    "akia",
    "asia",
    "sk_live",
    "rk_live",
    "ghp_",
    "gho_",
    "glpat",
    "xox",
    "slack",
    "stripe",
    "jwt",
    "bearer",
    "secret_key",
    "database_url",
    "postgres",
    "mongodb",
    "mysql",
    "password",
    "passwd",
)


def _truncate_text(value: str, max_len: int = 76) -> str:
    """Potong teks panjang agar tabel terminal tetap rapi."""
    text = str(value or "").strip()
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _normalize_severity(raw_sev: Any, default: str = "INFO") -> str:
    """Petakan label tingkat bahaya EN/ID ke standar VortexAIO."""
    key = str(raw_sev or "").strip().lower()
    return _JS_SEV_NORMALIZE.get(key, default)


def render_classifier_report(
    target: str,
    results: dict,
    saved_files: Optional[dict] = None,
) -> str:
    """
    Tampilkan laporan tabel Rich berbahasa Indonesia untuk hasil klasifikasi URL offline
    dan rekomendasi triase validasi input OWASP.
    """
    data = results or {}
    saved = saved_files or {}

    counts = {key: len(data.get(key) or []) for key, _, _, _, _, _ in _CLASSIFIER_META}
    js_list = data.get("js_files") or []
    has_js_map = any(
        str(u).split("?", 1)[0].split("#", 1)[0].lower().endswith(".js.map")
        for u in js_list
    )

    summary_text = Text()
    summary_text.append("Target        : ", style="bold white")
    summary_text.append(f"{target or '-'}\n", style="bold bright_cyan")
    summary_text.append("Inventaris    : ", style="bold white")
    summary_text.append(f"URL Bersih: {counts['all_clean']}", style="bold bright_green")
    summary_text.append("  |  ", style="dim white")
    summary_text.append(f"JS/Map: {counts['js_files']}", style="bold bright_cyan")
    summary_text.append("  |  ", style="dim white")
    summary_text.append(f"API: {counts['api_endpoints']}\n", style="bold yellow")
    summary_text.append("Prioritas QA  : ", style="bold white")
    summary_text.append(f" SQLi: {counts['sqli']} ", style="bold white on red")
    summary_text.append("  ")
    summary_text.append(f"SSRF/Redir: {counts['ssrf_redirect']}", style="bold bright_red")
    summary_text.append("  |  ")
    summary_text.append(f"LFI: {counts['lfi']}", style="bold bright_red")
    summary_text.append("  |  ")
    summary_text.append(f"IDOR: {counts['idor']}", style="bold bright_red")
    summary_text.append("  |  ")
    summary_text.append(f"XSS: {counts['xss']}", style="bold yellow")

    console.print()
    console.print(
        Panel(
            summary_text,
            title="[bold bright_magenta]HUMAN-READABLE URL CLASSIFIER & OWASP TRIAGE REPORT[/bold bright_magenta]",
            border_style="bright_magenta",
            padding=(0, 2),
        )
    )

    table = Table(
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_magenta",
        show_lines=True,
        expand=True,
    )
    table.add_column("Prioritas", justify="center", width=10)
    table.add_column("Kategori OWASP & Sampel Endpoint", style="bold white", ratio=4)
    table.add_column("Jumlah", justify="right", width=8, style="bold bright_cyan")
    table.add_column("Rekomendasi Verifikasi Manual (Defensif / QA)", style="bright_green", ratio=5)

    plain_lines = [
        f"Target : {target}",
        "Modul  : URL CLASSIFIER & OWASP TRIAGE",
        (
            f"Statistik -> Bersih: {counts['all_clean']} | JS: {counts['js_files']} | "
            f"API: {counts['api_endpoints']} | SQLi: {counts['sqli']} | "
            f"SSRF/Redirect: {counts['ssrf_redirect']} | LFI: {counts['lfi']} | "
            f"IDOR: {counts['idor']} | XSS: {counts['xss']}"
        ),
        "",
    ]

    for key, base_priority, label, owasp_ref, default_fname, recommendation in _CLASSIFIER_META:
        items = list(data.get(key) or [])
        count = len(items)

        priority = base_priority
        if key == "js_files" and has_js_map and count > 0:
            priority = "SEDANG"

        if count == 0:
            prio_badge = Text("KOSONG", style="dim white")
        else:
            prio_badge = Text(priority, style=SEVERITY_STYLE.get(priority, "bold white"))

        cat_block = Text(f"{label}", style="bold white")
        cat_block.append(f" ({owasp_ref})", style="dim white")

        saved_path = saved.get(key) or saved.get(default_fname)
        if saved_path:
            cat_block.append(f"\n[file: {Path(str(saved_path)).name}]", style="dim bright_green")

        if items:
            for sample_url in items[:2]:
                cat_block.append(f"\n↳ {_truncate_text(sample_url, 72)}", style="dim bright_cyan")
            if count > 2:
                cat_block.append(f"\n  (+{count - 2} URL lainnya)", style="dim white")

        count_text = Text(str(count), style="bold bright_cyan" if count > 0 else "dim white")
        table.add_row(prio_badge, cat_block, count_text, recommendation)

        plain_lines.append(f"- [{priority if count else 'KOSONG'}] {label} ({owasp_ref}): {count} URL")
        if saved_path:
            plain_lines.append(f"  File       : {saved_path}")
        if items:
            plain_lines.append(f"  Sampel     : {items[0]}")
        plain_lines.append(f"  Verifikasi : {recommendation}")

    console.print(table)

    if saved:
        saved_lines = Text()
        saved_lines.append(f"Total {len(saved)} file kategori non-kosong berhasil disimpan:\n", style="bold bright_green")
        for key, fpath in saved.items():
            saved_lines.append(f"• {key}: ", style="bold white")
            saved_lines.append(f"{fpath}\n", style="bright_cyan")
        console.print(
            Panel(
                saved_lines,
                title="[bold bright_cyan]OUTPUT KLASIFIKASI OFFLINE (.TXT)[/bold bright_cyan]",
                border_style="bright_green",
                padding=(0, 2),
            )
        )

    return "\n".join(plain_lines)


def _classify_js_secret_severity(label: str, evidence: str, explicit_sev: Any = None) -> str:
    """Tentukan tingkat bahaya KRITIS atau TINGGI untuk indikasi secret di bundle JS."""
    if explicit_sev:
        mapped = _normalize_severity(explicit_sev, "TINGGI")
        if mapped in ("KRITIS", "TINGGI"):
            return mapped
    combined = f"{label} {evidence}".lower()
    if any(hint in combined for hint in _CRITICAL_SECRET_HINTS):
        return "KRITIS"
    return "TINGGI"


def _format_js_secret_item(item: Any, group_label: str = "") -> Finding:
    """Konversi entri secret (dict atau string) menjadi Finding terstruktur."""
    if isinstance(item, dict):
        secret_type = str(
            item.get("type")
            or item.get("name")
            or item.get("title")
            or item.get("kind")
            or group_label
            or "Kunci / Token Hardcoded"
        )
        file_ref = str(item.get("file") or item.get("url") or item.get("source") or "").strip()
        raw_val = str(item.get("value") or item.get("match") or item.get("token") or item.get("evidence") or "").strip()
        line_no = item.get("line")

        ev_parts = []
        if file_ref:
            loc = f"{_truncate_text(file_ref, 56)}"
            if line_no is not None:
                loc = f"{loc}:{line_no}"
            ev_parts.append(loc)
        if raw_val:
            ev_parts.append(f"match={_truncate_text(raw_val, 36)}")
        evidence = " | ".join(ev_parts)
        sev = _classify_js_secret_severity(secret_type, raw_val, item.get("severity"))
        explanation = str(
            item.get("explanation")
            or f"Pola sensitif ({secret_type}) terdeteksi tertanam langsung di dalam kode JavaScript sisi klien."
        )
        impact_next = str(
            item.get("impact_next")
            or item.get("remediation")
            or "Segera rotasi/cabut kredensial terkait, pindahkan ke backend/environment server, dan audit penyalahgunaan log akses."
        )
        return Finding(
            title=f"Indikasi Kebocoran Secret JS: {secret_type}",
            severity=sev,
            explanation=explanation,
            impact_next=impact_next,
            evidence=evidence,
        )

    raw_str = str(item).strip()
    sev = _classify_js_secret_severity(group_label, raw_str)
    return Finding(
        title=f"Indikasi Kebocoran Secret JS: {group_label or 'Token / API Key'}",
        severity=sev,
        explanation="Ditemukan nilai token/kunci hardcoded di dalam bundle JavaScript yang dapat dibaca publik.",
        impact_next="Rotasi kredensial segera, hapus secret dari kode frontend, dan terapkan pembatasan scope/API backend.",
        evidence=_truncate_text(raw_str, 72),
    )


def _extract_js_audit_findings(findings: dict) -> Tuple[List[Finding], Dict[str, Any]]:
    """Normalisasi berbagai bentuk dictionary hasil audit bundle JS menjadi List[Finding]."""
    data = findings or {}
    parsed: List[Finding] = []
    meta: Dict[str, Any] = {
        "scanned_files": data.get("scanned_files") or data.get("files_scanned") or data.get("total_js") or data.get("js_count"),
        "secrets_count": 0,
        "sourcemaps_count": 0,
        "routes_count": 0,
    }

    # 1. Kebocoran Secret / Token / Key (KRITIS / TINGGI)
    for key in ("secrets", "hardcoded_secrets", "leaked_secrets", "tokens", "keys", "credentials"):
        block = data.get(key)
        if not block:
            continue
        if isinstance(block, dict):
            for sub_label, entries in block.items():
                if isinstance(entries, list):
                    for entry in entries:
                        parsed.append(_format_js_secret_item(entry, str(sub_label)))
                        meta["secrets_count"] += 1
                elif entries:
                    parsed.append(_format_js_secret_item(entries, str(sub_label)))
                    meta["secrets_count"] += 1
        elif isinstance(block, list):
            for entry in block:
                parsed.append(_format_js_secret_item(entry))
                meta["secrets_count"] += 1

    # 2. Source Map Terbuka .js.map (SEDANG)
    for key in ("sourcemaps", "source_maps", "exposed_sourcemaps", "js_maps", "maps"):
        block = data.get(key)
        if not block:
            continue
        items = block if isinstance(block, list) else [block]
        for entry in items:
            if isinstance(entry, dict):
                map_url = str(entry.get("url") or entry.get("file") or entry.get("path") or entry)
                sev = _normalize_severity(entry.get("severity"), "SEDANG")
                exp = str(
                    entry.get("explanation")
                    or "File source map (.js.map) terekspos sehingga kode asli frontend sebelum minifikasi (beserta komentar/struktur) dapat direkonstruksi."
                )
                imp = str(
                    entry.get("impact_next")
                    or "Nonaktifkan pembuatan source map pada build produksi (mis. productionSourceMap: false) dan blokir akses *.map di web server/CDN."
                )
            else:
                map_url = str(entry)
                sev = "SEDANG"
                exp = "File source map (.js.map) dapat diakses publik dan membuka struktur kode sumber asli aplikasi frontend."
                imp = "Matikan source map publik di pipeline build produksi atau batasi aksesnya hanya untuk server monitoring internal."
            parsed.append(
                Finding(
                    title="Source Map JavaScript Terbuka (.js.map)",
                    severity=sev,
                    explanation=exp,
                    impact_next=imp,
                    evidence=_truncate_text(map_url, 72),
                )
            )
            meta["sourcemaps_count"] += 1

    # 3. DOM Sinks / Misconfiguration Tambahan (SEDANG)
    for key in ("dom_sinks", "sinks", "warnings"):
        block = data.get(key)
        if not block or not isinstance(block, list):
            continue
        for entry in block:
            if isinstance(entry, dict):
                parsed.append(
                    Finding(
                        title=str(entry.get("title") or "Pola DOM Sink Berisiko di Bundle JS"),
                        severity=_normalize_severity(entry.get("severity"), "SEDANG"),
                        explanation=str(entry.get("explanation") or "Penggunaan sink DOM berpotensi memicu DOM-XSS jika menerima input tidak tersanitasi."),
                        impact_next=str(entry.get("impact_next") or "Ganti innerHTML/eval dengan textContent atau sanitasi DOMPurify."),
                        evidence=_truncate_text(str(entry.get("evidence") or entry.get("file") or ""), 72),
                    )
                )
            else:
                parsed.append(
                    Finding(
                        title="Pola DOM Sink / Peringatan Bundle JS",
                        severity="SEDANG",
                        explanation="Terdeteksi pola fungsi berisiko pada bundle JavaScript.",
                        impact_next="Tinjau alur data menuju sink tersebut dan pastikan input sudah disanitasi.",
                        evidence=_truncate_text(str(entry), 72),
                    )
                )

    # 4. Inventaris Rute API (INFO)
    collected_routes: List[str] = []
    for key in ("api_routes", "endpoints", "api_endpoints", "routes", "discovered_endpoints", "urls"):
        block = data.get(key)
        if not block:
            continue
        if isinstance(block, list):
            for entry in block:
                if isinstance(entry, dict):
                    route_val = str(entry.get("route") or entry.get("url") or entry.get("path") or entry.get("endpoint") or "")
                    if route_val:
                        collected_routes.append(route_val)
                elif str(entry).strip():
                    collected_routes.append(str(entry).strip())
        elif isinstance(block, dict):
            for route_k in block.keys():
                if str(route_k).strip():
                    collected_routes.append(str(route_k).strip())

    # Deduplikasi rute API sambil menjaga urutan
    unique_routes: List[str] = []
    seen_routes = set()
    for r in collected_routes:
        if r not in seen_routes:
            seen_routes.add(r)
            unique_routes.append(r)

    if unique_routes:
        meta["routes_count"] = len(unique_routes)
        preview = ", ".join(_truncate_text(r, 34) for r in unique_routes[:4])
        more = f" (+{len(unique_routes) - 4} rute lainnya)" if len(unique_routes) > 4 else ""
        parsed.append(
            Finding(
                title=f"Inventaris {len(unique_routes)} Rute API dari Bundle JS",
                severity="INFO",
                explanation=(
                    "Ekstraksi statis bundle JavaScript memetakan endpoint API/backend yang dipanggil oleh aplikasi klien."
                ),
                impact_next=(
                    "Pastikan seluruh rute yang terekspos di sisi klien tetap menerapkan autentikasi, "
                    "otorisasi sisi server (BOLA/BFLA), dan rate-limiting."
                ),
                evidence=f"{preview}{more}",
            )
        )

    # 5. Dukungan daftar `findings` generik atau dictionary berbasis severity
    raw_findings_list = data.get("findings")
    if isinstance(raw_findings_list, list):
        for entry in raw_findings_list:
            if isinstance(entry, Finding):
                parsed.append(entry)
            elif isinstance(entry, dict):
                parsed.append(
                    Finding(
                        title=str(entry.get("title") or "Temuan Audit JS"),
                        severity=_normalize_severity(entry.get("severity"), "INFO"),
                        explanation=str(entry.get("explanation") or "-"),
                        impact_next=str(entry.get("impact_next") or entry.get("remediation") or "-"),
                        evidence=_truncate_text(str(entry.get("evidence") or ""), 72),
                    )
                )

    for sev_key, norm_sev in _JS_SEV_NORMALIZE.items():
        # Cek key persis seperti "KRITIS", "TINGGI", "critical", "high", dll.
        for candidate_key in (sev_key, sev_key.upper(), sev_key.capitalize()):
            block = data.get(candidate_key)
            if isinstance(block, list):
                for entry in block:
                    if isinstance(entry, dict):
                        parsed.append(
                            Finding(
                                title=str(entry.get("title") or f"Temuan JS ({norm_sev})"),
                                severity=norm_sev,
                                explanation=str(entry.get("explanation") or "-"),
                                impact_next=str(entry.get("impact_next") or entry.get("remediation") or "-"),
                                evidence=_truncate_text(str(entry.get("evidence") or ""), 72),
                            )
                        )
                    else:
                        parsed.append(
                            Finding(
                                title=f"Temuan Audit JS ({norm_sev})",
                                severity=norm_sev,
                                explanation=str(entry),
                                impact_next="Tinjau temuan pada bundle JS dan terapkan perbaikan sesuai tingkat risiko.",
                                evidence=_truncate_text(str(entry), 72),
                            )
                        )

    if not parsed:
        parsed.append(
            Finding(
                title="Tidak Ada Kebocoran Kunci atau Source Map Terbuka",
                severity="INFO",
                explanation="Pemeriksaan statis bundle JavaScript tidak mendeteksi pola secret hardcoded, source map terbuka, maupun rute API.",
                impact_next="Lanjutkan verifikasi berkala pada setiap build produksi dan pertahankan kebijakan Content-Security-Policy (CSP).",
            )
        )

    return _deduplicate_findings(parsed), meta


def render_js_audit_report(target: str, findings: dict) -> str:
    """
    Tampilkan laporan pemeriksaan keamanan bundle JavaScript dalam format Rich
    berbahasa Indonesia (KRITIS/TINGGI secret, SEDANG source map, INFO inventaris API).
    """
    parsed_findings, meta = _extract_js_audit_findings(findings)

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in parsed_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    header_text = Text()
    header_text.append("Target        : ", style="bold white")
    header_text.append(f"{target or '-'}\n", style="bold bright_cyan")
    if meta.get("scanned_files") is not None:
        header_text.append("Bundle JS     : ", style="bold white")
        header_text.append(f"{meta['scanned_files']} file diperiksa  |  ", style="bright_cyan")
        header_text.append(f"Rute API: {meta['routes_count']}\n", style="bright_green")
    header_text.append("Ringkasan     : ", style="bold white")
    header_text.append(f" KRITIS: {counts['KRITIS']} ", style="bold white on red")
    header_text.append("  ")
    header_text.append(f"TINGGI: {counts['TINGGI']}", style="bold bright_red")
    header_text.append("  |  ")
    header_text.append(f"SEDANG: {counts['SEDANG']}", style="bold yellow")
    header_text.append("  |  ")
    header_text.append(f"RENDAH: {counts['RENDAH']}", style="bold bright_cyan")
    header_text.append("  |  ")
    header_text.append(f"INFO: {counts['INFO']}", style="bold bright_green")

    console.print()
    console.print(
        Panel(
            header_text,
            title="[bold bright_magenta]HUMAN-READABLE JS BUNDLE SECURITY AUDIT[/bold bright_magenta]",
            border_style="bright_magenta",
            padding=(0, 2),
        )
    )

    table = Table(
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_magenta",
        show_lines=True,
        expand=True,
    )
    table.add_column("Bahaya", justify="center", width=10)
    table.add_column("Temuan & Bukti Bundle JS", style="bold white", ratio=3)
    table.add_column("Penjelasan Risiko", style="white", ratio=4)
    table.add_column("Rekomendasi Mitigasi Defensif", style="bright_green", ratio=4)

    for f in parsed_findings:
        sev_badge = Text(f.severity, style=SEVERITY_STYLE.get(f.severity, "bold white"))
        title_block = Text(f.title, style="bold white")
        if f.evidence:
            title_block.append(f"\n↳ {f.evidence}", style="dim bright_cyan")
        table.add_row(sev_badge, title_block, f.explanation, f.impact_next)

    console.print(table)
    return format_plain_summary("js_audit", target, parsed_findings)
