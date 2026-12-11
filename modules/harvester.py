from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from rich import box
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from utils.analyzer import render_classifier_report, render_js_audit_report
from utils.classifier import STATIC_EXTENSIONS, classify_urls, save_classified_results
from utils.config import SESSION, extract_hostname
from utils.runner import (
    REPORTS_DIR,
    check_tool,
    console,
    require_tool,
    run_command,
    sanitize_filename,
    save_report,
)

try:
    import requests  # type: ignore

    HAS_REQUESTS = True
except ImportError:
    requests = None  # type: ignore
    HAS_REQUESTS = False

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
MAX_COMBO_JS_FILES = 25
DEFAULT_MAX_JS_BYTES = 3 * 1024 * 1024

# Pola rute API/endpoint internal di dalam bundle JS
JS_API_ROUTE_RE = re.compile(
    r"""(?P<quote>["'`])(?P<route>(?:https?://[^"'`\s<>]+)?/(?:api|v[1-9]\d*|graphql|internal|rest|auth|oauth|swagger|openapi|webhook)(?:/[^"'`\s<>]*)?)(?P=quote)""",
    re.IGNORECASE,
)

# Pola referensi source map JS (# atau @)
SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*([^\s'\"<>]+)")

# Pola deteksi kebocoran secret / konfigurasi frontend
SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "AWS Access Key ID",
        "KRITIS",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "Kredensial AWS Access Key ID ditemukan tertanam di bundle JavaScript sisi klien.",
        "Cabut dan rotasi key AWS melalui IAM segera, lalu pindahkan seluruh akses AWS ke backend/API server.",
    ),
    (
        "Google API Key",
        "TINGGI",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "Google API Key terdeteksi di kode frontend; berisiko penyalahgunaan kuota atau akses API bila pembatasan referrer belum aktif.",
        "Terapkan HTTP referrer/API restriction ketat di Google Cloud Console atau pindahkan pemanggilan sensitif ke backend.",
    ),
    (
        "Firebase Realtime Database URL",
        "SEDANG",
        re.compile(r"(https://[a-zA-Z0-9-]+\.firebaseio\.com)\b", re.IGNORECASE),
        "Endpoint Firebase Realtime Database terdeteksi di konfigurasi frontend.",
        "Pastikan Firebase Security Rules mewajibkan autentikasi dan membatasi akses baca/tulis sesuai hak pengguna.",
    ),
    (
        "Stripe Secret / Restricted Key",
        "KRITIS",
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b"),
        "Kunci rahasia live Stripe ditemukan di bundle JavaScript publik dan dapat disalahgunakan untuk transaksi/data pelanggan.",
        "Segera rotasi key di Stripe Dashboard dan pastikan hanya Publishable Key (pk_*) yang berada di frontend.",
    ),
    (
        "Stripe Test / Webhook Secret",
        "TINGGI",
        re.compile(r"\b((?:sk|rk)_test_[0-9a-zA-Z]{16,}|whsec_[0-9a-zA-Z]{16,})\b"),
        "Kunci test Stripe atau webhook signing secret ditemukan tertanam di kode sisi klien.",
        "Hapus secret dari kode frontend dan rotasi webhook secret bila sudah pernah dipublikasikan.",
    ),
    (
        "JSON Web Token (JWT) Hardcoded",
        "KRITIS",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
        "Token JWT lengkap terdeteksi tertanam langsung di bundle JavaScript.",
        "Cabut token tersebut, periksa masa berlaku/hak aksesnya, dan hindari menanamkan kredensial statis di build frontend.",
    ),
    (
        "Slack Token",
        "KRITIS",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        "Token Slack terdeteksi di bundle JavaScript dan dapat membuka akses workspace atau channel internal.",
        "Segera revoke token di Slack App Management dan audit log penggunaan token.",
    ),
    (
        "GitHub Token",
        "KRITIS",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "Personal Access Token / OAuth Token GitHub tertanam di kode frontend.",
        "Revoke token GitHub segera, audit akses repository, dan pindahkan integrasi ke server backend.",
    ),
    (
        "Private Key Material",
        "KRITIS",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"),
        "Header Private Key ditemukan di dalam file JavaScript frontend.",
        "Hapus private key dari repository/frontend build dan segera ganti pasangan sertifikat/kunci tersebut.",
    ),
    (
        "Sensitive Secret/Token Assignment",
        "TINGGI",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|secret|token)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,120})["']"""
        ),
        "Assignment variabel sensitif (api_key/secret/token) dengan nilai statis terdeteksi di kode frontend.",
        "Periksa apakah nilai tersebut merupakan kredensial produksi atau mock/public key, lalu pindahkan secret asli ke environment server.",
    ),
]

PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "xxxx",
    "dummy",
    "sample",
    "test_key",
    "null",
    "undefined",
    "true",
    "false",
    "localhost",
)


class _ScriptSrcParser(HTMLParser):
    """Parser ringan HTML untuk mengekstrak atribut src pada tag <script>."""

    def __init__(self) -> None:
        super().__init__()
        self.srcs: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "script":
            return
        for key, val in attrs:
            if key.lower() == "src" and val:
                cleaned = val.strip()
                if cleaned:
                    self.srcs.append(cleaned)


def _pause() -> None:
    """Tahan layar agar pengguna dapat membaca output sebelum kembali."""
    try:
        console.print()
        console.input("Tekan [bold bright_cyan]Enter[/bold bright_cyan] untuk melanjutkan...")
    except (KeyboardInterrupt, EOFError):
        console.print()


def _normalize_url(raw: str) -> str:
    """Pastikan target memiliki skema http:// atau https://."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def _clean_domain(raw: str) -> str:
    """Ekstrak hostname/domain bersih lowercase dari input user."""
    return extract_hostname(raw)


def _check_scope_or_warn(target: str) -> bool:
    """Validasi target terhadap SessionConfig.is_in_scope() dengan panel peringatan jelas."""
    allowed, reason = SESSION.is_in_scope(target)
    if not allowed:
        console.print(
            Panel(
                f"[bold red]{reason}[/bold red]\n"
                "[dim]Sesuaikan aturan In-Scope / Out-of-Scope melalui Menu [S] di menu utama.[/dim]",
                title="[bold red]SCOPE GUARD — TARGET DIBLOKIR[/bold red]",
                border_style="red",
            )
        )
        return False

    if SESSION.in_scope or SESSION.out_of_scope:
        console.print(f"[dim bright_green][✓] Scope Check: {reason}[/dim bright_green]")
    return True


def _filter_urls_in_scope(urls: List[str], allow_relative: bool = False) -> Tuple[List[str], int]:
    """Saring daftar URL menggunakan SessionConfig.is_in_scope() sambil menjaga urutan."""
    allowed: List[str] = []
    skipped = 0
    for item in urls:
        line = (item or "").strip()
        if not line:
            continue
        if allow_relative and line.startswith("/") and not line.startswith("//") and not extract_hostname(line):
            allowed.append(line)
            continue
        ok, _ = SESSION.is_in_scope(line)
        if ok:
            allowed.append(line)
        else:
            skipped += 1
    return allowed, skipped


def _mask_secret(value: str) -> str:
    """Masking sebagian karakter nilai secret agar aman ditampilkan di terminal."""
    val = str(value or "").strip()
    if len(val) > 12:
        return f"{val[:4]}...{val[-4:]}"
    if len(val) > 6:
        return f"{val[:2]}***{val[-2:]}"
    return "***MASKED***"


def _extract_url_lines(raw_output: str) -> List[str]:
    """Bersihkan ANSI escape code dan ambil baris URL unik yang valid."""
    clean = ANSI_ESCAPE_RE.sub("", raw_output or "")
    urls: List[str] = []
    seen = set()
    for line in clean.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and "://" not in stripped:
            continue
        token = stripped.split()[0]
        if token not in seen:
            seen.add(token)
            urls.append(token)
    return urls


def _fetch_http_text(
    url: str,
    timeout: int = 15,
    max_bytes: int = DEFAULT_MAX_JS_BYTES,
) -> Tuple[bool, Optional[int], str, str]:
    """Ambil konten teks HTTP/HTTPS dengan mematuhi proxy, header, dan timeout SessionConfig."""
    http_kwargs = SESSION.get_http_kwargs(timeout=timeout)
    headers = http_kwargs.get("headers") or {}
    proxies = http_kwargs.get("proxies") or {}
    req_timeout = int(http_kwargs.get("timeout", timeout))

    if HAS_REQUESTS and requests is not None:
        try:
            resp = requests.get(
                url,
                headers=headers,
                proxies=proxies or None,
                timeout=req_timeout,
                allow_redirects=True,
                stream=True,
            )
            chunks: List[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                remaining = max_bytes - total
                if remaining <= 0:
                    break
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    break
                chunks.append(chunk)
                total += len(chunk)
            encoding = resp.encoding or "utf-8"
            text = b"".join(chunks).decode(encoding, errors="replace")
            if 200 <= resp.status_code < 400:
                return True, resp.status_code, text, ""
            return False, resp.status_code, text, f"HTTP {resp.status_code}"
        except Exception as exc:
            return False, None, "", str(exc)

    try:
        req = urllib.request.Request(url, headers=headers, method="GET")
        if proxies:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
        else:
            opener = urllib.request.build_opener()
        with opener.open(req, timeout=req_timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            raw_bytes = resp.read(max_bytes)
            text = raw_bytes.decode("utf-8", errors="replace")
            return True, status, text, ""
    except urllib.error.HTTPError as exc:
        return False, exc.code, "", f"HTTP {exc.code}"
    except Exception as exc:
        return False, None, "", str(exc)


def _extract_script_urls_from_html(base_url: str, html_text: str) -> List[str]:
    """Ekstrak dan resolusi seluruh URL dari tag <script src='...'>."""
    parser = _ScriptSrcParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass

    raw_srcs = list(parser.srcs)
    if not raw_srcs:
        raw_srcs = re.findall(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", html_text or "", re.IGNORECASE)

    resolved: List[str] = []
    seen = set()
    for src in raw_srcs:
        if src.startswith(("data:", "javascript:", "blob:")):
            continue
        full_url = urljoin(base_url, src)
        if full_url not in seen:
            seen.add(full_url)
            resolved.append(full_url)
    return resolved


def _is_likely_placeholder(secret_type: str, value: str) -> bool:
    """Saring nilai dummy/placeholder/path agar mengurangi false positive pada generic assignment."""
    if secret_type != "Sensitive Secret/Token Assignment":
        return False
    low = value.strip().lower()
    if low.startswith("/") or "://" in low:
        return True
    if any(hint in low for hint in PLACEHOLDER_HINTS):
        return True
    if len(set(low)) <= 3:
        return True
    return False


def analyze_js_content(js_url: str, content: str) -> Dict[str, Any]:
    """
    Analisis statis konten bundle JavaScript menggunakan regex defensif untuk mendeteksi:
    - Rute API / endpoint internal
    - Referensi Source Map (.js.map)
    - Indikasi kebocoran secret / token / konfigurasi sensitif
    """
    routes: List[str] = []
    seen_routes = set()
    for match in JS_API_ROUTE_RE.finditer(content or ""):
        route = match.group("route").strip()
        clean_path = urlsplit(route).path.lower()
        if any(clean_path.endswith(ext) for ext in STATIC_EXTENSIONS):
            continue
        if route not in seen_routes:
            seen_routes.add(route)
            routes.append(route)

    sourcemaps: List[Dict[str, str]] = []
    seen_maps = set()
    for match in SOURCE_MAP_RE.finditer(content or ""):
        raw_ref = match.group(1).strip().rstrip(";")
        if raw_ref.startswith("data:"):
            resolved_ref = f"{js_url} [inline data: sourcemap]"
        else:
            resolved_ref = urljoin(js_url, raw_ref)
        if resolved_ref not in seen_maps:
            seen_maps.add(resolved_ref)
            sourcemaps.append(
                {
                    "url": resolved_ref,
                    "file": js_url,
                    "severity": "SEDANG",
                }
            )

    secrets: List[Dict[str, Any]] = []
    seen_secrets = set()
    text = content or ""
    for secret_type, severity, pattern, explanation, impact_next in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(1).strip()
            if _is_likely_placeholder(secret_type, val):
                continue
            dedup_key = (secret_type, val)
            if dedup_key in seen_secrets:
                continue
            seen_secrets.add(dedup_key)
            line_no = text.count("\n", 0, match.start()) + 1
            secrets.append(
                {
                    "type": secret_type,
                    "severity": severity,
                    "file": js_url,
                    "line": line_no,
                    "value": val,
                    "explanation": explanation,
                    "impact_next": impact_next,
                }
            )

    return {
        "api_routes": routes,
        "sourcemaps": sourcemaps,
        "secrets": secrets,
    }


def _build_js_raw_report(
    target_label: str,
    scanned_urls: List[str],
    skipped_out_of_scope: int,
    full_findings: Dict[str, Any],
    fetch_errors: List[str],
    interrupted: bool = False,
) -> str:
    """Susun laporan teks polos lengkap (nilai penuh tidak disamarkan) untuk disimpan ke reports/."""
    lines: List[str] = [
        f"Target Audit JS      : {target_label}",
        f"Mode Compliance      : {SESSION.summary()}",
        f"File JS Diperiksa    : {len(scanned_urls)}",
        f"Dilewati Out-of-Scope: {skipped_out_of_scope}",
        f"Status               : {'Dihentikan Sebagian (Ctrl+C)' if interrupted else 'Selesai'}",
        "",
        "[ 1. INDIKASI KEBOCORAN SECRET / KONFIGURASI (UNMASKED) ]",
        "-" * 72,
    ]
    secrets = full_findings.get("secrets") or []
    if secrets:
        for idx, item in enumerate(secrets, 1):
            lines.append(
                f"{idx}. [{item['severity']}] {item['type']} | {item['file']}:{item['line']} | value={item['value']}"
            )
    else:
        lines.append("(Tidak ada kebocoran secret yang terdeteksi)")

    lines.extend(["", "[ 2. SOURCE MAP TERDETEKSI (.JS.MAP) ]", "-" * 72])
    sourcemaps = full_findings.get("sourcemaps") or []
    if sourcemaps:
        for idx, sm in enumerate(sourcemaps, 1):
            map_url = sm.get("url") if isinstance(sm, dict) else str(sm)
            lines.append(f"{idx}. {map_url}")
    else:
        lines.append("(Tidak ada referensi source map terdeteksi)")

    lines.extend(["", "[ 3. INVENTARIS RUTE API / ENDPOINT INTERNAL ]", "-" * 72])
    api_routes = full_findings.get("api_routes") or []
    if api_routes:
        for idx, route in enumerate(api_routes, 1):
            lines.append(f"{idx}. {route}")
    else:
        lines.append("(Tidak ada rute API internal diekstrak)")

    if fetch_errors:
        lines.extend(["", "[ 4. CATATAN ERROR PENGAMBILAN FILE JS ]", "-" * 72])
        for err in fetch_errors:
            lines.append(f"- {err}")

    return "\n".join(lines)


def audit_js_urls(
    js_urls: List[str],
    target_label: str,
    extra_sourcemaps: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """
    Unduh & audit daftar URL .js dengan mematuhi scope, proxy, headers, dan delay SessionConfig.
    Mengembalikan (terminal_findings_masked, full_findings_unmasked, full_raw_report).
    """
    unique_urls: List[str] = []
    seen = set()
    for raw in js_urls:
        u = (raw or "").strip()
        if u and u not in seen:
            seen.add(u)
            unique_urls.append(u)

    in_scope_urls, skipped_scope = _filter_urls_in_scope(unique_urls)
    if skipped_scope > 0:
        console.print(f"[bold yellow][SCOPE GUARD][/bold yellow] Melewati {skipped_scope} file JS di luar scope.")

    all_secrets_full: List[Dict[str, Any]] = []
    all_secrets_masked: List[Dict[str, Any]] = []
    all_sourcemaps: List[Dict[str, str]] = []
    seen_maps = set()
    for sm_url in extra_sourcemaps or []:
        cleaned_sm = (sm_url or "").strip()
        if cleaned_sm and cleaned_sm not in seen_maps:
            seen_maps.add(cleaned_sm)
            all_sourcemaps.append({"url": cleaned_sm, "severity": "SEDANG"})

    all_routes: List[str] = []
    seen_routes = set()
    fetch_errors: List[str] = []
    scanned_urls: List[str] = []
    interrupted = False

    if in_scope_urls:
        try:
            with console.status(
                f"[bold bright_cyan]Mengaudit 0/{len(in_scope_urls)} bundle JS... (Ctrl+C untuk berhenti)[/bold bright_cyan]",
                spinner="dots12",
                spinner_style="bright_magenta",
            ) as status:
                for idx, js_url in enumerate(in_scope_urls, 1):
                    status.update(
                        f"[bold bright_cyan]Mengaudit [{idx}/{len(in_scope_urls)}] {js_url[:65]}...[/bold bright_cyan]"
                    )
                    ok, _code, content, err = _fetch_http_text(js_url)
                    if ok:
                        scanned_urls.append(js_url)
                        parsed = analyze_js_content(js_url, content)

                        for route in parsed["api_routes"]:
                            if route not in seen_routes:
                                seen_routes.add(route)
                                all_routes.append(route)

                        for sm in parsed["sourcemaps"]:
                            if sm["url"] not in seen_maps:
                                seen_maps.add(sm["url"])
                                all_sourcemaps.append(sm)

                        for sec in parsed["secrets"]:
                            all_secrets_full.append(sec)
                            masked_sec = dict(sec)
                            masked_sec["value"] = _mask_secret(sec["value"])
                            all_secrets_masked.append(masked_sec)
                    else:
                        fetch_errors.append(f"{js_url} -> {err or 'gagal diakses'}")

                    if idx < len(in_scope_urls) and SESSION.delay and SESSION.delay > 0:
                        time.sleep(SESSION.delay)
        except KeyboardInterrupt:
            interrupted = True
            console.print("\n[bold yellow][!] Audit bundle JS dihentikan pengguna (Ctrl+C). Menampilkan hasil parsial...[/bold yellow]")

    terminal_findings: Dict[str, Any] = {
        "scanned_files": len(scanned_urls),
        "secrets": all_secrets_masked,
        "sourcemaps": all_sourcemaps,
        "api_routes": all_routes,
        "interrupted": interrupted,
    }
    full_findings: Dict[str, Any] = {
        "scanned_files": len(scanned_urls),
        "secrets": all_secrets_full,
        "sourcemaps": all_sourcemaps,
        "api_routes": all_routes,
        "interrupted": interrupted,
    }
    full_raw_report = _build_js_raw_report(
        target_label=target_label,
        scanned_urls=scanned_urls,
        skipped_out_of_scope=skipped_scope,
        full_findings=full_findings,
        fetch_errors=fetch_errors,
        interrupted=interrupted,
    )
    return terminal_findings, full_findings, full_raw_report


def _classify_and_save(
    urls: List[str],
    target_label: str,
    output_dir: Optional[Path] = None,
) -> Tuple[Dict[str, List[str]], Dict[str, str], str]:
    """Klasifikasikan daftar URL via utils/classifier.py, simpan .txt, dan render tabel Rich."""
    classified = classify_urls(urls)
    if output_dir is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = REPORTS_DIR / f"classified_{sanitize_filename(target_label)}_{ts}"
    saved_files = save_classified_results(classified, str(output_dir))
    summary_text = render_classifier_report(target_label, classified, saved_files=saved_files)
    return classified, saved_files, summary_text


def run_katana() -> None:
    """[1] Katana Asset Crawler dengan opsi klasifikasi otomatis."""
    if not require_tool("katana"):
        _pause()
        return

    console.print(f"\n[dim]Profil Sesi Aktif: [bold bright_cyan]{SESSION.summary()}[/bold bright_cyan][/dim]")
    raw_target = Prompt.ask("[bold bright_cyan]Masukkan URL target[/bold bright_cyan] (contoh: https://staging.example.com)")
    target = _normalize_url(raw_target)
    if not target:
        console.print("[bold red]URL target tidak boleh kosong.[/bold red]")
        _pause()
        return

    if not _check_scope_or_warn(target):
        _pause()
        return

    depth_raw = Prompt.ask("[bold bright_cyan]Kedalaman crawl (-d)[/bold bright_cyan]", default="2").strip()
    depth = int(depth_raw) if depth_raw.isdigit() and 1 <= int(depth_raw) <= 5 else 2

    session_flags = SESSION.build_tool_flags("katana")
    cmd = ["katana", "-u", target, "-jc", "-d", str(depth), "-silent", *session_flags]

    res = run_command(cmd, tool_name="katana", target=target, stream=True, auto_save=False)
    urls = _extract_url_lines(res.stdout)
    in_scope_urls, skipped = _filter_urls_in_scope(urls)
    if skipped > 0:
        console.print(f"[bold yellow][SCOPE GUARD][/bold yellow] {skipped} URL di luar scope disaring dari output Katana.")

    if not in_scope_urls:
        console.print("[yellow][!] Tidak ada URL in-scope yang ditemukan oleh Katana.[/yellow]")
        if res.stdout.strip():
            report_path = save_report("katana", target, res.stdout)
            console.print(f"[dim bright_green][+] Raw log tersimpan di: {report_path}[/dim bright_green]")
        _pause()
        return

    console.print(f"\n[bold bright_green][+] Katana menemukan {len(in_scope_urls)} URL in-scope.[/bold bright_green]")
    summary_text = ""
    if Confirm.ask("[bold bright_cyan]Jalankan klasifikasi otomatis URL (utils/classifier.py)?[/bold bright_cyan]", default=True):
        _, _, summary_text = _classify_and_save(in_scope_urls, target)

    report_path = save_report("katana", target, "\n".join(in_scope_urls), summary_text)
    console.print(f"\n[bold bright_green][+] Laporan Katana tersimpan di:[/bold bright_green] {report_path}")
    _pause()


def run_gau() -> None:
    """[2] GAU Historical Inventory dengan filter scope ketat & klasifikasi otomatis."""
    if not require_tool("gau"):
        _pause()
        return

    console.print(f"\n[dim]Profil Sesi Aktif: [bold bright_cyan]{SESSION.summary()}[/bold bright_cyan][/dim]")
    raw_target = Prompt.ask("[bold bright_cyan]Masukkan domain target[/bold bright_cyan] (contoh: example.com)")
    domain = _clean_domain(raw_target)
    if not domain:
        console.print("[bold red]Domain target tidak boleh kosong.[/bold red]")
        _pause()
        return

    if not _check_scope_or_warn(domain):
        _pause()
        return

    include_subs = Confirm.ask("[bold bright_cyan]Sertakan subdomain (--subs)?[/bold bright_cyan]", default=False)
    session_flags = SESSION.build_tool_flags("gau")
    cmd = ["gau", *session_flags]
    if include_subs:
        cmd.append("--subs")
    cmd.append(domain)

    res = run_command(
        cmd,
        tool_name="gau",
        target=domain,
        stream=False,
        auto_save=False,
        spinner_text=f"[bold bright_cyan]Mengumpulkan arsip URL historis GAU untuk {domain}... (Ctrl+C untuk batal)[/bold bright_cyan]",
    )

    raw_urls = _extract_url_lines(res.stdout)
    in_scope_urls, skipped = _filter_urls_in_scope(raw_urls)

    console.print(
        f"\n[bold bright_cyan][GAU][/bold bright_cyan] Total mentah: {len(raw_urls)} | "
        f"[bold bright_green]Lolos Scope: {len(in_scope_urls)}[/bold bright_green] | "
        f"[yellow]Dibuang Out-of-Scope: {skipped}[/yellow]"
    )

    if not in_scope_urls:
        console.print("[yellow][!] Tidak ada URL historis yang lolos filter scope.[/yellow]")
        _pause()
        return

    _, _, summary_text = _classify_and_save(in_scope_urls, domain)
    report_path = save_report("gau", domain, "\n".join(in_scope_urls), summary_text)
    console.print(f"\n[bold bright_green][+] Laporan GAU tersimpan di:[/bold bright_green] {report_path}")
    _pause()


def run_js_auditor() -> None:
    """[3] JS Bundle Secret-Leak & Route Auditor (Native Python)."""
    console.print(f"\n[dim]Profil Sesi Aktif: [bold bright_cyan]{SESSION.summary()}[/bold bright_cyan][/dim]")
    console.print("\n[bold white]Sumber Bundle JavaScript yang Akan Diaudit:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] URL Halaman Staging / Aplikasi (ekstrak otomatis tag <script src>)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Satu URL File .js Langsung")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] File Lokal .txt Berisi Daftar URL .js")

    mode = Prompt.ask("[bold bright_cyan]Pilih sumber[/bold bright_cyan]", choices=["1", "2", "3"], default="1")
    js_urls: List[str] = []
    target_label = "js_audit"

    if mode == "1":
        page_url = _normalize_url(
            Prompt.ask("[bold bright_cyan]Masukkan URL halaman staging/aplikasi[/bold bright_cyan]")
        )
        if not page_url or not _check_scope_or_warn(page_url):
            _pause()
            return
        target_label = page_url
        with console.status(
            f"[bold bright_cyan]Mengambil HTML dan mengekstrak <script src> dari {page_url}...[/bold bright_cyan]",
            spinner="dots12",
            spinner_style="bright_magenta",
        ):
            ok, status_code, html_text, err = _fetch_http_text(page_url)

        if not ok:
            console.print(f"[bold red][!] Gagal mengambil halaman ({err or status_code}).[/bold red]")
            _pause()
            return

        js_urls = _extract_script_urls_from_html(page_url, html_text)
        console.print(f"[bold bright_green][+] Ditemukan {len(js_urls)} tag <script src> pada halaman.[/bold bright_green]")

    elif mode == "2":
        js_url = _normalize_url(Prompt.ask("[bold bright_cyan]Masukkan URL file .js[/bold bright_cyan]"))
        if not js_url or not _check_scope_or_warn(js_url):
            _pause()
            return
        target_label = js_url
        js_urls = [js_url]

    else:
        file_input = Prompt.ask("[bold bright_cyan]Masukkan path file .txt berisi daftar URL .js[/bold bright_cyan]").strip()
        fpath = Path(file_input).expanduser()
        if not fpath.is_file():
            console.print(f"[bold red]File tidak ditemukan: {fpath}[/bold red]")
            _pause()
            return
        target_label = fpath.name
        raw_lines = _extract_url_lines(fpath.read_text(encoding="utf-8", errors="replace"))
        js_urls = [_normalize_url(ln) for ln in raw_lines if ln]

    if not js_urls:
        console.print("[yellow][!] Tidak ada URL .js yang tersedia untuk diaudit.[/yellow]")
        _pause()
        return

    terminal_findings, _, full_raw_report = audit_js_urls(js_urls, target_label)
    summary_text = render_js_audit_report(target_label, terminal_findings)
    report_path = save_report("js_audit", target_label, full_raw_report, summary_text)
    console.print(f"\n[bold bright_green][+] Laporan lengkap JS Audit tersimpan di:[/bold bright_green] {report_path}")
    _pause()


def _summarize_arjun_output(target: str, method: str, raw_output: str) -> str:
    """Buat ringkasan bahasa Indonesia untuk output temuan parameter Arjun."""
    clean = ANSI_ESCAPE_RE.sub("", raw_output or "")
    lines = [
        f"Target : {target}",
        f"Method : {method}",
        "Modul  : ARJUN PARAMETER INVENTORY",
        "",
    ]
    param_lines = [
        ln.strip()
        for ln in clean.splitlines()
        if "parameter" in ln.lower() or "heuristic" in ln.lower() or "[+]" in ln
    ]
    if param_lines:
        lines.append("Ringkasan Parameter Terdeteksi:")
        lines.extend(f"- {ln}" for ln in param_lines[:30])
    else:
        lines.append("Tidak ada parameter tersembunyi yang terkonfirmasi pada log Arjun.")
    return "\n".join(lines)


def run_arjun() -> None:
    """[4] Arjun Parameter Inventory (GET/POST + SessionConfig headers/proxy/delay)."""
    if not require_tool("arjun"):
        _pause()
        return

    console.print(f"\n[dim]Profil Sesi Aktif: [bold bright_cyan]{SESSION.summary()}[/bold bright_cyan][/dim]")
    raw_url = Prompt.ask("[bold bright_cyan]Masukkan URL target[/bold bright_cyan] (contoh: https://staging.example.com/search)")
    target = _normalize_url(raw_url)
    if not target:
        console.print("[bold red]URL target tidak boleh kosong.[/bold red]")
        _pause()
        return

    if not _check_scope_or_warn(target):
        _pause()
        return

    method = Prompt.ask(
        "[bold bright_cyan]Pilih HTTP method[/bold bright_cyan]",
        choices=["GET", "POST"],
        default="GET",
    ).upper()

    session_flags = SESSION.build_tool_flags("arjun")
    cmd = ["arjun", "-u", target, "-m", method, *session_flags]

    extra_env: Optional[Dict[str, str]] = None
    if SESSION.proxy:
        extra_env = {
            "HTTP_PROXY": SESSION.proxy,
            "HTTPS_PROXY": SESSION.proxy,
            "http_proxy": SESSION.proxy,
            "https_proxy": SESSION.proxy,
        }
        console.print(f"[dim]Proxy sesi ({SESSION.proxy}) disuntikkan ke Arjun via HTTP_PROXY/HTTPS_PROXY.[/dim]")

    res = run_command(
        cmd,
        tool_name="arjun",
        target=target,
        stream=True,
        auto_save=False,
        extra_env=extra_env,
    )

    summary_text = _summarize_arjun_output(target, method, res.stdout)
    report_path = save_report("arjun", target, res.stdout, summary_text)
    console.print(f"\n[bold bright_green][+] Hasil inventaris parameter Arjun tersimpan di:[/bold bright_green] {report_path}")
    _pause()


def run_offline_classifier() -> None:
    """[5] Offline URL Log Classifier melalui utils/classifier.py."""
    file_input = Prompt.ask("\n[bold bright_cyan]Masukkan path file .txt daftar URL[/bold bright_cyan]").strip()
    fpath = Path(file_input).expanduser()
    if not fpath.is_file():
        console.print(f"[bold red]File tidak ditemukan: {fpath}[/bold red]")
        _pause()
        return

    raw_lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
    target_lines = raw_lines
    if SESSION.in_scope or SESSION.out_of_scope:
        filtered, skipped = _filter_urls_in_scope(raw_lines, allow_relative=True)
        console.print(
            f"[dim][SCOPE GUARD] Lolos: {len(filtered)} baris | Dilewati Out-of-Scope: {skipped} baris.[/dim]"
        )
        target_lines = filtered

    if not target_lines:
        console.print("[yellow][!] Tidak ada baris URL yang tersisa untuk diklasifikasikan.[/yellow]")
        _pause()
        return

    classified, _, summary_text = _classify_and_save(target_lines, fpath.stem)
    report_path = save_report(
        "classifier",
        fpath.name,
        "\n".join(classified.get("all_clean") or []),
        summary_text,
    )
    console.print(f"\n[bold bright_green][+] Ringkasan laporan tersimpan di:[/bold bright_green] {report_path}")
    _pause()


def run_full_audit_combo() -> None:
    """[6] Full Asset Audit Combo: Katana + GAU -> Classifier -> JS Auditor (max 25 file)."""
    has_katana = check_tool("katana")
    has_gau = check_tool("gau")
    if not has_katana and not has_gau:
        require_tool("katana")
        require_tool("gau")
        _pause()
        return

    if not has_katana:
        require_tool("katana")
        if not Confirm.ask("[bold yellow]Katana belum terpasang. Lanjutkan combo hanya dengan GAU?[/bold yellow]", default=True):
            _pause()
            return
    if not has_gau:
        require_tool("gau")
        if not Confirm.ask("[bold yellow]GAU belum terpasang. Lanjutkan combo hanya dengan Katana?[/bold yellow]", default=True):
            _pause()
            return

    console.print(f"\n[dim]Profil Sesi Aktif: [bold bright_cyan]{SESSION.summary()}[/bold bright_cyan][/dim]")
    raw_target = Prompt.ask("[bold bright_cyan]Masukkan 1 domain target in-scope[/bold bright_cyan] (contoh: staging.example.com)")
    domain = _clean_domain(raw_target)
    if not domain:
        console.print("[bold red]Domain target tidak boleh kosong.[/bold red]")
        _pause()
        return

    if not _check_scope_or_warn(domain):
        _pause()
        return

    depth = 2
    if has_katana:
        depth_raw = Prompt.ask("[bold bright_cyan]Kedalaman crawl Katana (-d)[/bold bright_cyan]", default="2").strip()
        depth = int(depth_raw) if depth_raw.isdigit() and 1 <= int(depth_raw) <= 5 else 2

    include_subs = False
    if has_gau:
        include_subs = Confirm.ask("[bold bright_cyan]GAU sertakan subdomain (--subs)?[/bold bright_cyan]", default=False)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    combo_dir = REPORTS_DIR / f"harvest_{sanitize_filename(domain)}_{ts}"
    combo_dir.mkdir(parents=True, exist_ok=True)
    console.print(f"\n[bold bright_cyan][*][/bold bright_cyan] Direktori output combo: [bold white]{combo_dir}[/bold white]")

    katana_urls: List[str] = []
    gau_urls: List[str] = []

    if has_katana:
        base_url = _normalize_url(raw_target) if "://" in raw_target else f"https://{domain}"
        k_cmd = ["katana", "-u", base_url, "-jc", "-d", str(depth), "-silent", *SESSION.build_tool_flags("katana")]
        k_res = run_command(k_cmd, tool_name="katana", target=base_url, stream=True, auto_save=False)
        katana_urls = _extract_url_lines(k_res.stdout)
        (combo_dir / "raw_katana.txt").write_text("\n".join(katana_urls) + ("\n" if katana_urls else ""), encoding="utf-8")

    if has_gau:
        g_cmd = ["gau", *SESSION.build_tool_flags("gau")]
        if include_subs:
            g_cmd.append("--subs")
        g_cmd.append(domain)
        g_res = run_command(
            g_cmd,
            tool_name="gau",
            target=domain,
            stream=False,
            auto_save=False,
            spinner_text=f"[bold bright_cyan]Menarik arsip historis GAU untuk {domain}...[/bold bright_cyan]",
        )
        gau_urls = _extract_url_lines(g_res.stdout)
        (combo_dir / "raw_gau.txt").write_text("\n".join(gau_urls) + ("\n" if gau_urls else ""), encoding="utf-8")

    merged_raw = katana_urls + gau_urls
    in_scope_urls, skipped_scope = _filter_urls_in_scope(merged_raw)

    if not in_scope_urls:
        console.print("[yellow][!] Tidak ada URL in-scope yang berhasil dikumpulkan dari Katana/GAU.[/yellow]")
        _pause()
        return

    classified, saved_files, classifier_summary = _classify_and_save(in_scope_urls, domain, output_dir=combo_dir)

    raw_js_entries = list(classified.get("js_files") or [])
    direct_maps = [u for u in raw_js_entries if u.split("?", 1)[0].lower().endswith(".js.map")]
    js_candidates = [u for u in raw_js_entries if not u.split("?", 1)[0].lower().endswith(".js.map")]
    js_batch = js_candidates[:MAX_COMBO_JS_FILES]

    if len(js_candidates) > MAX_COMBO_JS_FILES:
        console.print(
            f"[dim yellow][*] Ditemukan {len(js_candidates)} file .js unik; mengaudit maksimal {MAX_COMBO_JS_FILES} file pertama.[/dim yellow]"
        )

    js_summary = ""
    full_findings: Dict[str, Any] = {"scanned_files": 0, "secrets": [], "sourcemaps": [], "api_routes": []}
    if js_batch or direct_maps:
        terminal_findings, full_findings, full_js_report = audit_js_urls(
            js_batch,
            domain,
            extra_sourcemaps=direct_maps,
        )
        js_summary = render_js_audit_report(domain, terminal_findings)
        (combo_dir / "js_audit_full.txt").write_text(full_js_report + "\n", encoding="utf-8")
    else:
        console.print("[dim yellow][*] Tidak ada file .js/.js.map pada hasil klasifikasi untuk diaudit.[/dim yellow]")

    combo_lines = [
        f"Domain Target          : {domain}",
        f"Direktori Output       : {combo_dir}",
        f"URL Katana (Mentah)    : {len(katana_urls)}",
        f"URL GAU (Mentah)       : {len(gau_urls)}",
        f"URL Dilewati (Scope)   : {skipped_scope}",
        f"URL Unik Bersih        : {len(classified.get('all_clean') or [])}",
        f"Endpoint API           : {len(classified.get('api_endpoints') or [])}",
        f"File JS Unik Ditemukan : {len(raw_js_entries)} (Diaudit: {full_findings.get('scanned_files', 0)}/{MAX_COMBO_JS_FILES})",
        f"Indikasi Secret JS     : {len(full_findings.get('secrets') or [])}",
        f"Source Map Terdeteksi  : {len(full_findings.get('sourcemaps') or [])}",
        f"Rute API dari JS       : {len(full_findings.get('api_routes') or [])}",
        f"File Klasifikasi       : {len(saved_files)} file (.txt)",
    ]
    combo_overview = "\n".join(combo_lines)
    (combo_dir / "combo_summary.txt").write_text(
        combo_overview + "\n\n" + classifier_summary + ("\n\n" + js_summary if js_summary else ""),
        encoding="utf-8",
    )

    console.print()
    console.print(
        Panel(
            Text(combo_overview, style="white"),
            title="[bold bright_green]RINGKASAN LENGKAP FULL ASSET AUDIT COMBO[/bold bright_green]",
            border_style="bright_green",
            padding=(1, 2),
        )
    )

    report_path = save_report(
        "harvest_combo",
        domain,
        (combo_dir / "combo_summary.txt").read_text(encoding="utf-8", errors="replace"),
        combo_overview,
    )
    console.print(f"[bold bright_green][+] Laporan master combo tersimpan di:[/bold bright_green] {report_path}")
    _pause()


def menu() -> None:
    """Menu interaktif Modul [H]: Deep Harvester & JS Bundle Auditor."""
    while True:
        console.clear()
        table = Table(
            title="[bold bright_magenta]MODUL H: DEEP HARVESTER & JS BUNDLE AUDITOR[/bold bright_magenta]",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold bright_magenta",
            expand=True,
        )
        table.add_column("No", justify="center", width=5, style="bold bright_magenta")
        table.add_column("Fitur / Tool", style="bold white", ratio=3)
        table.add_column("Deskripsi", style="dim white", ratio=6)

        table.add_row("1", "Katana Asset Crawler", "Crawling endpoint & JS aktif (-jc) sesuai profil SessionConfig")
        table.add_row("2", "GAU Historical Inventory", "Tarik arsip URL historis (--subs opsional) + filter scope + classifier")
        table.add_row("3", "JS Bundle Secret-Leak & Route Auditor", "Audit rute API, source map, & kebocoran secret frontend (Native Python)")
        table.add_row("4", "Arjun Parameter Inventory", "Temukan parameter GET/POST tersembunyi dengan headers/proxy/delay sesi")
        table.add_row("5", "Offline URL Log Classifier", "Pilah daftar URL lokal (.txt) ke kategori OWASP via utils/classifier.py")
        table.add_row("6", "Full Asset Audit Combo", "Katana + GAU -> Classifier -> JS Auditor (maks 25 JS) + ringkasan")
        table.add_row("0", "Kembali", "Kembali ke menu utama VortexAIO Pro")

        console.print(
            Panel(
                table,
                subtitle=f"[dim]{SESSION.summary()}[/dim]",
                border_style="bright_magenta",
                padding=(0, 1),
            )
        )

        try:
            choice = Prompt.ask(
                "[bold bright_cyan]Pilih sub-menu Harvester[/bold bright_cyan]",
                choices=["0", "1", "2", "3", "4", "5", "6"],
                default="1",
            )
        except (KeyboardInterrupt, EOFError):
            return

        if choice == "0":
            return
        elif choice == "1":
            run_katana()
        elif choice == "2":
            run_gau()
        elif choice == "3":
            run_js_auditor()
        elif choice == "4":
            run_arjun()
        elif choice == "5":
            run_offline_classifier()
        elif choice == "6":
            run_full_audit_combo()
