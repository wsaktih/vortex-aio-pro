from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from rich import box
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from utils.config import SESSION, SessionConfig
from utils.runner import console, save_report

try:
    import requests  # type: ignore

    HAS_REQUESTS = True
except ImportError:
    requests = None  # type: ignore
    HAS_REQUESTS = False

try:
    import urllib3  # type: ignore
except ImportError:
    urllib3 = getattr(getattr(requests, "packages", None), "urllib3", None) if requests is not None else None  # type: ignore


# ======================================================================================
# HELPER UMUM
# ======================================================================================

def _pause() -> None:
    try:
        console.print()
        console.input("Tekan [bold bright_cyan]Enter[/bold bright_cyan] untuk melanjutkan...")
    except (KeyboardInterrupt, EOFError):
        console.print()


def _normalize_url(raw: str) -> str:
    """Pastikan target memiliki skema http:// atau https://."""
    url = (raw or "").strip()
    if url and not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    return url


def _check_scope(target: str) -> bool:
    """Scope Guard: tolak eksekusi jika target berada di luar daftar In-Scope aktif."""
    ok, reason = SESSION.is_in_scope(target)
    if not ok:
        console.print(
            Panel(
                f"[bold red]Target diblokir oleh Scope Guard![/bold red]\n{reason}\n\n"
                "[dim]Hanya uji target yang resmi diotorisasi (program bug bounty / scope tertulis). "
                "Atur ulang In-Scope lewat menu pengaturan sesi bila memang berwenang.[/dim]",
                title="[bold red]SCOPE GUARD[/bold red]",
                border_style="red",
            )
        )
    return ok


def _send(
    url: str,
    session: SessionConfig,
    extra_headers: Optional[Dict[str, str]] = None,
    timeout: int = 10,
) -> Dict[str, Any]:
    """Kirim satu request GET mentah, hormati SessionConfig (header/UA/proxy) + header tambahan ad-hoc."""
    http_kwargs = session.get_http_kwargs(timeout=timeout)
    headers = dict(http_kwargs.get("headers") or {})
    headers.update(extra_headers or {})
    proxies = http_kwargs.get("proxies") or {}
    use_proxy = bool(proxies)

    try:
        if HAS_REQUESTS:
            if use_proxy and urllib3 is not None:
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            resp = requests.get(
                url,
                headers=headers,
                proxies=proxies or None,
                timeout=timeout,
                allow_redirects=False,
                verify=not use_proxy,
            )
            return {
                "ok": True,
                "status": resp.status_code,
                "headers": {str(k).lower(): str(v) for k, v in resp.headers.items()},
                "length": len(resp.content or b""),
                "error": None,
            }

        handlers: List[Any] = []
        if use_proxy:
            handlers.append(urllib.request.ProxyHandler(proxies))
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(200_000)
                return {
                    "ok": True,
                    "status": int(getattr(resp, "status", resp.getcode())),
                    "headers": {str(k).lower(): str(v) for k, v in resp.headers.items()},
                    "length": len(body or b""),
                    "error": None,
                }
        except urllib.error.HTTPError as http_err:
            body = http_err.read(200_000) if hasattr(http_err, "read") else b""
            hdrs = (
                {str(k).lower(): str(v) for k, v in http_err.headers.items()}
                if http_err.headers
                else {}
            )
            return {
                "ok": True,
                "status": int(http_err.code),
                "headers": hdrs,
                "length": len(body or b""),
                "error": None,
            }
    except Exception as exc:  # noqa: BLE001 - request bisa gagal karena DNS/timeout/proxy/dll.
        return {"ok": False, "status": None, "headers": {}, "length": 0, "error": str(exc)}


# ======================================================================================
# 403 / 401 BYPASS ENGINE
# ======================================================================================

@dataclass
class BypassFinding:
    kind: str  # "PATH" atau "HEADER"
    label: str
    detail: str
    status_code: Optional[int]
    length: int
    suspicious: bool


def _path_mutations(path: str) -> List[Tuple[str, str]]:
    """Hasilkan daftar (label, path_baru) variasi path untuk uji bypass 401/403."""
    clean = path if path.startswith("/") else f"/{path}"
    stripped = clean.rstrip("/") or "/"
    segment = stripped.rsplit("/", 1)[-1]
    parent = stripped[: -len(segment)] if segment else stripped

    candidates: List[Tuple[str, str]] = [
        ("Trailing slash", f"{stripped}/"),
        ("Double trailing slash", f"{stripped}//"),
        ("Trailing dot-slash", f"{stripped}/."),
        ("Double leading slash", f"//{stripped.lstrip('/')}"),
        ("Case UPPER pada segmen akhir", f"{parent}{segment.upper()}"),
        ("Case lower pada segmen akhir", f"{parent}{segment.lower()}"),
        ("Traversal semu ..;/", f"{stripped}/..;/"),
        ("Semicolon suffix ;/", f"{stripped};/"),
        ("Dot-segment prefix", f"/.{stripped}"),
        ("Dot-segment sisipan", f"{parent}./{segment}"),
        ("Encode titik awal %2e", f"/%2e{stripped}"),
        ("Null-byte semu %00", f"{stripped}%00"),
        ("Encode spasi %20", f"{stripped}%20"),
        ("Encode tab %09", f"{stripped}%09"),
        ("Query kosong ?", f"{stripped}?"),
        ("Ekstensi .json", f"{stripped}.json"),
        ("Ekstensi .html", f"{stripped}.html"),
        ("Double-encode dot %252e", f"{stripped}%252e"),
        ("Wildcard akhir /*", f"{stripped}/*"),
    ]

    seen = set()
    result: List[Tuple[str, str]] = []
    for label, candidate_path in candidates:
        if candidate_path not in seen:
            seen.add(candidate_path)
            result.append((label, candidate_path))
    return result


def _header_mutations(original_path: str, target_url: str) -> List[Tuple[str, Dict[str, str]]]:
    """Hasilkan daftar (label, headers) variasi header untuk uji bypass access-control berbasis header."""
    return [
        ("X-Original-URL", {"X-Original-URL": original_path}),
        ("X-Rewrite-URL", {"X-Rewrite-URL": original_path}),
        ("X-Forwarded-For: 127.0.0.1", {"X-Forwarded-For": "127.0.0.1"}),
        ("X-Forwarded-For: localhost", {"X-Forwarded-For": "localhost"}),
        ("X-Forwarded-For: 10.0.0.1", {"X-Forwarded-For": "10.0.0.1"}),
        ("X-Forwarded-Host: localhost", {"X-Forwarded-Host": "localhost"}),
        ("X-Client-IP: 127.0.0.1", {"X-Client-IP": "127.0.0.1"}),
        ("X-Real-IP: 127.0.0.1", {"X-Real-IP": "127.0.0.1"}),
        ("X-Custom-IP-Authorization: 127.0.0.1", {"X-Custom-IP-Authorization": "127.0.0.1"}),
        ("True-Client-IP: 127.0.0.1", {"True-Client-IP": "127.0.0.1"}),
        ("X-Forwarded-Scheme: https", {"X-Forwarded-Scheme": "https"}),
        ("X-Originating-IP: 127.0.0.1", {"X-Originating-IP": "127.0.0.1"}),
        ("Referer: URL target sendiri", {"Referer": target_url}),
        (
            "User-Agent: Googlebot",
            {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
        ),
        ("X-Host: localhost", {"X-Host": "localhost"}),
        ("X-Forwarded-Port: 80", {"X-Forwarded-Port": "80"}),
    ]


def run_403_bypass() -> None:
    """Uji variasi path & header terhadap endpoint yang mengembalikan 401/403 (hormati Scope Guard)."""
    console.print(
        Panel(
            "[bold white]403/401 Bypass Engine[/bold white]\n"
            "[dim]Menguji variasi path & header pada endpoint yang terkunci (401/403). "
            "Hanya gunakan pada target yang resmi diotorisasi (program bug bounty / scope tertulis).[/dim]",
            border_style="bright_magenta",
        )
    )

    raw_url = Prompt.ask(
        "\n[bold bright_cyan]Masukkan URL endpoint terkunci[/bold bright_cyan] "
        "(contoh: http://target.com/admin atau http://target.com/api/internal)"
    )
    target = _normalize_url(raw_url)
    if not target:
        console.print("[bold red]URL tidak boleh kosong.[/bold red]")
        _pause()
        return

    if not _check_scope(target):
        _pause()
        return

    parsed = urlsplit(target)
    if not parsed.path or parsed.path == "/":
        console.print("[bold red]Masukkan path spesifik yang terkunci, bukan hanya root domain.[/bold red]")
        _pause()
        return

    session = SESSION
    try:
        with console.status("[bold bright_cyan]Mengambil baseline respons...[/bold bright_cyan]", spinner="dots12"):
            baseline = _send(target, session, timeout=10)
    except KeyboardInterrupt:
        console.print("\n[bold yellow][!] Pengambilan baseline dibatalkan (Ctrl+C).[/bold yellow]")
        _pause()
        return

    if not baseline["ok"]:
        console.print(f"[bold red][!] Gagal menghubungi target: {baseline['error']}[/bold red]")
        _pause()
        return

    baseline_status = baseline["status"]
    console.print(
        f"[dim]Baseline status: [bold]{baseline_status}[/bold] | "
        f"Panjang respons: {baseline['length']} bytes[/dim]\n"
    )

    if baseline_status not in (401, 403):
        proceed = Confirm.ask(
            f"[yellow]Baseline status bukan 401/403 (saat ini {baseline_status}). Tetap lanjutkan pengujian?[/yellow]",
            default=False,
        )
        if not proceed:
            _pause()
            return

    findings: List[BypassFinding] = []
    root_url = f"{parsed.scheme}://{parsed.netloc}/"
    interrupted = False

    path_mutations = _path_mutations(parsed.path)
    header_mutations = _header_mutations(parsed.path, target)

    try:
        with console.status(
            f"[bold bright_cyan]Menguji {len(path_mutations)} variasi path...[/bold bright_cyan]", spinner="dots12"
        ):
            for label, new_path in path_mutations:
                if session.delay and session.delay > 0:
                    time.sleep(session.delay)
                mutated_url = urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, parsed.fragment))
                res = _send(mutated_url, session, timeout=10)
                if not res["ok"]:
                    continue
                suspicious = res["status"] not in (None, 401, 403, 404) and res["status"] != baseline_status
                findings.append(BypassFinding("PATH", label, new_path, res["status"], res["length"], suspicious))

        with console.status(
            f"[bold bright_cyan]Menguji {len(header_mutations)} variasi header...[/bold bright_cyan]", spinner="dots12"
        ):
            for label, headers in header_mutations:
                if session.delay and session.delay > 0:
                    time.sleep(session.delay)
                is_rewrite_hdr = any(k.lower() in ("x-original-url", "x-rewrite-url") for k in headers)
                req_url = root_url if is_rewrite_hdr else target
                res = _send(req_url, session, extra_headers=headers, timeout=10)
                if not res["ok"]:
                    continue
                suspicious = res["status"] not in (None, 401, 403, 404) and res["status"] != baseline_status
                detail = ", ".join(f"{k}: {v}" for k, v in headers.items())
                if is_rewrite_hdr:
                    detail = f"GET / | {detail}"
                findings.append(BypassFinding("HEADER", label, detail, res["status"], res["length"], suspicious))
    except KeyboardInterrupt:
        interrupted = True
        console.print("\n[bold yellow][!] Pengujian 403/401 bypass dihentikan oleh user (Ctrl+C).[/bold yellow]")

    if interrupted and not findings:
        _pause()
        return

    _render_bypass_results(baseline_status, findings)
    _save_bypass_report(target, baseline_status, findings)
    _pause()


def _render_bypass_results(baseline_status: int, findings: List[BypassFinding]) -> None:
    table = Table(
        title="[bold bright_magenta]HASIL 403/401 BYPASS ENGINE[/bold bright_magenta]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_cyan",
        expand=True,
    )
    table.add_column("Tipe", width=8, style="bold white")
    table.add_column("Teknik", ratio=4)
    table.add_column("Detail", ratio=5, style="dim white")
    table.add_column("Status", justify="center", width=8)
    table.add_column("Panjang", justify="right", width=10)

    suspicious_count = 0
    for f in sorted(findings, key=lambda x: (not x.suspicious, x.kind)):
        if f.suspicious:
            suspicious_count += 1
        status_style = "bold bright_green" if f.suspicious else "dim white"
        status_text = Text(str(f.status_code) if f.status_code is not None else "ERR", style=status_style)
        table.add_row(f.kind, f.label, f.detail[:70], status_text, str(f.length))

    console.print(
        Panel(table, border_style="bright_green" if suspicious_count else "bright_cyan", padding=(0, 1))
    )

    if suspicious_count:
        console.print(
            Panel(
                f"[bold bright_green][+] Ditemukan {suspicious_count} teknik yang mengubah status "
                f"dari baseline ({baseline_status}).[/bold bright_green]\n"
                "[yellow]Verifikasi manual tetap wajib sebelum melaporkan — periksa apakah konten yang "
                "dikembalikan memang konten terproteksi, bukan halaman error generik.[/yellow]",
                border_style="bright_green",
            )
        )
    else:
        console.print("[dim yellow][!] Tidak ada teknik yang berhasil mengubah status code dari baseline.[/dim yellow]")


def _save_bypass_report(target: str, baseline_status: int, findings: List[BypassFinding]) -> None:
    lines = [f"Baseline status: {baseline_status}", ""]
    for f in findings:
        mark = "[SUSPICIOUS]" if f.suspicious else "[ ]"
        lines.append(f"{mark} {f.kind:7s} | {f.label:32s} | status={f.status_code} len={f.length} | {f.detail}")
    raw_output = "\n".join(lines)

    suspicious = [f for f in findings if f.suspicious]
    if suspicious:
        summary = f"Teknik bypass yang berpotensi berhasil (status berubah dari baseline {baseline_status}):\n"
        summary += "\n".join(f"- {f.kind} | {f.label} -> status {f.status_code}" for f in suspicious)
    else:
        summary = "Tidak ada teknik path/header yang berhasil mengubah status code dari baseline."

    report_path = save_report("403-bypass", target, raw_output, summary)
    console.print(f"\n[bold bright_green][+] Laporan tersimpan di:[/bold bright_green] {report_path}")


# ======================================================================================
# CORS MISCONFIGURATION AUDITOR
# ======================================================================================

@dataclass
class CorsFinding:
    origin_sent: str
    technique: str
    acao: Optional[str]
    acac: Optional[str]
    severity: str  # CRITICAL, MEDIUM, LOW, SAFE, ERROR
    note: str


def _cors_test_origins(target_url: str) -> List[Tuple[str, str]]:
    """Hasilkan daftar (teknik, nilai Origin) untuk menguji CORS misconfiguration."""
    parsed = urlsplit(target_url)
    host = parsed.hostname or ""
    scheme = parsed.scheme or "http"
    return [
        ("Origin arbitrer (domain asing)", "https://vortex-cors-test.example"),
        ("Origin null", "null"),
        ("Subdomain reflektif (prefix sewenang)", f"{scheme}://evil.{host}"),
        ("Suffix trick (domain + evil.com)", f"{scheme}://{host}.evil.com"),
        ("Prefix trick (tanpa titik)", f"{scheme}://evil{host}"),
        ("Port berbeda", f"{scheme}://{host}:4443"),
        ("Downgrade/upgrade skema", f"http://{host}" if scheme == "https" else f"https://{host}"),
    ]


def _classify_cors(origin_sent: str, acao: Optional[str], acac: Optional[str]) -> Tuple[str, str]:
    """Klasifikasikan tingkat risiko berdasarkan kombinasi ACAO + ACAC untuk satu Origin uji."""
    if acao is None:
        return "SAFE", "Tidak ada header Access-Control-Allow-Origin pada respons."

    acac_true = (acac or "").strip().lower() == "true"
    reflects_exact = acao.strip() == origin_sent.strip()

    if acao.strip() == "*":
        if acac_true:
            return (
                "MEDIUM",
                "ACAO=* dikombinasikan dengan ACAC:true (browser modern menolak kombinasi ini, "
                "tapi tetap misconfig di sisi server).",
            )
        return "LOW", "ACAO=* (wildcard) tanpa kredensial — risiko rendah, hanya expose data publik."

    if reflects_exact and acac_true:
        return (
            "CRITICAL",
            "Server MEMANTULKAN Origin sembarang ini secara persis DAN mengizinkan kredensial "
            "(Access-Control-Allow-Credentials: true). Browser korban dengan sesi aktif bisa dibaca "
            "lintas origin -> potensi pencurian data/akun via JavaScript dari domain attacker.",
        )

    if reflects_exact and not acac_true:
        return "MEDIUM", "Server memantulkan Origin sembarang ini tanpa kredensial — tetap mengekspos data ke domain asing."

    return "SAFE", f"ACAO tidak memantulkan origin uji (nilai server: {acao})."


def audit_cors_url(
    url: str,
    session: Optional[SessionConfig] = None,
    timeout: int = 10,
) -> List[CorsFinding]:
    """Jalankan pemeriksaan CORS non-destruktif pada satu URL tanpa interaksi terminal."""
    active_session = session if session is not None else SESSION
    tests = _cors_test_origins(url)
    findings: List[CorsFinding] = []

    for idx, (technique, origin_value) in enumerate(tests):
        if idx > 0 and active_session.delay and active_session.delay > 0:
            time.sleep(active_session.delay)
        res = _send(url, active_session, extra_headers={"Origin": origin_value}, timeout=timeout)
        if not res["ok"]:
            findings.append(
                CorsFinding(origin_value, technique, None, None, "ERROR", res["error"] or "Gagal terhubung")
            )
            continue

        hdrs = res["headers"]
        acao = hdrs.get("access-control-allow-origin")
        acac = hdrs.get("access-control-allow-credentials")
        severity, note = _classify_cors(origin_value, acao, acac)
        findings.append(CorsFinding(origin_value, technique, acao, acac, severity, note))

    return findings


def run_cors_audit() -> None:
    """Audit CORS misconfiguration: cek refleksi Origin sembarang + Access-Control-Allow-Credentials."""
    console.print(
        Panel(
            "[bold white]CORS Misconfiguration Auditor[/bold white]\n"
            "[dim]Mengirim beberapa Origin header berbeda lalu memeriksa apakah server memantulkannya "
            "secara sembarangan (ACAO) sambil mengizinkan kredensial (ACAC: true).[/dim]",
            border_style="bright_magenta",
        )
    )

    raw_url = Prompt.ask(
        "\n[bold bright_cyan]Masukkan URL target[/bold bright_cyan] (endpoint API lebih ideal daripada halaman statis)"
    )
    target = _normalize_url(raw_url)
    if not target:
        console.print("[bold red]URL tidak boleh kosong.[/bold red]")
        _pause()
        return

    if not _check_scope(target):
        _pause()
        return

    session = SESSION
    tests = _cors_test_origins(target)
    findings: List[CorsFinding] = []
    interrupted = False

    try:
        with console.status(
            f"[bold bright_cyan]Menguji {len(tests)} variasi Origin...[/bold bright_cyan]", spinner="dots12"
        ):
            for idx, (technique, origin_value) in enumerate(tests):
                if idx > 0 and session.delay and session.delay > 0:
                    time.sleep(session.delay)
                res = _send(target, session, extra_headers={"Origin": origin_value}, timeout=10)
                if not res["ok"]:
                    findings.append(
                        CorsFinding(origin_value, technique, None, None, "ERROR", res["error"] or "Gagal terhubung")
                    )
                    continue

                hdrs = res["headers"]
                acao = hdrs.get("access-control-allow-origin")
                acac = hdrs.get("access-control-allow-credentials")
                severity, note = _classify_cors(origin_value, acao, acac)
                findings.append(CorsFinding(origin_value, technique, acao, acac, severity, note))
    except KeyboardInterrupt:
        interrupted = True
        console.print("\n[bold yellow][!] Audit CORS dihentikan oleh user (Ctrl+C).[/bold yellow]")

    if interrupted and not findings:
        _pause()
        return

    _render_cors_results(findings)
    _save_cors_report(target, findings)
    _pause()


def _render_cors_results(findings: List[CorsFinding]) -> None:
    table = Table(
        title="[bold bright_magenta]HASIL CORS MISCONFIGURATION AUDITOR[/bold bright_magenta]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_cyan",
        expand=True,
    )
    table.add_column("Teknik", ratio=4)
    table.add_column("Origin Dikirim", ratio=4, style="dim white")
    table.add_column("ACAO", ratio=3)
    table.add_column("ACAC", justify="center", width=8)
    table.add_column("Severity", justify="center", width=10)

    sev_style = {
        "CRITICAL": "bold white on red",
        "MEDIUM": "bold black on yellow",
        "LOW": "bold yellow",
        "SAFE": "bold bright_green",
        "ERROR": "dim red",
    }
    sev_rank = {"CRITICAL": 0, "MEDIUM": 1, "LOW": 2, "ERROR": 3, "SAFE": 4}

    for f in sorted(findings, key=lambda x: sev_rank.get(x.severity, 5)):
        table.add_row(
            f.technique,
            f.origin_sent,
            f.acao or "-",
            f.acac or "-",
            Text(f.severity, style=sev_style.get(f.severity, "white")),
        )

    critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
    console.print(Panel(table, border_style="red" if critical_count else "bright_cyan", padding=(0, 1)))

    for f in findings:
        if f.severity in ("CRITICAL", "MEDIUM"):
            console.print(f"[dim]-> [{f.severity}] {f.technique}: {f.note}[/dim]")

    if critical_count:
        console.print(
            Panel(
                f"[bold white on red] DITEMUKAN {critical_count} CORS MISCONFIGURATION KRITIS! [/bold white on red]",
                border_style="red",
            )
        )


def _save_cors_report(target: str, findings: List[CorsFinding]) -> None:
    lines = [
        f"[{f.severity}] {f.technique} | Origin: {f.origin_sent} | ACAO: {f.acao} | ACAC: {f.acac} | {f.note}"
        for f in findings
    ]
    raw_output = "\n".join(lines)

    critical = [f for f in findings if f.severity == "CRITICAL"]
    medium = [f for f in findings if f.severity == "MEDIUM"]
    if critical:
        summary = "CRITICAL: " + "; ".join(f.technique for f in critical)
    elif medium:
        summary = "MEDIUM: " + "; ".join(f.technique for f in medium)
    else:
        summary = "Tidak ditemukan CORS misconfiguration signifikan."

    report_path = save_report("cors-audit", target, raw_output, summary)
    console.print(f"\n[bold bright_green][+] Laporan tersimpan di:[/bold bright_green] {report_path}")


# ======================================================================================
# MENU
# ======================================================================================

def menu() -> None:
    """Menu interaktif modul Bounty Pro (Target Ketat)."""
    while True:
        console.clear()
        table = Table(
            title="[bold bright_magenta]MODUL [B]: BOUNTY PRO — TARGET KETAT[/bold bright_magenta]",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold bright_magenta",
            expand=True,
        )
        table.add_column("No", justify="center", width=5, style="bold bright_magenta")
        table.add_column("Tool / Fitur", style="bold white", ratio=3)
        table.add_column("Deskripsi", style="dim white", ratio=6)

        table.add_row("1", "403/401 Bypass Engine", "Uji variasi path & header pada endpoint yang terkunci")
        table.add_row("2", "CORS Misconfig Auditor", "Cek refleksi Origin sembarang + Allow-Credentials")
        table.add_row("0", "Kembali", "Kembali ke menu utama VortexAIO Pro")

        console.print(Panel(table, border_style="bright_magenta", padding=(0, 1)))

        choice = Prompt.ask(
            "[bold bright_cyan]Pilih sub-menu Bounty Pro[/bold bright_cyan]",
            choices=["0", "1", "2"],
            default="1",
        )

        if choice == "0":
            return
        elif choice == "1":
            run_403_bypass()
        elif choice == "2":
            run_cors_audit()


__all__ = [
    "BypassFinding",
    "CorsFinding",
    "audit_cors_url",
    "run_403_bypass",
    "run_cors_audit",
    "menu",
]
