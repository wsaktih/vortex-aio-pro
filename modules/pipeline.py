"""
Modul 1-Klik Deep Pipeline v2 untuk VortexAIO Pro.
Orkestrator audit keamanan web terpadu 6-tahap yang terintegrasi dengan
Scope Guard, WAF Auto-Stealth, Graceful Tool Fallback, dan Executive Report.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from rich import box
from rich.columns import Columns
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from modules.bounty_pro import CorsFinding, audit_cors_url
from modules.harvester import (
    _extract_url_lines,
    _filter_urls_in_scope,
    _mask_secret,
    audit_js_urls,
)
from utils.analyzer import (
    SEVERITY_ORDER,
    SEVERITY_STYLE,
    Finding,
    analyze_and_render,
    render_classifier_report,
    render_js_audit_report,
)
from utils.classifier import CATEGORY_KEYS, classify_urls, save_classified_results
from utils.config import SESSION, extract_hostname
from utils.runner import (
    ENV,
    REPORTS_DIR,
    check_tool,
    console,
    run_command,
    sanitize_filename,
)
from utils.waf import WafDetectionResult, detect_waf, render_waf_result

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")

MAX_PIPELINE_JS_FILES = 20
MAX_CORS_API_SAMPLES = 5
MAX_DALFOX_URLS = 15

PIPELINE_TOOLS = ("subfinder", "httpx", "katana", "gau", "nuclei", "dalfox")

STAGE_TITLES: List[Tuple[int, str]] = [
    (1, "Asset Discovery (Subfinder & HTTPX)"),
    (2, "WAF/CDN Fingerprint & Auto-Stealth"),
    (3, "Endpoint Harvesting & OWASP Triage"),
    (4, "JS Bundle Hygiene Audit"),
    (5, "Targeted Security Checks (CORS / Nuclei / Dalfox)"),
    (6, "Unified Executive Report"),
]

_CORS_SEV_MAP = {
    "CRITICAL": "KRITIS",
    "MEDIUM": "SEDANG",
    "LOW": "RENDAH",
}


@dataclass
class StageRecord:
    """Catatan status dan ringkasan eksekusi per tahap pipeline."""

    stage_num: int
    name: str
    status: str = "PENDING"  # PENDING | SELESAI | SKIPPED | ERROR | INTERRUPTED
    detail: str = "-"
    duration: float = 0.0


@dataclass
class PipelineContext:
    """State terpadu untuk satu sesi eksekusi Deep Pipeline v2."""

    raw_target: str
    domain: str
    primary_url: str
    scope_mode: str  # "single" | "full"
    nuclei_mode: str  # "tags" | "severity"
    enable_dalfox: bool
    session_dir: Path
    classified_dir: Path
    stages: List[StageRecord] = field(default_factory=list)
    initial_mode: str = "normal"
    auto_stealth_triggered: bool = False
    subdomains: List[str] = field(default_factory=list)
    live_hosts: List[str] = field(default_factory=list)
    waf_result: Optional[WafDetectionResult] = None
    harvest_raw_count: int = 0
    harvest_in_scope_count: int = 0
    harvest_skipped_scope: int = 0
    classified: Dict[str, List[str]] = field(
        default_factory=lambda: {k: [] for k in CATEGORY_KEYS}
    )
    classified_files: Dict[str, str] = field(default_factory=dict)
    js_total_candidates: int = 0
    js_scanned: int = 0
    js_full_findings: Dict[str, Any] = field(
        default_factory=lambda: {
            "scanned_files": 0,
            "secrets": [],
            "sourcemaps": [],
            "api_routes": [],
            "interrupted": False,
        }
    )
    cors_results: Dict[str, List[CorsFinding]] = field(default_factory=dict)
    nuclei_findings: List[Finding] = field(default_factory=list)
    nuclei_raw: str = ""
    dalfox_findings: List[Finding] = field(default_factory=list)
    dalfox_raw: str = ""
    dalfox_targets_count: int = 0
    artifacts: List[Path] = field(default_factory=list)
    started_at: datetime = field(default_factory=datetime.now)
    finished_at: Optional[datetime] = None
    interrupted: bool = False
    interrupted_stage: str = ""


def _pause() -> None:
    """Tahan layar agar user dapat membaca hasil sebelum kembali ke menu utama."""
    try:
        console.print()
        console.input("Tekan [bold bright_cyan]Enter[/bold bright_cyan] untuk kembali ke menu...")
    except (KeyboardInterrupt, EOFError):
        console.print()


def _normalize_url(raw: str) -> str:
    """Pastikan target memiliki skema http:// atau https:// (default https://)."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def _extract_httpx_urls(raw_output: str) -> List[str]:
    """Ekstrak daftar URL unik yang valid dari output httpx (hapus ANSI & kolom metadata)."""
    clean = ANSI_ESCAPE_RE.sub("", raw_output or "")
    urls: List[str] = []
    seen = set()
    for line in clean.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        token = stripped.split()[0]
        if token.startswith(("http://", "https://")) and token not in seen:
            seen.add(token)
            urls.append(token)
    return urls


def _record_artifact(ctx: PipelineContext, path: Path) -> None:
    """Daftarkan file artefak ke context tanpa duplikasi."""
    if path not in ctx.artifacts:
        ctx.artifacts.append(path)


def _get_stage(ctx: PipelineContext, stage_num: int) -> StageRecord:
    """Ambil StageRecord berdasarkan nomor tahap (1..6)."""
    for st in ctx.stages:
        if st.stage_num == stage_num:
            return st
    raise KeyError(f"Stage {stage_num} tidak ditemukan.")


def _mark_stage(
    ctx: PipelineContext,
    stage_num: int,
    status: str,
    detail: str,
    duration: float = 0.0,
) -> None:
    """Perbarui status dan catatan satu tahap."""
    st = _get_stage(ctx, stage_num)
    st.status = status
    st.detail = detail
    st.duration = duration


def _print_stage_header(stage_num: int, title: str) -> None:
    """Tampilkan pemisah header tahap bergaya neon."""
    console.print()
    console.rule(
        f"[bold bright_magenta]STAGE {stage_num}/6 — {title}[/bold bright_magenta]",
        style="bright_cyan",
    )


def _print_skipped_tool(tool_name: str, note: str = "") -> None:
    """Tampilkan status SKIPPED yang rapi bila tool CLI tidak terpasang."""
    msg = Text()
    msg.append("[SKIPPED] ", style="bold yellow")
    msg.append(f"Tool '{tool_name}' belum terpasang di sistem.", style="white")
    if note:
        msg.append(f" {note}", style="dim white")
    console.print(msg)


def _render_preflight_banner() -> None:
    """Tampilkan banner pembuka Deep Pipeline v2, ringkasan sesi, dan kesiapan tools."""
    console.clear()
    flow_text = Text()
    flow_text.append("Alur Orkestrasi Terpadu (6 Tahap):\n", style="bold bright_cyan")
    for num, name in STAGE_TITLES:
        flow_text.append(f"  [{num}] ", style="bold bright_magenta")
        flow_text.append(f"{name}\n", style="white")
    flow_text.append("\nProfil Sesi Aktif: ", style="dim white")
    flow_text.append(SESSION.summary(), style="bold bright_cyan")

    console.print(
        Panel(
            flow_text,
            title="[bold bright_magenta]VORTEXAIO v2.0 — DEEP PIPELINE (1-KLIK)[/bold bright_magenta]",
            subtitle=f"[dim]{ENV.display_name}[/dim]",
            border_style="bright_magenta",
            box=box.ROUNDED,
            padding=(0, 2),
        )
    )

    badges = []
    for tool in PIPELINE_TOOLS:
        if check_tool(tool):
            badges.append(Text(f"● {tool}", style="bold bright_green"))
        else:
            badges.append(Text(f"○ {tool} (skip)", style="bold yellow"))

    console.print(
        Panel(
            Columns(badges, equal=True, expand=True),
            title="[bold bright_cyan]KESIAPAN TOOL PIPELINE (● READY  ○ GRACEFUL SKIP)[/bold bright_cyan]",
            border_style="bright_cyan",
            padding=(0, 2),
        )
    )


def _preflight_and_setup() -> Optional[PipelineContext]:
    """Jalankan Pre-Flight input, validasi Scope Guard, dan siapkan direktori sesi."""
    _render_preflight_banner()

    try:
        raw_target = Prompt.ask(
            "\n[bold bright_cyan]Masukkan Target (domain atau URL staging/resmi)[/bold bright_cyan] "
            "(contoh: staging.example.com atau https://app.example.com)"
        ).strip()
        if not raw_target:
            console.print("[bold red][!] Target tidak boleh kosong.[/bold red]")
            _pause()
            return None

        allowed, reason = SESSION.is_in_scope(raw_target)
        if not allowed:
            console.print(
                Panel(
                    Text.assemble(
                        ("Target ditolak oleh Scope Guard!\n", "bold red"),
                        (f"{reason}\n\n", "white"),
                        (
                            "Hanya uji lingkungan staging/aplikasi resmi yang berada di dalam In-Scope aktif. "
                            "Sesuaikan aturan scope melalui Menu [S].",
                            "dim white",
                        ),
                    ),
                    title="[bold red]SCOPE GUARD — TARGET DIBLOKIR[/bold red]",
                    border_style="red",
                )
            )
            _pause()
            return None

        domain = extract_hostname(raw_target)
        if not domain:
            console.print("[bold red][!] Hostname/domain target tidak valid.[/bold red]")
            _pause()
            return None

        if SESSION.in_scope or SESSION.out_of_scope:
            console.print(Text(f"[✓] Scope Guard: {reason}", style="bold bright_green"))

        console.print("\n[bold white]Pilih Mode Cakupan Target:[/bold white]")
        console.print("  [bold bright_cyan][1][/bold bright_cyan] Single Target URL  (Fokus 1 host/URL langsung, lewati enumerasi subdomain)")
        console.print("  [bold bright_cyan][2][/bold bright_cyan] Full Domain Audit  (Enumerasi subdomain pasif -> filter host aktif)")

        scope_choice = Prompt.ask(
            "[bold bright_cyan]Pilih mode cakupan[/bold bright_cyan]",
            choices=["1", "2"],
            default="1",
        )
        scope_mode = "single" if scope_choice == "1" else "full"

        console.print("\n[bold white]Pilih Profil Scan Nuclei (Stage 5):[/bold white]")
        console.print("  [bold bright_cyan][1][/bold bright_cyan] Targeted Tags      (-tags exposure,misconfig,panel — cepat, default)")
        console.print("  [bold bright_cyan][2][/bold bright_cyan] Severity Filter    (-severity critical,high,medium)")

        nuclei_choice = Prompt.ask(
            "[bold bright_cyan]Pilih profil Nuclei[/bold bright_cyan]",
            choices=["1", "2"],
            default="1",
        )
        nuclei_mode = "tags" if nuclei_choice == "1" else "severity"

        enable_dalfox = Confirm.ask(
            "[bold bright_cyan]Aktifkan Dalfox XSS scan opsional pada maks 15 URL dari candidates_xss.txt (jika tersedia)?[/bold bright_cyan]",
            default=False,
        )
    except (KeyboardInterrupt, EOFError):
        console.print("\n[bold yellow][!] Konfigurasi pipeline dibatalkan sebelum dimulai.[/bold yellow]")
        _pause()
        return None

    primary_url = _normalize_url(raw_target)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target_clean = sanitize_filename(domain or raw_target)
    session_dir = REPORTS_DIR / f"pipeline_{target_clean}_{timestamp}"
    classified_dir = session_dir / "classified"
    session_dir.mkdir(parents=True, exist_ok=True)
    classified_dir.mkdir(parents=True, exist_ok=True)

    stages = [StageRecord(stage_num=num, name=title) for num, title in STAGE_TITLES]
    ctx = PipelineContext(
        raw_target=raw_target,
        domain=domain,
        primary_url=primary_url,
        scope_mode=scope_mode,
        nuclei_mode=nuclei_mode,
        enable_dalfox=enable_dalfox,
        session_dir=session_dir,
        classified_dir=classified_dir,
        stages=stages,
        initial_mode=SESSION.mode,
    )

    console.print(
        Panel(
            Text.assemble(
                ("Target Domain  : ", "bold white"),
                (f"{ctx.domain}\n", "bold bright_cyan"),
                ("Primary URL    : ", "bold white"),
                (f"{ctx.primary_url}\n", "bright_cyan"),
                ("Mode Cakupan   : ", "bold white"),
                (
                    "Single Target URL\n" if scope_mode == "single" else "Full Domain Audit\n",
                    "bold bright_green",
                ),
                ("Profil Nuclei  : ", "bold white"),
                (
                    "tags (exposure,misconfig,panel)\n"
                    if nuclei_mode == "tags"
                    else "severity (critical,high,medium)\n",
                    "white",
                ),
                ("Dalfox XSS     : ", "bold white"),
                ("AKTIF (maks 15 URL)\n" if enable_dalfox else "NONAKTIF\n", "yellow" if enable_dalfox else "dim white"),
                ("Folder Sesi    : ", "bold white"),
                (f"{ctx.session_dir}", "bold bright_magenta"),
            ),
            title="[bold bright_green]PRE-FLIGHT READY — MEMULAI PIPELINE[/bold bright_green]",
            border_style="bright_green",
            padding=(0, 2),
        )
    )
    return ctx


# ======================================================================================
# STAGE 1 — ASSET DISCOVERY
# ======================================================================================

def _run_stage_1_discovery(ctx: PipelineContext) -> None:
    """Stage 1: Asset Discovery (Single Target probing atau Full Domain subfinder -> httpx)."""
    _print_stage_header(1, STAGE_TITLES[0][1])
    t0 = time.monotonic()

    if ctx.scope_mode == "single":
        console.print("[dim][*] Mode Single Target URL: enumerasi subdomain dilewati.[/dim]")
        ctx.subdomains = [ctx.domain]

        if check_tool("httpx"):
            flags = SESSION.build_tool_flags("httpx")
            cmd = [
                "httpx",
                "-u",
                ctx.primary_url,
                "-sc",
                "-title",
                "-tech-detect",
                "-nc",
                "-silent",
                *flags,
            ]
            res = run_command(cmd, tool_name="httpx", target=ctx.primary_url, stream=True, auto_save=False)
            if res.stdout.strip():
                raw_path = ctx.session_dir / "stage1_httpx.txt"
                raw_path.write_text(res.stdout.strip() + "\n", encoding="utf-8")
                _record_artifact(ctx, raw_path)

            if res.interrupted:
                raise KeyboardInterrupt

            parsed_live = _extract_httpx_urls(res.stdout)
            in_scope_live, _ = _filter_urls_in_scope(parsed_live)
            ctx.live_hosts = in_scope_live if in_scope_live else [ctx.primary_url]
            if in_scope_live:
                ctx.primary_url = in_scope_live[0]
            detail = f"Single Target | Live host terkonfirmasi: {len(ctx.live_hosts)} ({ctx.primary_url})"
        else:
            _print_skipped_tool("httpx", "Menggunakan URL target langsung sebagai host aktif.")
            ctx.live_hosts = [ctx.primary_url]
            detail = f"Single Target | httpx SKIPPED -> fallback ke {ctx.primary_url}"

        live_file = ctx.session_dir / "stage1_live_hosts.txt"
        live_file.write_text("\n".join(ctx.live_hosts) + "\n", encoding="utf-8")
        _record_artifact(ctx, live_file)
        _mark_stage(ctx, 1, "SELESAI", detail, time.monotonic() - t0)
        return

    # Mode Full Domain Audit
    has_subfinder = check_tool("subfinder")
    has_httpx = check_tool("httpx")

    if not has_subfinder and not has_httpx:
        _print_skipped_tool("subfinder")
        _print_skipped_tool("httpx")
        ctx.subdomains = [ctx.domain]
        ctx.live_hosts = [ctx.primary_url]
        _mark_stage(
            ctx,
            1,
            "SKIPPED",
            f"subfinder & httpx tidak tersedia; fallback ke {ctx.primary_url}",
            time.monotonic() - t0,
        )
        return

    subs_file = ctx.session_dir / "stage1_subdomains.txt"
    if has_subfinder:
        sub_res = run_command(
            cmd=["subfinder", "-d", ctx.domain, "-silent"],
            tool_name="subfinder",
            target=ctx.domain,
            stream=False,
            auto_save=False,
            spinner_text=f"[bold bright_cyan]Mengumpulkan subdomain pasif untuk {ctx.domain}...[/bold bright_cyan]",
        )
        raw_subs = [
            ln.strip().lower()
            for ln in ANSI_ESCAPE_RE.sub("", sub_res.stdout or "").splitlines()
            if ln.strip() and not ln.strip().startswith("[")
        ]
        dedup_subs: List[str] = []
        seen_subs = set()
        for s in raw_subs:
            if s not in seen_subs:
                seen_subs.add(s)
                dedup_subs.append(s)

        in_scope_subs, skipped_subs = _filter_urls_in_scope(dedup_subs)
        if skipped_subs > 0:
            console.print(
                f"[bold yellow][SCOPE GUARD][/bold yellow] {skipped_subs} subdomain di luar scope disaring."
            )
        if not in_scope_subs:
            in_scope_subs = [ctx.domain]
        ctx.subdomains = in_scope_subs
        subs_file.write_text("\n".join(ctx.subdomains) + "\n", encoding="utf-8")
        _record_artifact(ctx, subs_file)
        console.print(f"[bold bright_green][+] Subdomain in-scope terkumpul: {len(ctx.subdomains)}[/bold bright_green]")

        if sub_res.interrupted:
            raise KeyboardInterrupt
    else:
        _print_skipped_tool("subfinder", f"Fallback probing pada domain utama '{ctx.domain}'.")
        ctx.subdomains = [ctx.domain]
        subs_file.write_text(f"{ctx.domain}\n", encoding="utf-8")
        _record_artifact(ctx, subs_file)

    if has_httpx:
        flags = SESSION.build_tool_flags("httpx")
        httpx_cmd = [
            "httpx",
            "-l",
            str(subs_file),
            "-sc",
            "-title",
            "-tech-detect",
            "-nc",
            "-silent",
            *flags,
        ]
        httpx_res = run_command(
            httpx_cmd,
            tool_name="httpx",
            target=ctx.domain,
            stream=True,
            auto_save=False,
        )
        if httpx_res.stdout.strip():
            httpx_raw_file = ctx.session_dir / "stage1_httpx_raw.txt"
            httpx_raw_file.write_text(httpx_res.stdout.strip() + "\n", encoding="utf-8")
            _record_artifact(ctx, httpx_raw_file)

        parsed_live = _extract_httpx_urls(httpx_res.stdout)
        in_scope_live, _ = _filter_urls_in_scope(parsed_live)
        ctx.live_hosts = in_scope_live if in_scope_live else [ctx.primary_url]

        # Prioritaskan host utama bila muncul di hasil live httpx
        matching_primary = [u for u in ctx.live_hosts if extract_hostname(u) == ctx.domain]
        if matching_primary:
            ctx.primary_url = matching_primary[0]
        elif in_scope_live:
            ctx.primary_url = in_scope_live[0]

        live_file = ctx.session_dir / "stage1_live_hosts.txt"
        live_file.write_text("\n".join(ctx.live_hosts) + "\n", encoding="utf-8")
        _record_artifact(ctx, live_file)
        console.print(f"[bold bright_green][+] Live host aktif terdeteksi: {len(ctx.live_hosts)}[/bold bright_green]")

        if httpx_res.interrupted:
            raise KeyboardInterrupt
    else:
        _print_skipped_tool("httpx", "Menggunakan daftar domain/subdomain langsung tanpa probing HTTP.")
        ctx.live_hosts = [_normalize_url(s) for s in ctx.subdomains if _normalize_url(s)] or [ctx.primary_url]
        live_file = ctx.session_dir / "stage1_live_hosts.txt"
        live_file.write_text("\n".join(ctx.live_hosts) + "\n", encoding="utf-8")
        _record_artifact(ctx, live_file)

    sub_note = f"{len(ctx.subdomains)} subdomain" if has_subfinder else "subfinder SKIPPED"
    live_note = f"{len(ctx.live_hosts)} live host" if has_httpx else "httpx SKIPPED"
    _mark_stage(ctx, 1, "SELESAI", f"Full Domain | {sub_note} -> {live_note}", time.monotonic() - t0)


# ======================================================================================
# STAGE 2 — WAF/CDN FINGERPRINT & AUTO-STEALTH
# ======================================================================================

def _run_stage_2_waf(ctx: PipelineContext) -> None:
    """Stage 2: Deteksi WAF/CDN pasif dan alihkan SESSION ke stealth bila mode masih normal."""
    _print_stage_header(2, STAGE_TITLES[1][1])
    t0 = time.monotonic()

    with console.status(
        f"[bold bright_cyan]Mendeteksi WAF/CDN pada {ctx.primary_url}...[/bold bright_cyan]",
        spinner="dots12",
        spinner_style="bright_magenta",
    ):
        waf_res = detect_waf(ctx.primary_url, session=SESSION, timeout=10)

    ctx.waf_result = waf_res
    render_waf_result(waf_res)

    waf_lines = [
        f"Target URL       : {waf_res.target_url}",
        f"Reachable        : {waf_res.reachable}",
        f"HTTP Status      : {waf_res.status_code}",
        f"WAF/CDN Detected : {waf_res.detected}",
        f"Provider         : {waf_res.waf_name}",
        f"Recommended Mode : {waf_res.recommended_mode}",
        f"Reason           : {waf_res.reason}",
    ]
    if waf_res.evidence:
        waf_lines.append("Evidence:")
        waf_lines.extend(f"- {ev}" for ev in waf_res.evidence)
    if waf_res.error:
        waf_lines.append(f"Error            : {waf_res.error}")

    if waf_res.detected and SESSION.mode == "normal":
        SESSION.set_mode("stealth", save=False)
        ctx.auto_stealth_triggered = True
        waf_lines.append("Auto-Stealth     : AKTIF (SESSION dialihkan sementara NORMAL -> STEALTH)")
        console.print(
            Panel(
                Text.assemble(
                    ("WAF/CDN terdeteksi (", "bold yellow"),
                    (waf_res.waf_name, "bold white"),
                    (") saat sesi berada di mode NORMAL.\n", "bold yellow"),
                    (
                        f"SESSION otomatis dialihkan ke mode STEALTH ({SESSION.summary()}) "
                        "untuk menjaga kepatuhan rate-limit pada Stage 3-5.",
                        "white",
                    ),
                ),
                title="[bold yellow]AUTO-STEALTH DIAKTIFKAN[/bold yellow]",
                border_style="yellow",
            )
        )

    waf_file = ctx.session_dir / "stage2_waf.txt"
    waf_file.write_text("\n".join(waf_lines) + "\n", encoding="utf-8")
    _record_artifact(ctx, waf_file)

    if not waf_res.reachable:
        _mark_stage(
            ctx,
            2,
            "ERROR",
            f"Target tidak terjangkau ({waf_res.error or 'koneksi gagal'}); pipeline tetap dilanjutkan.",
            time.monotonic() - t0,
        )
        return

    stealth_suffix = " | Auto-Stealth -> STEALTH" if ctx.auto_stealth_triggered else ""
    detail = f"{waf_res.waf_name} (HTTP {waf_res.status_code}){stealth_suffix}"
    _mark_stage(ctx, 2, "SELESAI", detail, time.monotonic() - t0)


# ======================================================================================
# STAGE 3 — ENDPOINT HARVESTING & OWASP TRIAGE
# ======================================================================================

def _run_stage_3_harvest(ctx: PipelineContext) -> None:
    """Stage 3: Jalankan Katana + GAU (dengan scope filter) -> klasifikasi OWASP ke classified/."""
    _print_stage_header(3, STAGE_TITLES[2][1])
    t0 = time.monotonic()

    has_katana = check_tool("katana")
    has_gau = check_tool("gau")

    if not has_katana and not has_gau:
        _print_skipped_tool("katana")
        _print_skipped_tool("gau")
        _mark_stage(
            ctx,
            3,
            "SKIPPED",
            "katana dan gau belum terpasang di sistem.",
            time.monotonic() - t0,
        )
        return

    katana_urls: List[str] = []
    gau_urls: List[str] = []
    interrupted_during_harvest = False

    if has_katana:
        katana_flags = SESSION.build_tool_flags("katana")
        live_list_file = ctx.session_dir / "stage1_live_hosts.txt"
        if ctx.scope_mode == "full" and len(ctx.live_hosts) > 1 and live_list_file.is_file():
            k_cmd = ["katana", "-list", str(live_list_file), "-jc", "-d", "2", "-silent", *katana_flags]
        else:
            k_cmd = ["katana", "-u", ctx.primary_url, "-jc", "-d", "2", "-silent", *katana_flags]

        k_res = run_command(k_cmd, tool_name="katana", target=ctx.primary_url, stream=True, auto_save=False)
        katana_urls = _extract_url_lines(k_res.stdout)
        k_file = ctx.session_dir / "stage3_raw_katana.txt"
        k_file.write_text("\n".join(katana_urls) + ("\n" if katana_urls else ""), encoding="utf-8")
        _record_artifact(ctx, k_file)
        if k_res.interrupted:
            interrupted_during_harvest = True
    else:
        _print_skipped_tool("katana", "Melanjutkan pengumpulan endpoint dengan GAU.")

    if has_gau and not interrupted_during_harvest:
        gau_flags = SESSION.build_tool_flags("gau")
        g_cmd = ["gau", *gau_flags]
        if ctx.scope_mode == "full":
            g_cmd.append("--subs")
        g_cmd.append(ctx.domain)

        g_res = run_command(
            g_cmd,
            tool_name="gau",
            target=ctx.domain,
            stream=False,
            auto_save=False,
            spinner_text=f"[bold bright_cyan]Mengumpulkan arsip URL historis GAU untuk {ctx.domain}...[/bold bright_cyan]",
        )
        gau_urls = _extract_url_lines(g_res.stdout)
        g_file = ctx.session_dir / "stage3_raw_gau.txt"
        g_file.write_text("\n".join(gau_urls) + ("\n" if gau_urls else ""), encoding="utf-8")
        _record_artifact(ctx, g_file)
        if g_res.interrupted:
            interrupted_during_harvest = True
    elif not has_gau:
        _print_skipped_tool("gau", "Klasifikasi menggunakan hasil crawler yang tersedia.")

    merged_raw = katana_urls + gau_urls
    ctx.harvest_raw_count = len(merged_raw)
    in_scope_urls, skipped_scope = _filter_urls_in_scope(merged_raw)
    ctx.harvest_in_scope_count = len(in_scope_urls)
    ctx.harvest_skipped_scope = skipped_scope

    if skipped_scope > 0:
        console.print(
            f"[bold yellow][SCOPE GUARD][/bold yellow] {skipped_scope} URL di luar scope disaring sebelum klasifikasi."
        )

    classified = classify_urls(in_scope_urls)
    saved_files = save_classified_results(classified, str(ctx.classified_dir))
    ctx.classified = classified
    ctx.classified_files = saved_files
    for saved_path in saved_files.values():
        _record_artifact(ctx, Path(saved_path))

    if in_scope_urls:
        triage_summary = render_classifier_report(ctx.domain, classified, saved_files=saved_files)
        triage_file = ctx.session_dir / "stage3_triage_summary.txt"
        triage_file.write_text(triage_summary + "\n", encoding="utf-8")
        _record_artifact(ctx, triage_file)
    else:
        console.print("[yellow][!] Tidak ada URL in-scope yang berhasil dikumpulkan pada Stage 3.[/yellow]")

    if interrupted_during_harvest:
        raise KeyboardInterrupt

    clean_count = len(classified.get("all_clean") or [])
    js_count = len(classified.get("js_files") or [])
    api_count = len(classified.get("api_endpoints") or [])
    detail = (
        f"Raw: {ctx.harvest_raw_count} (Katana:{len(katana_urls)}, GAU:{len(gau_urls)}) | "
        f"Bersih: {clean_count} | API: {api_count} | JS: {js_count}"
    )
    _mark_stage(ctx, 3, "SELESAI", detail, time.monotonic() - t0)


# ======================================================================================
# STAGE 4 — JS BUNDLE HYGIENE AUDIT
# ======================================================================================

def _run_stage_4_js_audit(ctx: PipelineContext) -> None:
    """Stage 4: Audit statis maksimal 20 file .js unik via helper modules/harvester.py."""
    _print_stage_header(4, STAGE_TITLES[3][1])
    t0 = time.monotonic()

    raw_js_entries = list(ctx.classified.get("js_files") or [])
    direct_maps: List[str] = []
    seen_maps = set()
    js_candidates: List[str] = []
    seen_js = set()

    for entry in raw_js_entries:
        clean_path = entry.split("?", 1)[0].split("#", 1)[0].lower()
        if clean_path.endswith(".js.map"):
            if entry not in seen_maps:
                seen_maps.add(entry)
                direct_maps.append(entry)
        elif entry not in seen_js:
            seen_js.add(entry)
            js_candidates.append(entry)

    ctx.js_total_candidates = len(js_candidates)
    js_batch = js_candidates[:MAX_PIPELINE_JS_FILES]

    if not js_batch and not direct_maps:
        console.print("[dim yellow][SKIPPED] Tidak ditemukan file .js / .js.map dari Stage 3 untuk diaudit.[/dim yellow]")
        _mark_stage(ctx, 4, "SKIPPED", "Tidak ada file .js dari hasil Stage 3.", time.monotonic() - t0)
        return

    if len(js_candidates) > MAX_PIPELINE_JS_FILES:
        console.print(
            f"[dim yellow][*] Ditemukan {len(js_candidates)} file .js unik; membatasi audit statis ke {MAX_PIPELINE_JS_FILES} file pertama.[/dim yellow]"
        )

    terminal_findings, full_findings, full_raw_report = audit_js_urls(
        js_batch,
        ctx.domain,
        extra_sourcemaps=direct_maps,
    )
    ctx.js_full_findings = full_findings
    ctx.js_scanned = int(full_findings.get("scanned_files") or 0)

    js_report_file = ctx.session_dir / "stage4_js_audit.txt"
    js_report_file.write_text(full_raw_report + "\n", encoding="utf-8")
    _record_artifact(ctx, js_report_file)

    render_js_audit_report(ctx.domain, terminal_findings)

    if full_findings.get("interrupted"):
        raise KeyboardInterrupt

    sec_count = len(full_findings.get("secrets") or [])
    sm_count = len(full_findings.get("sourcemaps") or [])
    route_count = len(full_findings.get("api_routes") or [])
    detail = (
        f"Diperiksa: {ctx.js_scanned}/{len(js_batch)} JS | "
        f"Secret: {sec_count} | SourceMap: {sm_count} | Rute API: {route_count}"
    )
    _mark_stage(ctx, 4, "SELESAI", detail, time.monotonic() - t0)


# ======================================================================================
# STAGE 5 — TARGETED SECURITY CHECKS
# ======================================================================================

def _collect_cors_targets(ctx: PipelineContext) -> List[str]:
    """Bangun daftar target CORS: URL utama + maksimal 5 sampel endpoint API in-scope."""
    targets: List[str] = [ctx.primary_url]
    seen = {ctx.primary_url}

    api_candidates = list(ctx.classified.get("api_endpoints") or [])
    added_api = 0
    for ep in api_candidates:
        if added_api >= MAX_CORS_API_SAMPLES:
            break
        raw = (ep or "").strip()
        if not raw:
            continue
        resolved = urljoin(ctx.primary_url, raw) if raw.startswith("/") else raw
        if not resolved.startswith(("http://", "https://")):
            continue
        allowed, _ = SESSION.is_in_scope(resolved)
        if not allowed or resolved in seen:
            continue
        seen.add(resolved)
        targets.append(resolved)
        added_api += 1

    return targets


def _render_cors_pipeline_table(cors_results: Dict[str, List[CorsFinding]]) -> None:
    """Tampilkan ringkasan audit CORS multi-endpoint secara ringkas dalam tabel Rich."""
    table = Table(
        title="[bold bright_magenta]STAGE 5A — RINGKASAN PEMERIKSAAN CORS NON-DESTRUKTIF[/bold bright_magenta]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_cyan",
        expand=True,
    )
    table.add_column("URL Target", style="bold white", ratio=5)
    table.add_column("Status Tertinggi", justify="center", width=12)
    table.add_column("Ringkasan Temuan", style="white", ratio=4)

    sev_rank = {"CRITICAL": 0, "MEDIUM": 1, "LOW": 2, "ERROR": 3, "SAFE": 4}
    sev_style = {
        "CRITICAL": "bold white on red",
        "MEDIUM": "bold black on yellow",
        "LOW": "bold yellow",
        "SAFE": "bold bright_green",
        "ERROR": "dim red",
    }

    for url, findings in cors_results.items():
        if not findings:
            table.add_row(Text(url, style="white"), Text("SAFE", style="bold bright_green"), "Tidak ada temuan.")
            continue
        worst = min(findings, key=lambda f: sev_rank.get(f.severity, 5))
        issue_count = sum(1 for f in findings if f.severity in ("CRITICAL", "MEDIUM", "LOW"))
        if issue_count:
            summary_txt = f"{issue_count} indikasi ({worst.technique})"
        elif worst.severity == "ERROR":
            summary_txt = worst.note
        else:
            summary_txt = "Tidak ditemukan refleksi Origin berbahaya."
        table.add_row(
            Text(url, style="white"),
            Text(worst.severity, style=sev_style.get(worst.severity, "white")),
            Text(summary_txt, style="white"),
        )

    console.print()
    console.print(Panel(table, border_style="bright_cyan", padding=(0, 1)))


def _run_stage_5_checks(ctx: PipelineContext) -> None:
    """Stage 5: CORS Audit + Targeted Nuclei + Opsional Dalfox XSS."""
    _print_stage_header(5, STAGE_TITLES[4][1])
    t0 = time.monotonic()

    # --- 5A: CORS Non-Destruktif ---
    cors_targets = _collect_cors_targets(ctx)
    console.print(f"[bold bright_cyan][5A][/bold bright_cyan] Menguji CORS pada {len(cors_targets)} URL (primary + maks {MAX_CORS_API_SAMPLES} API)...")
    cors_raw_lines: List[str] = []

    with console.status(
        f"[bold bright_cyan]Memeriksa CORS pada {len(cors_targets)} endpoint...[/bold bright_cyan]",
        spinner="dots12",
        spinner_style="bright_magenta",
    ):
        for idx, target_url in enumerate(cors_targets):
            if idx > 0 and SESSION.delay and SESSION.delay > 0:
                time.sleep(SESSION.delay)
            findings = audit_cors_url(target_url, session=SESSION, timeout=10)
            ctx.cors_results[target_url] = findings
            cors_raw_lines.append(f"=== {target_url} ===")
            for f in findings:
                cors_raw_lines.append(
                    f"[{f.severity}] {f.technique} | Origin: {f.origin_sent} | ACAO: {f.acao} | ACAC: {f.acac} | {f.note}"
                )
            cors_raw_lines.append("")

    cors_file = ctx.session_dir / "stage5_cors.txt"
    cors_file.write_text("\n".join(cors_raw_lines), encoding="utf-8")
    _record_artifact(ctx, cors_file)
    _render_cors_pipeline_table(ctx.cors_results)

    cors_issues = sum(
        1
        for f_list in ctx.cors_results.values()
        for f in f_list
        if f.severity in ("CRITICAL", "MEDIUM", "LOW")
    )

    # --- 5B: Nuclei Terarah ---
    nuclei_status_str = ""
    if not check_tool("nuclei"):
        _print_skipped_tool("nuclei", "Melanjutkan ke pemeriksaan Dalfox (jika aktif).")
        nuclei_status_str = "Nuclei: SKIPPED"
    else:
        live_list_file = ctx.session_dir / "stage1_live_hosts.txt"
        if ctx.scope_mode == "full" and len(ctx.live_hosts) > 1 and live_list_file.is_file():
            n_cmd = ["nuclei", "-l", str(live_list_file), "-nc", "-stats", "-si", "10"]
            n_target_label = f"{ctx.domain} ({len(ctx.live_hosts)} hosts)"
        else:
            n_cmd = ["nuclei", "-u", ctx.primary_url, "-nc", "-stats", "-si", "10"]
            n_target_label = ctx.primary_url

        if ctx.nuclei_mode == "tags":
            n_cmd.extend(["-tags", "exposure,misconfig,panel"])
        else:
            n_cmd.extend(["-severity", "critical,high,medium"])

        n_cmd.extend(SESSION.build_tool_flags("nuclei"))

        n_res = run_command(
            n_cmd,
            tool_name="nuclei",
            target=n_target_label,
            stream=True,
            auto_save=False,
        )
        ctx.nuclei_raw = n_res.stdout or ""
        if ctx.nuclei_raw.strip():
            n_file = ctx.session_dir / "stage5_nuclei.txt"
            n_file.write_text(ctx.nuclei_raw.strip() + "\n", encoding="utf-8")
            _record_artifact(ctx, n_file)
            parsed_n, _ = analyze_and_render("nuclei", ctx.domain, ctx.nuclei_raw)
            ctx.nuclei_findings = [f for f in parsed_n if f.title.startswith("Nuclei:")]
        else:
            console.print("[dim yellow][*] Nuclei selesai tanpa temuan pada filter yang dipilih.[/dim yellow]")
            ctx.nuclei_findings = []

        if n_res.interrupted:
            raise KeyboardInterrupt
        nuclei_status_str = f"Nuclei: {len(ctx.nuclei_findings)} temuan"

    # --- 5C: Dalfox XSS Opsional ---
    dalfox_status_str = ""
    if not ctx.enable_dalfox:
        console.print("[dim][5C] Dalfox XSS dinonaktifkan oleh pilihan pengguna di Pre-Flight.[/dim]")
        dalfox_status_str = "Dalfox: OFF"
    elif not check_tool("dalfox"):
        _print_skipped_tool("dalfox", "Pemeriksaan XSS otomatis dilewati.")
        dalfox_status_str = "Dalfox: SKIPPED (missing)"
    else:
        xss_path = ctx.classified_dir / "candidates_xss.txt"
        xss_candidates: List[str] = []
        if xss_path.is_file():
            raw_xss = [
                ln.strip()
                for ln in xss_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            in_scope_xss, _ = _filter_urls_in_scope(raw_xss)
            xss_candidates = in_scope_xss[:MAX_DALFOX_URLS]

        if not xss_candidates:
            console.print("[dim yellow][SKIPPED] candidates_xss.txt kosong; pemindaian Dalfox dilewati.[/dim yellow]")
            dalfox_status_str = "Dalfox: SKIPPED (0 URL)"
        else:
            ctx.dalfox_targets_count = len(xss_candidates)
            dalfox_target_file = ctx.session_dir / "stage5_dalfox_targets.txt"
            dalfox_target_file.write_text("\n".join(xss_candidates) + "\n", encoding="utf-8")
            _record_artifact(ctx, dalfox_target_file)

            d_cmd = [
                "dalfox",
                "file",
                str(dalfox_target_file),
                *SESSION.build_tool_flags("dalfox"),
            ]
            d_res = run_command(
                d_cmd,
                tool_name="dalfox",
                target=f"{ctx.domain} ({len(xss_candidates)} URL XSS)",
                stream=True,
                auto_save=False,
            )
            ctx.dalfox_raw = d_res.stdout or ""
            if ctx.dalfox_raw.strip():
                d_file = ctx.session_dir / "stage5_dalfox.txt"
                d_file.write_text(ctx.dalfox_raw.strip() + "\n", encoding="utf-8")
                _record_artifact(ctx, d_file)
                parsed_d, _ = analyze_and_render("dalfox", ctx.domain, ctx.dalfox_raw)
                ctx.dalfox_findings = [
                    f for f in parsed_d if f.severity in ("KRITIS", "TINGGI")
                ]
            else:
                console.print("[dim yellow][*] Dalfox selesai tanpa temuan XSS terkonfirmasi.[/dim yellow]")
                ctx.dalfox_findings = []

            if d_res.interrupted:
                raise KeyboardInterrupt
            dalfox_status_str = f"Dalfox: {len(ctx.dalfox_findings)} temuan ({len(xss_candidates)} URL)"

    detail = f"CORS: {len(cors_targets)} URL ({cors_issues} indikasi) | {nuclei_status_str} | {dalfox_status_str}"
    _mark_stage(ctx, 5, "SELESAI", detail, time.monotonic() - t0)


# ======================================================================================
# STAGE 6 — UNIFIED EXECUTIVE REPORT
# ======================================================================================

def _collect_all_findings(ctx: PipelineContext) -> List[Finding]:
    """Gabungkan temuan terverifikasi lintas tahap menjadi daftar Finding terstandar."""
    findings: List[Finding] = []

    # 1. Temuan JS Audit (Stage 4) - gunakan nilai masked untuk ringkasan eksekutif
    for sec in ctx.js_full_findings.get("secrets") or []:
        masked_val = _mask_secret(str(sec.get("value") or ""))
        findings.append(
            Finding(
                title=f"[JS Secret] {sec.get('type', 'Secret')}",
                severity=str(sec.get("severity") or "TINGGI").upper(),
                explanation=str(sec.get("explanation") or "Indikasi kredensial hardcoded di bundle JS."),
                impact_next=str(sec.get("impact_next") or "Rotasi secret dan pindahkan ke server."),
                evidence=f"{sec.get('file', '-')}:{sec.get('line', '?')} | match={masked_val} (detail penuh di stage4_js_audit.txt)",
            )
        )

    for sm in ctx.js_full_findings.get("sourcemaps") or []:
        sm_url = sm.get("url") if isinstance(sm, dict) else str(sm)
        findings.append(
            Finding(
                title="[JS Hygiene] Source Map Terbuka (.js.map)",
                severity="SEDANG",
                explanation="Referensi atau file source map berpotensi mengekspos kode sumber frontend asli.",
                impact_next="Nonaktifkan source map publik pada build produksi.",
                evidence=str(sm_url),
            )
        )

    # 2. Temuan CORS (Stage 5A)
    for url, cors_list in ctx.cors_results.items():
        for cf in cors_list:
            mapped_sev = _CORS_SEV_MAP.get(cf.severity)
            if not mapped_sev:
                continue
            findings.append(
                Finding(
                    title=f"[CORS] {cf.technique}",
                    severity=mapped_sev,
                    explanation=cf.note,
                    impact_next="Terapkan allowlist Origin eksplisit dan hindari refleksi Origin sembarang bersama ACAC: true.",
                    evidence=f"{url} | Origin={cf.origin_sent} | ACAO={cf.acao} | ACAC={cf.acac}",
                )
            )

    # 3. Temuan Nuclei (Stage 5B)
    findings.extend(ctx.nuclei_findings)

    # 4. Temuan Dalfox (Stage 5C)
    findings.extend(ctx.dalfox_findings)

    findings.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 99))
    return findings


def _build_markdown_report(
    ctx: PipelineContext,
    all_findings: List[Finding],
    counts: Dict[str, int],
) -> str:
    """Bangun laporan eksekutif format Markdown (pipeline_summary.md)."""
    finished_str = (ctx.finished_at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    started_str = ctx.started_at.strftime("%Y-%m-%d %H:%M:%S")
    status_label = "SELESAI PARSIAL (Dihentikan Ctrl+C)" if ctx.interrupted else "SELESAI LENGKAP"

    lines: List[str] = [
        "# VortexAIO Pro v2.0 — Laporan Eksekutif Deep Pipeline",
        "",
        "| Atribut | Nilai |",
        "| :--- | :--- |",
        f"| **Target Domain** | `{ctx.domain}` |",
        f"| **Primary URL** | `{ctx.primary_url}` |",
        f"| **Mode Cakupan** | `{'Single Target URL' if ctx.scope_mode == 'single' else 'Full Domain Audit'}` |",
        f"| **Status Eksekusi** | `{status_label}` |",
        f"| **Mode Sesi Awal -> Akhir** | `{ctx.initial_mode.upper()} -> {SESSION.mode.upper()}`{' (Auto-Stealth aktif)' if ctx.auto_stealth_triggered else ''} |",
        f"| **Waktu Mulai / Selesai** | `{started_str}` / `{finished_str}` |",
        f"| **Lingkungan** | `{ENV.display_name}` |",
        f"| **Direktori Sesi** | `{ctx.session_dir}` |",
        "",
        "## 1. Status Orkestrasi 6 Tahap",
        "",
        "| Tahap | Nama Tahap | Status | Durasi | Ringkasan |",
        "| :---: | :--- | :---: | ---: | :--- |",
    ]

    for st in ctx.stages:
        lines.append(
            f"| {st.stage_num} | {st.name} | **{st.status}** | {st.duration:.1f}s | {st.detail} |"
        )

    lines.extend([
        "",
        "## 2. Inventaris Aset & Triase OWASP",
        "",
        f"- **Subdomain In-Scope:** {len(ctx.subdomains)}",
        f"- **Live Host Aktif:** {len(ctx.live_hosts)}",
        f"- **WAF / CDN:** {ctx.waf_result.waf_name if ctx.waf_result else 'Belum diperiksa'}",
        f"- **URL Mentah / Lolos Scope / Dibuang:** {ctx.harvest_raw_count} / {ctx.harvest_in_scope_count} / {ctx.harvest_skipped_scope}",
        f"- **URL Unik Bersih:** {len(ctx.classified.get('all_clean') or [])}",
        f"- **Endpoint API:** {len(ctx.classified.get('api_endpoints') or [])}",
        f"- **Bundle JS Ditemukan / Diaudit:** {ctx.js_total_candidates} / {ctx.js_scanned} (maks {MAX_PIPELINE_JS_FILES})",
        f"- **Kandidat OWASP:** SQLi={len(ctx.classified.get('sqli') or [])}, SSRF/Redir={len(ctx.classified.get('ssrf_redirect') or [])}, LFI={len(ctx.classified.get('lfi') or [])}, IDOR={len(ctx.classified.get('idor') or [])}, XSS={len(ctx.classified.get('xss') or [])}",
        "",
        "## 3. Statistik Temuan Keamanan per Severity",
        "",
        "| KRITIS | TINGGI | SEDANG | RENDAH | INFO | TOTAL |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['KRITIS']} | {counts['TINGGI']} | {counts['SEDANG']} | {counts['RENDAH']} | {counts['INFO']} | {len(all_findings)} |",
        "",
        "## 4. Rincian Temuan Utama",
        "",
    ])

    if all_findings:
        for idx, f in enumerate(all_findings[:40], 1):
            lines.append(f"### {idx}. [{f.severity}] {f.title}")
            if f.evidence:
                lines.append(f"- **Bukti:** `{f.evidence}`")
            lines.append(f"- **Penjelasan:** {f.explanation}")
            lines.append(f"- **Mitigasi:** {f.impact_next}")
            lines.append("")
        if len(all_findings) > 40:
            lines.append(f"*... dan {len(all_findings) - 40} temuan lainnya tersimpan pada file artefak tahap terkait.*")
            lines.append("")
    else:
        lines.append("Tidak ditemukan temuan kerentanan terkonfirmasi pada tahap yang dijalankan.")
        lines.append("")

    lines.extend([
        "## 5. Lokasi Artefak Sesi",
        "",
    ])
    for art in ctx.artifacts:
        lines.append(f"- `{art}`")

    return "\n".join(lines) + "\n"


def _build_text_report(
    ctx: PipelineContext,
    all_findings: List[Finding],
    counts: Dict[str, int],
) -> str:
    """Bangun laporan eksekutif format teks polos (pipeline_summary.txt)."""
    finished_str = (ctx.finished_at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    started_str = ctx.started_at.strftime("%Y-%m-%d %H:%M:%S")
    status_label = "SELESAI PARSIAL (Dihentikan Ctrl+C)" if ctx.interrupted else "SELESAI LENGKAP"

    lines: List[str] = [
        "=" * 78,
        "VORTEXAIO PRO v2.0 - LAPORAN EKSEKUTIF DEEP PIPELINE",
        "=" * 78,
        f"Target Domain   : {ctx.domain}",
        f"Primary URL     : {ctx.primary_url}",
        f"Mode Cakupan    : {'Single Target URL' if ctx.scope_mode == 'single' else 'Full Domain Audit'}",
        f"Status Eksekusi : {status_label}",
        f"Mode Sesi       : {ctx.initial_mode.upper()} -> {SESSION.mode.upper()}",
        f"Waktu           : {started_str} s/d {finished_str}",
        f"Lingkungan      : {ENV.display_name}",
        f"Direktori Sesi  : {ctx.session_dir}",
        "",
        "[ 1. STATUS TAHAP PIPELINE ]",
        "-" * 78,
    ]

    for st in ctx.stages:
        lines.append(f"Stage {st.stage_num} ({st.name}) -> [{st.status}] ({st.duration:.1f}s) | {st.detail}")

    lines.extend([
        "",
        "[ 2. INVENTARIS ASET & TRIASE OWASP ]",
        "-" * 78,
        f"Subdomain In-Scope : {len(ctx.subdomains)}",
        f"Live Host Aktif    : {len(ctx.live_hosts)}",
        f"WAF / CDN          : {ctx.waf_result.waf_name if ctx.waf_result else 'Belum diperiksa'}",
        f"URL Harvest        : Raw={ctx.harvest_raw_count} | In-Scope={ctx.harvest_in_scope_count} | Out-of-Scope={ctx.harvest_skipped_scope}",
        f"URL Unik Bersih    : {len(ctx.classified.get('all_clean') or [])}",
        f"Endpoint API       : {len(ctx.classified.get('api_endpoints') or [])}",
        f"JS Bundle Audit    : {ctx.js_scanned}/{ctx.js_total_candidates} (maks {MAX_PIPELINE_JS_FILES})",
        f"Kandidat OWASP     : SQLi={len(ctx.classified.get('sqli') or [])}, SSRF/Redir={len(ctx.classified.get('ssrf_redirect') or [])}, LFI={len(ctx.classified.get('lfi') or [])}, IDOR={len(ctx.classified.get('idor') or [])}, XSS={len(ctx.classified.get('xss') or [])}",
        "",
        "[ 3. STATISTIK TEMUAN PER SEVERITY ]",
        "-" * 78,
        f"KRITIS: {counts['KRITIS']} | TINGGI: {counts['TINGGI']} | SEDANG: {counts['SEDANG']} | RENDAH: {counts['RENDAH']} | INFO: {counts['INFO']} | TOTAL: {len(all_findings)}",
        "",
        "[ 4. RINCIAN TEMUAN ]",
        "-" * 78,
    ])

    if all_findings:
        for idx, f in enumerate(all_findings, 1):
            lines.append(f"{idx}. [{f.severity}] {f.title}")
            if f.evidence:
                lines.append(f"   Bukti     : {f.evidence}")
            lines.append(f"   Penjelasan: {f.explanation}")
            lines.append(f"   Mitigasi  : {f.impact_next}")
            lines.append("")
    else:
        lines.append("(Tidak ada temuan kerentanan terkonfirmasi pada tahap yang dijalankan)")
        lines.append("")

    lines.extend([
        "[ 5. LOKASI ARTEFAK SESI ]",
        "-" * 78,
    ])
    for art in ctx.artifacts:
        lines.append(f"- {art}")

    return "\n".join(lines) + "\n"


def _generate_executive_report(ctx: PipelineContext) -> Tuple[Path, Path]:
    """Stage 6: Susun, simpan (.md & .txt), dan tampilkan Executive Report dengan Rich."""
    _print_stage_header(6, STAGE_TITLES[5][1])
    t0 = time.monotonic()

    all_findings = _collect_all_findings(ctx)
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    ctx.finished_at = datetime.now()
    _mark_stage(
        ctx,
        6,
        "SELESAI",
        f"Ringkasan eksekutif disimpan (pipeline_summary.md & .txt) | Total temuan: {len(all_findings)}",
        time.monotonic() - t0,
    )

    md_path = ctx.session_dir / "pipeline_summary.md"
    txt_path = ctx.session_dir / "pipeline_summary.txt"
    _record_artifact(ctx, md_path)
    _record_artifact(ctx, txt_path)

    md_path.write_text(_build_markdown_report(ctx, all_findings, counts), encoding="utf-8")
    txt_path.write_text(_build_text_report(ctx, all_findings, counts), encoding="utf-8")

    # Render Panel Ringkasan Umum
    status_badge = (
        Text("SELESAI PARSIAL (Ctrl+C)", style="bold yellow")
        if ctx.interrupted
        else Text("SELESAI LENGKAP", style="bold bright_green")
    )
    overview = Text()
    overview.append("Target         : ", style="bold white")
    overview.append(f"{ctx.domain} ({ctx.primary_url})\n", style="bold bright_cyan")
    overview.append("Status         : ", style="bold white")
    overview.append(status_badge)
    overview.append("\nMode Sesi      : ", style="bold white")
    overview.append(
        f"{ctx.initial_mode.upper()} -> {SESSION.mode.upper()}"
        + (" [Auto-Stealth]" if ctx.auto_stealth_triggered else ""),
        style="bold yellow" if ctx.auto_stealth_triggered else "bright_cyan",
    )
    overview.append("\nTotal Aset     : ", style="bold white")
    overview.append(
        f"Subdomain: {len(ctx.subdomains)} | Live: {len(ctx.live_hosts)} | "
        f"URL Bersih: {len(ctx.classified.get('all_clean') or [])} | "
        f"API: {len(ctx.classified.get('api_endpoints') or [])} | "
        f"JS Audit: {ctx.js_scanned}",
        style="bright_green",
    )
    overview.append("\nTemuan Bahaya  : ", style="bold white")
    overview.append(f" KRITIS: {counts['KRITIS']} ", style="bold white on red")
    overview.append("  ")
    overview.append(f"TINGGI: {counts['TINGGI']}", style="bold bright_red")
    overview.append("  |  ")
    overview.append(f"SEDANG: {counts['SEDANG']}", style="bold yellow")
    overview.append("  |  ")
    overview.append(f"RENDAH: {counts['RENDAH']}", style="bold bright_cyan")
    overview.append("  |  ")
    overview.append(f"INFO: {counts['INFO']}", style="bold bright_green")

    console.print(
        Panel(
            overview,
            title="[bold bright_magenta]EXECUTIVE SUMMARY — DEEP PIPELINE v2[/bold bright_magenta]",
            border_style="yellow" if ctx.interrupted else "bright_magenta",
            padding=(0, 2),
        )
    )

    # Tabel Status 6 Tahap
    stage_table = Table(
        title="[bold bright_cyan]STATUS ORKESTRASI 6 TAHAP[/bold bright_cyan]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_magenta",
        show_lines=True,
        expand=True,
    )
    stage_table.add_column("Tahap", justify="center", width=7, style="bold bright_magenta")
    stage_table.add_column("Nama Tahap", style="bold white", ratio=3)
    stage_table.add_column("Status", justify="center", width=13)
    stage_table.add_column("Durasi", justify="right", width=8, style="dim white")
    stage_table.add_column("Ringkasan Hasil", style="white", ratio=5)

    status_styles = {
        "SELESAI": "bold bright_green",
        "SKIPPED": "bold yellow",
        "ERROR": "bold red",
        "INTERRUPTED": "bold white on red",
        "PENDING": "dim white",
    }

    for st in ctx.stages:
        stage_table.add_row(
            str(st.stage_num),
            st.name,
            Text(st.status, style=status_styles.get(st.status, "white")),
            f"{st.duration:.1f}s",
            Text(st.detail, style="white"),
        )

    console.print(stage_table)

    # Tabel Ringkasan Severity & Temuan Teratas
    if all_findings:
        find_table = Table(
            title="[bold bright_cyan]RINGKASAN TEMUAN KEAMANAN TERDETEKSI[/bold bright_cyan]",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold bright_magenta",
            show_lines=True,
            expand=True,
        )
        find_table.add_column("Severity", justify="center", width=10)
        find_table.add_column("Temuan", style="bold white", ratio=4)
        find_table.add_column("Bukti / Lokasi", style="bright_cyan", ratio=5)

        for f in all_findings[:20]:
            find_table.add_row(
                Text(f.severity, style=SEVERITY_STYLE.get(f.severity, "bold white")),
                Text(f.title, style="bold white"),
                Text(f.evidence or "-", style="dim bright_cyan"),
            )
        console.print(find_table)
        if len(all_findings) > 20:
            console.print(
                f"[dim]... menampilkan 20 dari {len(all_findings)} total temuan. Lihat detail lengkap di {md_path.name}.[/dim]"
            )

    # Panel Lokasi Artefak
    art_text = Text()
    art_text.append("Folder Sesi Utama : ", style="bold white")
    art_text.append(f"{ctx.session_dir}\n", style="bold bright_magenta")
    art_text.append("Laporan Markdown  : ", style="bold white")
    art_text.append(f"{md_path}\n", style="bold bright_green")
    art_text.append("Laporan Teks      : ", style="bold white")
    art_text.append(f"{txt_path}\n", style="bold bright_green")
    art_text.append(f"Total Artefak     : {len(ctx.artifacts)} file tersimpan", style="dim white")

    console.print(
        Panel(
            art_text,
            title="[bold bright_green]LOKASI ARTEFAK PIPELINE[/bold bright_green]",
            border_style="bright_green",
            padding=(0, 2),
        )
    )
    return md_path, txt_path


# ======================================================================================
# ENTRY POINT
# ======================================================================================

def run() -> None:
    """Entry point utama modul Deep Pipeline v2 (1-Klik)."""
    ctx = _preflight_and_setup()
    if ctx is None:
        return

    current_stage_num = 1
    stage_runners = [
        (1, _run_stage_1_discovery),
        (2, _run_stage_2_waf),
        (3, _run_stage_3_harvest),
        (4, _run_stage_4_js_audit),
        (5, _run_stage_5_checks),
    ]

    try:
        for num, runner_fn in stage_runners:
            current_stage_num = num
            runner_fn(ctx)
    except KeyboardInterrupt:
        ctx.interrupted = True
        ctx.interrupted_stage = STAGE_TITLES[current_stage_num - 1][1]
        active_stage = _get_stage(ctx, current_stage_num)
        if active_stage.status == "PENDING":
            active_stage.status = "INTERRUPTED"
            active_stage.detail = "Dihentikan oleh pengguna (Ctrl+C)."
        for st in ctx.stages:
            if st.stage_num != 6 and st.status == "PENDING":
                st.status = "SKIPPED"
                st.detail = "Dilewati karena pipeline dihentikan (Ctrl+C)."
        console.print(
            Panel(
                Text(
                    f"Pipeline dihentikan oleh pengguna (Ctrl+C) pada Stage {current_stage_num}. "
                    "Menyusun laporan eksekutif parsial dari tahap yang telah selesai...",
                    style="bold yellow",
                ),
                title="[bold yellow]KEYBOARD INTERRUPT — LAPORAN PARSIAL[/bold yellow]",
                border_style="yellow",
            )
        )

    _generate_executive_report(ctx)
    _pause()


menu = run
main = run

__all__ = [
    "PipelineContext",
    "StageRecord",
    "main",
    "menu",
    "run",
]
