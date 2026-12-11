#!/usr/bin/env python3
from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Callable, Optional

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from utils.config import (
    DEFAULT_USER_AGENT,
    MODE_PRESETS,
    SESSION,
    normalize_scope_pattern,
)
from utils.runner import (
    ENV,
    REPORTS_DIR,
    TOOL_INSTALL_HINTS,
    console,
    get_all_tools_status,
)
from utils.waf import detect_waf, render_waf_result

VERSION = "2.0"

BANNER_ART = r"""
██╗   ██╗ ██████╗ ██████╗ ████████╗███████╗██╗  ██╗ █████╗ ██╗ ██████╗ 
██║   ██║██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝╚██╗██╔╝██╔══██╗██║██╔═══██╗
██║   ██║██║   ██║██████╔╝   ██║   █████╗   ╚███╔╝ ███████║██║██║   ██║
╚██╗ ██╔╝██║   ██║██╔══██╗   ██║   ██╔══╝   ██╔██╗ ██╔══██║██║██║   ██║
 ╚████╔╝ ╚██████╔╝██║  ██║   ██║   ███████╗██╔╝ ██╗██║  ██║██║╚██████╔╝
  ╚═══╝   ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝ ╚═════╝ 
                      [ PRO PENTEST & BUG BOUNTY CLI — v2.0 ]
"""


def clear_screen() -> None:
    """Bersihkan layar terminal menggunakan Rich console."""
    console.clear()


def pause(msg: str = "Tekan [bold bright_cyan]Enter[/bold bright_cyan] untuk kembali ke menu...") -> None:
    """Tahan layar agar user bisa membaca output sebelum kembali ke menu."""
    try:
        console.print()
        console.input(msg)
    except (KeyboardInterrupt, EOFError):
        console.print()


def render_banner() -> None:
    """Tampilkan banner neon dan informasi lingkungan eksekusi."""
    banner_text = Text(BANNER_ART.strip("\n"), style="bold bright_cyan")
    report_count = len(list(REPORTS_DIR.glob("*.txt")))

    status_map = get_all_tools_status()
    ready_count = sum(1 for v in status_map.values() if v)
    total_count = len(status_map)

    meta = Text()
    meta.append("OS/Env: ", style="dim white")
    meta.append(f"{ENV.display_name}", style="bold bright_green" if not ENV.is_termux else "bold yellow")
    meta.append("  |  ", style="dim white")
    meta.append("Tools Ready: ", style="dim white")
    meta.append(
        f"{ready_count}/{total_count}",
        style="bold bright_green" if ready_count == total_count else "bold yellow",
    )
    meta.append("  |  ", style="dim white")
    meta.append("Reports: ", style="dim white")
    meta.append(f"{report_count} file", style="bold bright_magenta")
    meta.append("  |  ", style="dim white")
    meta.append(f"v{VERSION}", style="bold bright_cyan")

    console.print(
        Panel(
            Align.center(banner_text),
            title="[bold bright_cyan]VortexAIO Pro v2.0[/bold bright_cyan]",
            subtitle=meta,
            border_style="bright_magenta",
            box=box.DOUBLE_EDGE,
            padding=(0, 1),
        )
    )


def render_session_status_bar() -> None:
    """Tampilkan satu baris Session Status Bar bergaya neon di dashboard utama."""
    mode_key = SESSION.mode.lower()
    if mode_key == "stealth":
        mode_label = f"STEALTH ({SESSION.rate_limit}rps/{SESSION.threads}t/{SESSION.delay}s)"
        mode_style = "bold yellow"
    elif mode_key == "paranoid":
        mode_label = f"PARANOID ({SESSION.rate_limit}rps/{SESSION.threads}t/{SESSION.delay}s)"
        mode_style = "bold bright_red"
    else:
        mode_label = f"NORMAL ({SESSION.threads}t)"
        mode_style = "bold bright_green"

    header_keys = list(SESSION.custom_headers.keys())
    if header_keys:
        preview_keys = ", ".join(header_keys[:3])
        if len(header_keys) > 3:
            preview_keys += f" +{len(header_keys) - 3}"
        auth_label = f"AKTIF ({len(header_keys)}: {preview_keys})"
        auth_style = "bold bright_cyan"
    else:
        auth_label = "OFF (Default UA)"
        auth_style = "dim white"

    if SESSION.proxy:
        proxy_label = SESSION.proxy
        proxy_style = "bold bright_magenta"
    else:
        proxy_label = "DIRECT (OFF)"
        proxy_style = "dim white"

    total_scope = len(SESSION.in_scope) + len(SESSION.out_of_scope)
    if total_scope > 0:
        scope_label = f"In: {len(SESSION.in_scope)} | Out: {len(SESSION.out_of_scope)}"
        scope_style = "bold bright_green"
    else:
        scope_label = "Unrestricted (0)"
        scope_style = "dim white"

    bar = Text()
    bar.append("Mode: ", style="dim white")
    bar.append(mode_label, style=mode_style)
    bar.append("  |  ", style="dim white")
    bar.append("Auth/Headers: ", style="dim white")
    bar.append(auth_label, style=auth_style)
    bar.append("  |  ", style="dim white")
    bar.append("Proxy: ", style="dim white")
    bar.append(proxy_label, style=proxy_style)
    bar.append("  |  ", style="dim white")
    bar.append("Scope: ", style="dim white")
    bar.append(scope_label, style=scope_style)

    console.print(
        Panel(
            Align.center(bar),
            title="[bold bright_cyan]SESSION & COMPLIANCE STATUS[/bold bright_cyan]",
            border_style="bright_cyan",
            padding=(0, 1),
        )
    )


def render_tool_dashboard_compact() -> None:
    """Tampilkan ringkasan status tools yang ringkas di halaman utama."""
    status_map = get_all_tools_status()
    badges = []
    for tool, installed in status_map.items():
        if installed:
            badges.append(Text(f"● {tool}", style="bold bright_green"))
        else:
            badges.append(Text(f"○ {tool}", style="bold red"))

    console.print(
        Panel(
            Columns(badges, equal=True, expand=True),
            title="[bold bright_cyan]STATUS TOOLS (● READY  ○ MISSING)[/bold bright_cyan]",
            border_style="cyan",
            padding=(0, 2),
        )
    )


def render_main_menu() -> None:
    """Tampilkan tabel menu utama interaktif."""
    table = Table(
        box=box.ROUNDED,
        border_style="bright_magenta",
        header_style="bold bright_cyan",
        expand=True,
        show_edge=True,
    )
    table.add_column("No", justify="center", width=5, style="bold bright_magenta")
    table.add_column("Modul / Fitur", style="bold white", ratio=3)
    table.add_column("Tools & Kemampuan", style="dim white", ratio=6)

    menu_items = [
        ("1", "Recon & Network Scan", "subfinder, httpx, nmap (Quick / Full / Vuln + Auto Non-Root)"),
        ("2", "Web Vuln & Fuzzing", "nuclei (template scanner), ffuf (dir/param fuzz), sqlmap (auto SQLi)"),
        ("3", "Online Brute-Force", "hydra interaktif (SSH, FTP, HTTP-POST-FORM Web Login)"),
        ("4", "APK Static Scanner", "apktool + Python parser (Manifest vuln, exported, hardcoded secrets)"),
        ("5", "OSINT & Footprinting", "sherlock (username), exiftool (metadata), whois, dig (DNS/SPF)"),
        ("6", "Deep Pipeline v2 (1-Klik)", "Orkestrator audit 6-tahap: Recon -> WAF/Stealth -> Harvest/OWASP -> JS -> CORS/Nuclei/Dalfox -> Laporan"),
        ("7", "Riwayat Laporan", "Buka & baca hasil scan tersimpan di folder reports/"),
        ("8", "Tool Health & Installer", f"Detail status {len(TOOL_INSTALL_HINTS)} tools + perintah instalasi pintar sesuai OS"),
        ("H", "Deep Harvester & JS Auditor", "katana, gau, arjun, URL classifier & JS secret/route/sourcemap auditor"),
        ("B", "Hardened Target Audit", "Access-Control (403/401 Bypass) & CORS Checker"),
        ("S", "Session, Auth, Proxy & Scope", "Mode Stealth/Paranoid, Cookie/Bearer/BugBounty Header, Proxy Burp/Caido, Scope & WAF"),
        ("0", "Keluar", "Tutup VortexAIO Pro dengan aman"),
    ]

    for num, name, desc in menu_items:
        if num == "6":
            style = "bold bright_yellow"
        elif num == "H":
            style = "bold bright_green"
        elif num == "B":
            style = "bold bright_magenta"
        elif num == "S":
            style = "bold bright_cyan"
        elif num == "0":
            style = "bold red"
        else:
            style = None
        table.add_row(num, Text(name, style=style or "bold white"), desc)

    console.print(table)


def show_tools_health() -> None:
    """Menu [8]: Tampilkan detail status seluruh tools dan perintah instalasi jika belum ada."""
    clear_screen()
    status_map = get_all_tools_status()
    os_key = "termux" if ENV.is_termux else "kali"

    table = Table(
        title=f"[bold bright_magenta]TOOL HEALTH CHECK — {ENV.display_name}[/bold bright_magenta]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_magenta",
        show_lines=True,
        expand=True,
    )
    table.add_column("Tool", style="bold white", width=13)
    table.add_column("Status", justify="center", width=11)
    table.add_column("Fungsi", style="white", ratio=3)
    table.add_column("Perintah Instalasi (Jika Missing)", style="bright_cyan", ratio=5)

    missing_cmds = []
    for tool, meta in TOOL_INSTALL_HINTS.items():
        installed = status_map.get(tool, False)
        badge = Text("READY", style="bold bright_green") if installed else Text("MISSING", style="bold white on red")
        hint = "-" if installed else meta.get(os_key, "")
        if not installed and hint:
            missing_cmds.append((tool, hint))
        table.add_row(tool, badge, meta.get("desc", "-"), hint)

    console.print(table)

    if missing_cmds:
        tips = Text()
        tips.append("Perintah cepat untuk tool yang belum terinstal:\n\n", style="bold yellow")
        for tool, cmd in missing_cmds:
            tips.append(f"# {tool}\n", style="dim white")
            tips.append(f"{cmd}\n\n", style="bold bright_cyan")
        console.print(
            Panel(
                tips,
                title="[bold yellow]SMART INSTALLER HINTS[/bold yellow]",
                border_style="yellow",
            )
        )
    else:
        console.print(
            Panel(
                f"[bold bright_green]Semua {len(TOOL_INSTALL_HINTS)} tool utama sudah terinstal dan siap dipakai![/bold bright_green]",
                border_style="bright_green",
            )
        )
    pause()


def _mask_header_value(key: str, value: str) -> str:
    """Samarkan nilai header sensitif (Cookie/Authorization/Token) saat ditampilkan di UI."""
    lk = key.lower()
    if any(tok in lk for tok in ("cookie", "authorization", "token", "api-key", "apikey", "secret")):
        if len(value) > 14:
            return f"{value[:6]}...{value[-4:]}"
        return "***MASKED***"
    return value


def _render_session_overview_panel() -> None:
    """Tampilkan ringkasan konfigurasi SessionConfig saat ini secara terstruktur."""
    table = Table(
        title="[bold bright_magenta]VORTEXAIO PRO v2.0 — SESSION & COMPLIANCE MANAGER[/bold bright_magenta]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_cyan",
        expand=True,
    )
    table.add_column("Pengaturan", style="bold white", width=24)
    table.add_column("Status Aktif", style="white")

    rl_str = f"{SESSION.rate_limit} req/s" if SESSION.rate_limit is not None else "Unlimited"
    mode_style = {
        "normal": "bold bright_green",
        "stealth": "bold yellow",
        "paranoid": "bold bright_red",
    }.get(SESSION.mode, "bold white")
    table.add_row(
        "Mode Compliance",
        Text(f"{SESSION.mode.upper()} (Rate-Limit: {rl_str}, Threads: {SESSION.threads}, Delay: {SESSION.delay}s)", style=mode_style),
    )
    table.add_row("User-Agent", f"{SESSION.user_agent[:88]}{'...' if len(SESSION.user_agent) > 88 else ''}")
    table.add_row(
        "Proxy Lokal",
        Text(SESSION.proxy, style="bold bright_magenta") if SESSION.proxy else Text("Tidak Aktif (Direct)", style="dim white"),
    )

    if SESSION.custom_headers:
        hdr_lines = "\n".join(f"• {k}: {_mask_header_value(k, v)}" for k, v in SESSION.custom_headers.items())
    else:
        hdr_lines = "(Belum ada custom header)"
    table.add_row("Auth / Custom Headers", hdr_lines)

    in_str = ", ".join(SESSION.in_scope) if SESSION.in_scope else "(Semua diizinkan / Unrestricted)"
    out_str = ", ".join(SESSION.out_of_scope) if SESSION.out_of_scope else "(Tidak ada)"
    table.add_row("In-Scope", Text(in_str, style="bright_green" if SESSION.in_scope else "dim white"))
    table.add_row("Out-of-Scope", Text(out_str, style="yellow" if SESSION.out_of_scope else "dim white"))

    console.print(Panel(table, border_style="bright_magenta", padding=(0, 1)))


def _manage_session_mode() -> None:
    """Sub-menu [1]: Pilih preset mode Normal / Stealth / Paranoid."""
    console.print("\n[bold white]Pilih Preset Mode Rate-Limit & Concurrency:[/bold white]")
    console.print(
        f"  [bold bright_green][1][/bold bright_green] Normal   — Rate-Limit: Unlimited | Threads: {MODE_PRESETS['normal']['threads']} | Delay: 0.0s"
    )
    console.print(
        f"  [bold yellow][2][/bold yellow] Stealth  — Rate-Limit: {MODE_PRESETS['stealth']['rate_limit']} req/s  | Threads: {MODE_PRESETS['stealth']['threads']}  | Delay: {MODE_PRESETS['stealth']['delay']}s"
    )
    console.print(
        f"  [bold bright_red][3][/bold bright_red] Paranoid — Rate-Limit: {MODE_PRESETS['paranoid']['rate_limit']} req/s   | Threads: {MODE_PRESETS['paranoid']['threads']}  | Delay: {MODE_PRESETS['paranoid']['delay']}s"
    )
    console.print("  [dim][0] Batal[/dim]")

    choice = Prompt.ask("[bold bright_cyan]Pilih mode[/bold bright_cyan]", choices=["0", "1", "2", "3"], default="2")
    mapping = {"1": "normal", "2": "stealth", "3": "paranoid"}
    if choice in mapping:
        selected = mapping[choice]
        SESSION.set_mode(selected)
        console.print(f"[bold bright_green][+] Mode compliance diubah ke {selected.upper()} dan disimpan.[/bold bright_green]")
        pause()


def _manage_auth_headers() -> None:
    """Sub-menu [2]: Kelola Cookie, Authorization Bearer, X-Bug-Bounty, User-Agent, dan Custom Headers."""
    while True:
        clear_screen()
        _render_session_overview_panel()
        console.print("\n[bold white]Pengaturan Auth, User-Agent & Custom Headers:[/bold white]")
        console.print("  [bold bright_cyan][1][/bold bright_cyan] Set Cookie Sesi")
        console.print("  [bold bright_cyan][2][/bold bright_cyan] Set Authorization Bearer / Token")
        console.print("  [bold bright_cyan][3][/bold bright_cyan] Set Header X-Bug-Bounty")
        console.print("  [bold bright_cyan][4][/bold bright_cyan] Tambah / Ubah Header Kustom Bebas")
        console.print("  [bold bright_cyan][5][/bold bright_cyan] Ubah / Reset User-Agent")
        console.print("  [bold bright_cyan][6][/bold bright_cyan] Hapus Header Tertentu / Hapus Semua")
        console.print("  [bold bright_cyan][0][/bold bright_cyan] Kembali")

        choice = Prompt.ask("[bold bright_cyan]Pilih aksi[/bold bright_cyan]", choices=["0", "1", "2", "3", "4", "5", "6"], default="0")
        if choice == "0":
            return
        elif choice == "1":
            val = Prompt.ask("[bold bright_cyan]Masukkan nilai Cookie[/bold bright_cyan] (contoh: session=abc; csrf=xyz)").strip()
            if val:
                SESSION.custom_headers["Cookie"] = val
                SESSION.save()
                console.print("[bold bright_green][+] Header Cookie disimpan.[/bold bright_green]")
                pause()
        elif choice == "2":
            val = Prompt.ask("[bold bright_cyan]Masukkan Token / Authorization[/bold bright_cyan] (contoh: eyJhbGci... atau Bearer eyJ...)").strip()
            if val:
                auth_val = val if " " in val else f"Bearer {val}"
                SESSION.custom_headers["Authorization"] = auth_val
                SESSION.save()
                console.print("[bold bright_green][+] Header Authorization disimpan.[/bold bright_green]")
                pause()
        elif choice == "3":
            val = Prompt.ask("[bold bright_cyan]Masukkan nilai X-Bug-Bounty[/bold bright_cyan] (contoh: HackerOne-username)").strip()
            if val:
                SESSION.custom_headers["X-Bug-Bounty"] = val
                SESSION.save()
                console.print("[bold bright_green][+] Header X-Bug-Bounty disimpan.[/bold bright_green]")
                pause()
        elif choice == "4":
            h_name = Prompt.ask("[bold bright_cyan]Nama Header[/bold bright_cyan] (contoh: X-Custom-Auth)").strip()
            if h_name:
                h_val = Prompt.ask(f"[bold bright_cyan]Nilai untuk '{h_name}'[/bold bright_cyan]").strip()
                if h_val:
                    SESSION.custom_headers[h_name] = h_val
                    SESSION.save()
                    console.print(f"[bold bright_green][+] Header '{h_name}' disimpan.[/bold bright_green]")
                    pause()
        elif choice == "5":
            ua = Prompt.ask(
                "[bold bright_cyan]Masukkan User-Agent baru[/bold bright_cyan] (kosongkan/Enter untuk reset ke default Chrome)",
                default="",
            ).strip()
            SESSION.user_agent = ua if ua else DEFAULT_USER_AGENT
            SESSION.save()
            console.print("[bold bright_green][+] User-Agent diperbarui dan disimpan.[/bold bright_green]")
            pause()
        elif choice == "6":
            if not SESSION.custom_headers:
                console.print("[yellow]Tidak ada custom header yang tersimpan.[/yellow]")
                pause()
                continue
            keys = list(SESSION.custom_headers.keys())
            for idx, k in enumerate(keys, 1):
                console.print(f"  [{idx}] {k}: {_mask_header_value(k, SESSION.custom_headers[k])}")
            console.print("  [A] Hapus semua custom headers")
            target_del = Prompt.ask("[bold bright_cyan]Pilih nomor header yang dihapus (atau A / 0 batal)[/bold bright_cyan]", default="0").strip()
            if target_del.upper() == "A":
                SESSION.custom_headers.clear()
                SESSION.save()
                console.print("[bold bright_green][+] Semua custom header dihapus.[/bold bright_green]")
                pause()
            elif target_del.isdigit() and 1 <= int(target_del) <= len(keys):
                removed = keys[int(target_del) - 1]
                SESSION.custom_headers.pop(removed, None)
                SESSION.save()
                console.print(f"[bold bright_green][+] Header '{removed}' dihapus.[/bold bright_green]")
                pause()


def _manage_proxy() -> None:
    """Sub-menu [3]: Atur atau matikan proxy lokal seperti Burp Suite / Caido."""
    console.print("\n[bold white]Pengaturan Proxy Lokal (Intercept & Traffic Inspection):[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Burp Suite Default (http://127.0.0.1:8080)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Caido Default      (http://127.0.0.1:8080)")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] Input URL Proxy Kustom (HTTP / SOCKS5)")
    console.print("  [bold bright_cyan][4][/bold bright_cyan] Matikan Proxy (Direct Connection)")
    console.print("  [bold bright_cyan][0][/bold bright_cyan] Batal")

    choice = Prompt.ask("[bold bright_cyan]Pilih opsi proxy[/bold bright_cyan]", choices=["0", "1", "2", "3", "4"], default="0")
    if choice == "0":
        return
    elif choice in ("1", "2"):
        SESSION.proxy = "http://127.0.0.1:8080"
        SESSION.save()
        console.print(f"[bold bright_green][+] Proxy diatur ke {SESSION.proxy}.[/bold bright_green]")
    elif choice == "3":
        raw = Prompt.ask("[bold bright_cyan]Masukkan URL proxy[/bold bright_cyan] (contoh: http://127.0.0.1:8081 atau socks5://127.0.0.1:9050)").strip()
        if raw:
            if "://" not in raw:
                raw = f"http://{raw}"
            SESSION.proxy = raw
            SESSION.save()
            console.print(f"[bold bright_green][+] Proxy diatur ke {SESSION.proxy}.[/bold bright_green]")
    elif choice == "4":
        SESSION.proxy = ""
        SESSION.save()
        console.print("[bold bright_green][+] Proxy dimatikan (Direct Connection).[/bold bright_green]")
    pause()


def _manage_scope() -> None:
    """Sub-menu [4]: Kelola daftar In-Scope dan Out-of-Scope serta simulasi cek scope."""
    while True:
        clear_screen()
        _render_session_overview_panel()
        console.print("\n[bold white]Pengaturan Scope Filter (Bug Bounty Compliance):[/bold white]")
        console.print("  [bold bright_cyan][1][/bold bright_cyan] Tambah Pola In-Scope (misal: *.example.com, api.example.com)")
        console.print("  [bold bright_cyan][2][/bold bright_cyan] Hapus Pola In-Scope")
        console.print("  [bold bright_cyan][3][/bold bright_cyan] Tambah Pola Out-of-Scope (misal: admin.example.com, *.corp.example.com)")
        console.print("  [bold bright_cyan][4][/bold bright_cyan] Hapus Pola Out-of-Scope")
        console.print("  [bold bright_cyan][5][/bold bright_cyan] Simulasi Cek Scope pada URL/Domain")
        console.print("  [bold bright_cyan][6][/bold bright_cyan] Bersihkan Seluruh Aturan Scope")
        console.print("  [bold bright_cyan][0][/bold bright_cyan] Kembali")

        choice = Prompt.ask("[bold bright_cyan]Pilih aksi scope[/bold bright_cyan]", choices=["0", "1", "2", "3", "4", "5", "6"], default="0")
        if choice == "0":
            return
        elif choice == "1":
            raw = Prompt.ask("[bold bright_cyan]Masukkan pola In-Scope[/bold bright_cyan] (pisahkan koma jika >1)").strip()
            added = 0
            for part in raw.split(","):
                norm = normalize_scope_pattern(part)
                if norm and norm not in SESSION.in_scope:
                    SESSION.in_scope.append(norm)
                    added += 1
            SESSION.save()
            console.print(f"[bold bright_green][+] {added} pola In-Scope ditambahkan.[/bold bright_green]")
            pause()
        elif choice == "2":
            if not SESSION.in_scope:
                console.print("[yellow]Daftar In-Scope masih kosong.[/yellow]")
                pause()
                continue
            for idx, pat in enumerate(SESSION.in_scope, 1):
                console.print(f"  [{idx}] {pat}")
            pick = Prompt.ask("[bold bright_cyan]Nomor yang dihapus (0 untuk batal)[/bold bright_cyan]", default="0").strip()
            if pick.isdigit() and 1 <= int(pick) <= len(SESSION.in_scope):
                removed = SESSION.in_scope.pop(int(pick) - 1)
                SESSION.save()
                console.print(f"[bold bright_green][+] Pola '{removed}' dihapus dari In-Scope.[/bold bright_green]")
                pause()
        elif choice == "3":
            raw = Prompt.ask("[bold bright_cyan]Masukkan pola Out-of-Scope[/bold bright_cyan] (pisahkan koma jika >1)").strip()
            added = 0
            for part in raw.split(","):
                norm = normalize_scope_pattern(part)
                if norm and norm not in SESSION.out_of_scope:
                    SESSION.out_of_scope.append(norm)
                    added += 1
            SESSION.save()
            console.print(f"[bold bright_green][+] {added} pola Out-of-Scope ditambahkan.[/bold bright_green]")
            pause()
        elif choice == "4":
            if not SESSION.out_of_scope:
                console.print("[yellow]Daftar Out-of-Scope masih kosong.[/yellow]")
                pause()
                continue
            for idx, pat in enumerate(SESSION.out_of_scope, 1):
                console.print(f"  [{idx}] {pat}")
            pick = Prompt.ask("[bold bright_cyan]Nomor yang dihapus (0 untuk batal)[/bold bright_cyan]", default="0").strip()
            if pick.isdigit() and 1 <= int(pick) <= len(SESSION.out_of_scope):
                removed = SESSION.out_of_scope.pop(int(pick) - 1)
                SESSION.save()
                console.print(f"[bold bright_green][+] Pola '{removed}' dihapus dari Out-of-Scope.[/bold bright_green]")
                pause()
        elif choice == "5":
            test_target = Prompt.ask("[bold bright_cyan]Masukkan URL atau domain yang ingin diuji[/bold bright_cyan]").strip()
            if test_target:
                ok, reason = SESSION.is_in_scope(test_target)
                if ok:
                    console.print(f"[bold bright_green][IN-SCOPE] {reason}[/bold bright_green]")
                else:
                    console.print(f"[bold red][OUT-OF-SCOPE] {reason}[/bold red]")
                pause()
        elif choice == "6":
            if Confirm.ask("[bold yellow]Hapus seluruh aturan In-Scope & Out-of-Scope?[/bold yellow]", default=False):
                SESSION.in_scope.clear()
                SESSION.out_of_scope.clear()
                SESSION.save()
                console.print("[bold bright_green][+] Seluruh aturan scope dibersihkan.[/bold bright_green]")
                pause()


def _run_quick_waf_test() -> None:
    """Sub-menu [5]: Tes cepat WAF/CDN Detector pada sebuah URL dengan opsi apply mode."""
    target = Prompt.ask("\n[bold bright_cyan]Masukkan URL/Domain target untuk cek WAF/CDN[/bold bright_cyan]").strip()
    if not target:
        console.print("[bold red]Target tidak boleh kosong.[/bold red]")
        pause()
        return

    allowed, reason = SESSION.is_in_scope(target)
    if not allowed:
        console.print(
            Panel(
                f"[bold red]{reason}[/bold red]\n"
                "[dim]Sesuaikan aturan Scope sebelum mengirim request ke target ini.[/dim]",
                title="[bold red]SCOPE GUARD — TARGET DIBLOKIR[/bold red]",
                border_style="red",
            )
        )
        pause()
        return

    with console.status(
        f"[bold bright_cyan]Menganalisis header & cookie WAF/CDN pada {target}...[/bold bright_cyan]",
        spinner="dots12",
        spinner_style="bright_magenta",
    ):
        result = detect_waf(target, session=SESSION)

    console.print()
    render_waf_result(result)

    if result.reachable and result.recommended_mode in ("stealth", "paranoid") and SESSION.mode != result.recommended_mode:
        if Confirm.ask(
            f"\n[bold yellow]Terapkan rekomendasi mode {result.recommended_mode.upper()} sekarang?[/bold yellow]",
            default=True,
        ):
            SESSION.set_mode(result.recommended_mode)
            console.print(
                f"[bold bright_green][+] Mode sesi otomatis diubah ke {result.recommended_mode.upper()} dan disimpan.[/bold bright_green]"
            )
    pause()


def show_session_manager() -> None:
    """Menu [S]: Session, Rate-Limit, Auth, Proxy & Scope Manager."""
    while True:
        clear_screen()
        _render_session_overview_panel()

        console.print("\n[bold white]Menu Pengelolaan Sesi & Compliance:[/bold white]")
        console.print("  [bold bright_cyan][1][/bold bright_cyan] Pilih Preset Mode (Normal / Stealth / Paranoid)")
        console.print("  [bold bright_cyan][2][/bold bright_cyan] Atur Auth & Custom Headers (Cookie, Bearer, X-Bug-Bounty, UA)")
        console.print("  [bold bright_cyan][3][/bold bright_cyan] Atur / Matikan Proxy Lokal (Burp Suite / Caido)")
        console.print("  [bold bright_cyan][4][/bold bright_cyan] Kelola Daftar In-Scope & Out-of-Scope")
        console.print("  [bold bright_cyan][5][/bold bright_cyan] Tes Cepat WAF/CDN Detector pada URL")
        console.print("  [bold bright_cyan][6][/bold bright_cyan] Reset Konfigurasi Sesi ke Default")
        console.print("  [bold bright_cyan][0][/bold bright_cyan] Kembali ke Menu Utama")

        choice = Prompt.ask(
            "\n[bold bright_cyan]Pilih menu Session[/bold bright_cyan]",
            choices=["0", "1", "2", "3", "4", "5", "6"],
            default="0",
        )

        if choice == "0":
            return
        elif choice == "1":
            _manage_session_mode()
        elif choice == "2":
            _manage_auth_headers()
        elif choice == "3":
            _manage_proxy()
        elif choice == "4":
            _manage_scope()
        elif choice == "5":
            _run_quick_waf_test()
        elif choice == "6":
            if Confirm.ask("[bold yellow]Reset seluruh konfigurasi sesi ke default?[/bold yellow]", default=False):
                SESSION.reset()
                console.print("[bold bright_green][+] Konfigurasi sesi dikembalikan ke default.[/bold bright_green]")
                pause()


def show_reports_viewer() -> None:
    """Menu [7]: Lihat dan baca file laporan yang tersimpan di folder reports/."""
    while True:
        clear_screen()
        files = sorted(REPORTS_DIR.glob("*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)

        if not files:
            console.print(
                Panel(
                    "[yellow]Belum ada laporan scan di folder reports/. Jalankan salah satu modul terlebih dahulu.[/yellow]",
                    title="[bold bright_cyan]RIWAYAT LAPORAN[/bold bright_cyan]",
                    border_style="yellow",
                )
            )
            pause()
            return

        table = Table(
            title="[bold bright_magenta]RIWAYAT LAPORAN SCAN (reports/)[/bold bright_magenta]",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold bright_cyan",
            expand=True,
        )
        table.add_column("No", justify="center", width=5, style="bold bright_magenta")
        table.add_column("Nama File Laporan", style="bold white", ratio=5)
        table.add_column("Ukuran", justify="right", width=12, style="bright_green")

        display_files = files[:20]
        for idx, fpath in enumerate(display_files, 1):
            size_kb = fpath.stat().st_size / 1024
            table.add_row(str(idx), fpath.name, f"{size_kb:.1f} KB")

        console.print(table)
        console.print("[dim]Masukkan nomor laporan untuk membaca, atau [bold]0[/bold] untuk kembali.[/dim]")

        try:
            choice = Prompt.ask("[bold bright_cyan]Pilih nomor laporan[/bold bright_cyan]", default="0").strip()
        except (KeyboardInterrupt, EOFError):
            return

        if choice == "0" or not choice:
            return

        if choice.isdigit() and 1 <= int(choice) <= len(display_files):
            selected: Path = display_files[int(choice) - 1]
            clear_screen()
            content = selected.read_text(encoding="utf-8", errors="replace")
            # Tampilkan ringkasan + bagian awal log agar terminal tidak jebol bila log raksasa
            preview = content if len(content) <= 8000 else content[:8000] + "\n\n... [Log dipotong, buka file langsung untuk isi lengkap] ..."
            console.print(
                Panel(
                    preview,
                    title=f"[bold bright_green]{selected.name}[/bold bright_green]",
                    subtitle=f"[dim]{selected}[/dim]",
                    border_style="bright_green",
                )
            )
            pause()
        else:
            console.print("[bold red]Nomor laporan tidak valid.[/bold red]")
            pause()


def launch_module(module_path: str, label: str) -> None:
    """
    Muat dan jalankan fungsi `menu()` dari modul secara dinamis.
    Aman dari crash jika modul belum diisi (Tahap 3) atau user menekan Ctrl+C.
    """
    try:
        mod = importlib.import_module(module_path)
        importlib.reload(mod)
        entry: Optional[Callable[[], None]] = getattr(mod, "menu", None)
        if entry is None:
            console.print(
                Panel(
                    f"[bold yellow]Modul '{label}' ({module_path}) belum diimplementasikan.[/bold yellow]\n"
                    "[dim]Lanjutkan pengerjaan Tahap 3 untuk mengisi kode modul ini.[/dim]",
                    title="[bold yellow]MODUL BELUM SIAP[/bold yellow]",
                    border_style="yellow",
                )
            )
            pause()
            return
        entry()
    except KeyboardInterrupt:
        console.print("\n[bold yellow][!] Operasi dibatalkan (Ctrl+C). Kembali ke menu utama...[/bold yellow]")
        pause()
    except Exception as exc:
        console.print(
            Panel(
                f"[bold red]Terjadi error pada modul {label}:[/bold red]\n{exc}",
                title="[bold red]MODULE ERROR[/bold red]",
                border_style="red",
            )
        )
        pause()


def main() -> None:
    """Loop utama aplikasi VortexAIO Pro."""
    routes = {
        "1": ("modules.recon", "Recon & Network Scan"),
        "2": ("modules.web", "Web Vuln & Fuzzing"),
        "3": ("modules.bruteforce", "Online Brute-Force (Hydra)"),
        "4": ("modules.apk_scan", "APK Static Security Scanner"),
        "5": ("modules.osint", "OSINT & Footprinting"),
        "6": ("modules.pipeline", "Deep Pipeline v2 (1-Klik)"),
        "H": ("modules.harvester", "Deep Harvester & JS Auditor"),
        "B": ("modules.bounty_pro", "Hardened Target Audit"),
    }

    while True:
        try:
            clear_screen()
            render_banner()
            render_session_status_bar()
            render_tool_dashboard_compact()
            render_main_menu()

            choice = Prompt.ask(
                "\n[bold bright_magenta]VortexAIO[/bold bright_magenta] [bold bright_cyan]>[/bold bright_cyan] Pilih menu",
                choices=["0", "1", "2", "3", "4", "5", "6", "7", "8", "H", "B", "S"],
                case_sensitive=False,
                default="1",
            ).strip().upper()

            if choice == "0":
                console.print("\n[bold bright_cyan]Sampai jumpa! Happy ethical hacking & stay legal.[/bold bright_cyan]")
                sys.exit(0)
            elif choice == "7":
                show_reports_viewer()
            elif choice == "8":
                show_tools_health()
            elif choice == "S":
                show_session_manager()
            elif choice in routes:
                mod_path, label = routes[choice]
                launch_module(mod_path, label)

        except KeyboardInterrupt:
            console.print("\n[bold yellow][!] Ctrl+C terdeteksi. Pilih [0] untuk keluar atau lanjutkan menu.[/bold yellow]")
            pause()
        except EOFError:
            console.print("\n[bold bright_cyan]Keluar dari VortexAIO Pro.[/bold bright_cyan]")
            sys.exit(0)


if __name__ == "__main__":
    main()