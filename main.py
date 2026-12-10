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
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from utils.runner import (
    ENV,
    REPORTS_DIR,
    TOOL_INSTALL_HINTS,
    console,
    get_all_tools_status,
)

VERSION = "1.0.0"

BANNER_ART = r"""
██╗   ██╗ ██████╗ ██████╗ ████████╗███████╗██╗  ██╗ █████╗ ██╗ ██████╗ 
██║   ██║██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝╚██╗██╔╝██╔══██╗██║██╔═══██╗
██║   ██║██║   ██║██████╔╝   ██║   █████╗   ╚███╔╝ ███████║██║██║   ██║
╚██╗ ██╔╝██║   ██║██╔══██╗   ██║   ██╔══╝   ██╔██╗ ██╔══██║██║██║   ██║
 ╚████╔╝ ╚██████╔╝██║  ██║   ██║   ███████╗██╔╝ ██╗██║  ██║██║╚██████╔╝
  ╚═══╝   ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝ ╚═════╝ 
                      [ PRO PENTEST & BUG BOUNTY CLI ]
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
            subtitle=meta,
            border_style="bright_magenta",
            box=box.DOUBLE_EDGE,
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
        ("6", "1-Click Auto Pipeline", "Chaining otomatis: subfinder -> httpx -> nuclei + Ringkasan Bahaya"),
        ("7", "Riwayat Laporan", "Buka & baca hasil scan tersimpan di folder reports/"),
        ("8", "Tool Health & Installer", "Detail status 12 tools + perintah instalasi pintar sesuai OS"),
        ("0", "Keluar", "Tutup VortexAIO Pro dengan aman"),
    ]

    for num, name, desc in menu_items:
        style = "bold bright_yellow" if num == "6" else ("bold red" if num == "0" else None)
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
                "[bold bright_green]Semua 12 tool utama sudah terinstal dan siap dipakai![/bold bright_green]",
                border_style="bright_green",
            )
        )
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
        "6": ("modules.pipeline", "1-Click Auto Pipeline"),
    }

    while True:
        try:
            clear_screen()
            render_banner()
            render_tool_dashboard_compact()
            render_main_menu()

            choice = Prompt.ask(
                "\n[bold bright_magenta]VortexAIO[/bold bright_magenta] [bold bright_cyan]>[/bold bright_cyan] Pilih menu",
                choices=["0", "1", "2", "3", "4", "5", "6", "7", "8"],
                default="1",
            )

            if choice == "0":
                console.print("\n[bold bright_cyan]Sampai jumpa! Happy ethical hacking & stay legal.[/bold bright_cyan]")
                sys.exit(0)
            elif choice == "7":
                show_reports_viewer()
            elif choice == "8":
                show_tools_health()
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