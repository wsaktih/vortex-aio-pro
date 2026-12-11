from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Optional

from rich import box
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from utils.analyzer import analyze_and_render
from utils.config import SESSION
from utils.runner import ENV, console, require_tool, run_command, save_report


def _clean_domain(raw: str) -> str:
    """Bersihkan input agar menjadi nama domain/host murni tanpa skema URL."""
    cleaned = raw.strip()
    cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.split("/")[0].split("?")[0]
    return cleaned.strip()


def _pause() -> None:
    try:
        console.print()
        console.input("Tekan [bold bright_cyan]Enter[/bold bright_cyan] untuk melanjutkan...")
    except (KeyboardInterrupt, EOFError):
        console.print()


def run_subfinder() -> None:
    """Subdomain enumeration menggunakan subfinder."""
    if not require_tool("subfinder"):
        _pause()
        return

    raw_target = Prompt.ask("\n[bold bright_cyan]Masukkan domain target[/bold bright_cyan] (contoh: example.com)")
    domain = _clean_domain(raw_target)
    if not domain:
        console.print("[bold red]Domain tidak boleh kosong.[/bold red]")
        _pause()
        return

    cmd = ["subfinder", "-d", domain, "-silent"]
    res = run_command(
        cmd,
        tool_name="subfinder",
        target=domain,
        stream=True,
        auto_save=False,
    )

    if res.stdout.strip():
        _, summary_text = analyze_and_render("subfinder", domain, res.stdout)
        report_path = save_report("subfinder", domain, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada subdomain yang ditemukan atau proses dibatalkan.[/yellow]")

    _pause()


def run_httpx() -> None:
    """Probing live host, status code, title, dan tech stack menggunakan httpx."""
    if not require_tool("httpx"):
        _pause()
        return

    console.print(f"\n[dim]Profil Sesi Aktif: [bold bright_cyan]{SESSION.summary()}[/bold bright_cyan][/dim]")
    console.print("\n[bold white]Mode Target HTTPX:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Single Domain / URL (contoh: https://example.com)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] File List Subdomain (.txt)")

    mode = Prompt.ask("[bold bright_cyan]Pilih mode[/bold bright_cyan]", choices=["1", "2"], default="1")
    session_flags = SESSION.build_tool_flags("httpx")
    temp_scope_file: Optional[Path] = None

    if mode == "1":
        target = Prompt.ask("[bold bright_cyan]Masukkan Domain atau URL[/bold bright_cyan]").strip()
        if not target:
            console.print("[bold red]Target tidak boleh kosong.[/bold red]")
            _pause()
            return

        allowed, reason = SESSION.is_in_scope(target)
        if not allowed:
            console.print(
                Panel(
                    f"[bold red]{reason}[/bold red]\n"
                    "[dim]Sesuaikan daftar In-Scope / Out-of-Scope melalui Menu [S] di menu utama.[/dim]",
                    title="[bold red]SCOPE GUARD — TARGET DIBLOKIR[/bold red]",
                    border_style="red",
                )
            )
            _pause()
            return

        if SESSION.in_scope or SESSION.out_of_scope:
            console.print(f"[dim bright_green][✓] Scope Check: {reason}[/dim bright_green]")

        cmd = ["httpx", "-u", target, "-sc", "-title", "-tech-detect", "-nc", "-silent", *session_flags]
        target_label = target
    else:
        list_path = Prompt.ask("[bold bright_cyan]Masukkan path file list subdomain[/bold bright_cyan]").strip()
        p = Path(list_path).expanduser()
        if not p.is_file():
            console.print(f"[bold red]File tidak ditemukan: {p}[/bold red]")
            _pause()
            return

        raw_lines = [
            ln.strip()
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        allowed_targets = []
        skipped_count = 0
        for line in raw_lines:
            ok, _ = SESSION.is_in_scope(line)
            if ok:
                allowed_targets.append(line)
            else:
                skipped_count += 1

        if not allowed_targets:
            console.print(
                Panel(
                    f"[bold red]Seluruh target ({len(raw_lines)}) di file {p.name} diblokir oleh Scope Guard atau file kosong.[/bold red]\n"
                    "[dim]Sesuaikan daftar In-Scope / Out-of-Scope melalui Menu [S] di menu utama.[/dim]",
                    title="[bold red]SCOPE GUARD — TARGET DIBLOKIR[/bold red]",
                    border_style="red",
                )
            )
            _pause()
            return

        if skipped_count > 0:
            console.print(
                f"[bold yellow][SCOPE GUARD][/bold yellow] Melewati {skipped_count} target di luar scope dari file {p.name}."
            )
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".txt",
                prefix="vortex_scope_",
                delete=False,
                encoding="utf-8",
            ) as tmp:
                tmp.write("\n".join(allowed_targets) + "\n")
                temp_scope_file = Path(tmp.name)
            list_arg = str(temp_scope_file)
        else:
            list_arg = str(p)

        cmd = ["httpx", "-l", list_arg, "-sc", "-title", "-tech-detect", "-nc", "-silent", *session_flags]
        target_label = p.name

    try:
        res = run_command(
            cmd,
            tool_name="httpx",
            target=target_label,
            stream=True,
            auto_save=False,
        )
    finally:
        if temp_scope_file and temp_scope_file.exists():
            try:
                temp_scope_file.unlink()
            except OSError:
                pass

    if res.stdout.strip():
        _, summary_text = analyze_and_render("httpx", target_label, res.stdout)
        report_path = save_report("httpx", target_label, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada live host terdeteksi atau proses dibatalkan.[/yellow]")

    _pause()


def run_nmap() -> None:
    """Port, service, dan vulnerability scanning dengan penyesuaian otomatis Root/Non-Root."""
    if not require_tool("nmap"):
        _pause()
        return

    raw_target = Prompt.ask("\n[bold bright_cyan]Masukkan IP atau Domain target[/bold bright_cyan] (contoh: 192.168.56.50)")
    target = _clean_domain(raw_target)
    if not target:
        console.print("[bold red]Target tidak boleh kosong.[/bold red]")
        _pause()
        return

    # Otomatis pilih TCP Connect (-sT) jika non-root atau Termux agar tidak butuh sudo
    use_syn = ENV.is_root and not ENV.is_termux
    scan_flag = "-sS" if use_syn else "-sT"
    priv_note = "SYN Stealth (-sS, Root)" if use_syn else "TCP Connect (-sT, Non-Root Safe)"

    console.print(f"\n[dim]Mode Privilege Terdeteksi: [bold bright_cyan]{priv_note}[/bold bright_cyan][/dim]")
    console.print("[bold white]Pilih Profil Scan Nmap:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Quick Scan       (Top 100 port cepat)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Service & Script (Deteksi versi service + NSE default scripts)")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] Full All-Ports   (Scan seluruh 65.535 port)")
    console.print("  [bold bright_cyan][4][/bold bright_cyan] Vuln Scan (NSE)  (Deteksi CVE & kerentanan layanan)")

    profile = Prompt.ask("[bold bright_cyan]Pilih profil[/bold bright_cyan]", choices=["1", "2", "3", "4"], default="2")
    skip_ping = Confirm.ask("[bold bright_cyan]Gunakan -Pn (Skip Ping — disarankan jika target memblokir ICMP)?[/bold bright_cyan]", default=True)

    cmd = ["nmap", scan_flag, "-T4"]
    if skip_ping:
        cmd.append("-Pn")

    if profile == "1":
        cmd.extend(["-F", target])
    elif profile == "2":
        cmd.extend(["-sV", "-sC", target])
    elif profile == "3":
        cmd.extend(["-p-", target])
    elif profile == "4":
        cmd.extend(["-sV", "--script", "vuln", target])

    res = run_command(
        cmd,
        tool_name="nmap",
        target=target,
        stream=True,
        auto_save=False,
    )

    if res.stdout.strip():
        _, summary_text = analyze_and_render("nmap", target, res.stdout)
        report_path = save_report("nmap", target, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada output dari Nmap.[/yellow]")

    _pause()


def menu() -> None:
    """Menu interaktif modul Recon & Network Scan."""
    while True:
        console.clear()
        table = Table(
            title="[bold bright_magenta]MODUL 1: RECON & NETWORK SCAN[/bold bright_magenta]",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold bright_magenta",
            expand=True,
        )
        table.add_column("No", justify="center", width=5, style="bold bright_magenta")
        table.add_column("Tool / Fitur", style="bold white", ratio=3)
        table.add_column("Deskripsi", style="dim white", ratio=6)

        table.add_row("1", "Subfinder", "Enumerasi subdomain pasif secara cepat dari domain utama")
        table.add_row("2", "HTTPX", "Cek host web yang aktif (status code, title, tech stack)")
        table.add_row("3", "Nmap Scanner", "Scan port, service, & NSE vuln (otomatis adaptif Root/Non-Root)")
        table.add_row("0", "Kembali", "Kembali ke menu utama VortexAIO Pro")

        console.print(Panel(table, subtitle=f"[dim]{SESSION.summary()}[/dim]", border_style="bright_magenta", padding=(0, 1)))

        choice = Prompt.ask(
            "[bold bright_cyan]Pilih sub-menu Recon[/bold bright_cyan]",
            choices=["0", "1", "2", "3"],
            default="1",
        )

        if choice == "0":
            return
        elif choice == "1":
            run_subfinder()
        elif choice == "2":
            run_httpx()
        elif choice == "3":
            run_nmap()