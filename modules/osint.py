"""
Modul OSINT & Footprinting untuk VortexAIO Pro.
Wrapper untuk sherlock, exiftool, whois, dan dig.
"""

import os
from typing import List

from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from utils.analyzer import analyze_and_render
from utils.runner import require_tool, run_command, save_report

console = Console()


def _extract_output(result) -> str:
    for attr in ("output", "raw_output", "combined_output", "stdout"):
        val = getattr(result, attr, None)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _run_osint_tool(tool_name: str, cmd: List[str], target: str, stream: bool = False) -> None:
    result = run_command(
        cmd=cmd,
        tool_name=tool_name,
        target=target,
        stream=stream,
        auto_save=False,
        spinner_text=f"Menjalankan {tool_name} pada {target}..." if not stream else None,
    )
    raw_output = _extract_output(result)
    if not stream and raw_output:
        console.print(raw_output[:3000])

    _, plain_summary = analyze_and_render(
        tool_name=tool_name,
        target=target,
        raw_output=raw_output,
    )
    try:
        save_report(tool_name, target, raw_output, plain_summary)
    except Exception:
        pass


def run() -> None:
    """Entry point utama modul OSINT."""
    while True:
        table = Table(
            title="[bold cyan]OSINT & Footprinting[/bold cyan]",
            border_style="cyan",
            show_header=True,
            header_style="bold magenta",
        )
        table.add_column("No", style="bold yellow", width=4, justify="center")
        table.add_column("Tool", style="bold white")
        table.add_column("Fungsi", style="dim")

        table.add_row("1", "Sherlock", "Lacak username di ratusan situs media sosial")
        table.add_row("2", "ExifTool", "Ekstrak metadata tersembunyi (GPS, kamera, author) dari file")
        table.add_row("3", "Whois", "Cek informasi registrasi domain / pemilik IP")
        table.add_row("4", "Dig", "Cek DNS record lengkap (A, MX, TXT, NS)")
        table.add_row("0", "Kembali", "Kembali ke menu utama")

        console.print()
        console.print(table)

        try:
            choice = Prompt.ask(
                "[bold cyan]Pilih tool OSINT[/bold cyan]",
                choices=["1", "2", "3", "4", "0"],
                default="0",
            )
        except KeyboardInterrupt:
            break

        if choice == "0":
            break
        elif choice == "1":
            if not require_tool("sherlock"):
                continue
            username = Prompt.ask("[cyan]Masukkan Username target[/cyan]").strip()
            if username:
                _run_osint_tool("sherlock", ["sherlock", username, "--print-found"], username, stream=True)
        elif choice == "2":
            if not require_tool("exiftool"):
                continue
            fpath = Prompt.ask("[cyan]Path file (foto/PDF/dokumen)[/cyan]").strip()
            if fpath:
                full_path = os.path.expanduser(fpath)
                _run_osint_tool("exiftool", ["exiftool", full_path], os.path.basename(full_path), stream=False)
        elif choice == "3":
            if not require_tool("whois"):
                continue
            target = Prompt.ask("[cyan]Masukkan Domain atau IP[/cyan]").strip()
            if target:
                _run_osint_tool("whois", ["whois", target], target, stream=False)
        elif choice == "4":
            if not require_tool("dig"):
                continue
            domain = Prompt.ask("[cyan]Masukkan Domain[/cyan]").strip()
            if domain:
                _run_osint_tool("dig", ["dig", domain, "ANY", "+noall", "+answer"], domain, stream=False)


menu = run
main = run
