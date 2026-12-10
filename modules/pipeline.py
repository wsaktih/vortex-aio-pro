"""
Modul 1-Klik Auto-Pipeline untuk VortexAIO Pro.
Menjalankan chaining: subfinder -> httpx -> nuclei secara otomatis lalu merangkum hasil ke bahasa manusia.
"""

import shutil
import tempfile
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

from utils.analyzer import analyze_and_render
from utils.runner import require_tool, run_command, save_report

console = Console()


def _extract_output(result) -> str:
    for attr in ("output", "raw_output", "combined_output", "stdout"):
        val = getattr(result, attr, None)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def run() -> None:
    """Entry point utama modul 1-Klik Auto-Pipeline."""
    console.print(
        Panel(
            "[bold cyan]Alur Otomatis:[/bold cyan]\n"
            "1. [yellow]subfinder[/yellow] -> Cari semua subdomain\n"
            "2. [yellow]httpx[/yellow]     -> Saring host yang aktif (live)\n"
            "3. [yellow]nuclei[/yellow]    -> Scan kerentanan otomatis + Ringkasan Bahasa Manusia",
            title="[bold green]1-Klik Auto-Pipeline[/bold green]",
            border_style="green",
        )
    )

    for tool in ("subfinder", "httpx", "nuclei"):
        if not require_tool(tool):
            return

    domain = Prompt.ask("[cyan]Masukkan Domain Target (contoh: example.com)[/cyan]").strip()
    if not domain:
        return

    severity = Prompt.ask(
        "[cyan]Filter Severity Nuclei[/cyan]",
        default="medium,high,critical",
    ).strip()

    tmp_dir = Path(tempfile.mkdtemp(prefix="vortex_pipe_"))
    subs_file = tmp_dir / "subs.txt"
    live_file = tmp_dir / "live.txt"

    try:
        # Tahap 1: Subfinder
        console.print(f"\n[bold cyan][1/3] Menjalankan subfinder untuk {domain}...[/bold cyan]")
        sub_res = run_command(
            cmd=["subfinder", "-d", domain, "-silent"],
            tool_name="subfinder",
            target=domain,
            stream=False,
            auto_save=False,
            spinner_text=f"Mencari subdomain {domain}...",
        )
        subs_out = _extract_output(sub_res)
        subs_list = [line.strip() for line in subs_out.splitlines() if line.strip()]
        if not subs_list:
            subs_list = [domain]
        subs_file.write_text("\n".join(subs_list) + "\n", encoding="utf-8")
        console.print(f"[green]Ditemukan {len(subs_list)} host/subdomain.[/green]")

        # Tahap 2: Httpx
        console.print("\n[bold cyan][2/3] Menyaring host aktif dengan httpx...[/bold cyan]")
        httpx_res = run_command(
            cmd=["httpx", "-l", str(subs_file), "-silent"],
            tool_name="httpx",
            target=domain,
            stream=False,
            auto_save=False,
            spinner_text="Mengecek host aktif...",
        )
        live_out = _extract_output(httpx_res)
        live_list = [line.strip() for line in live_out.splitlines() if line.strip()]
        if not live_list:
            console.print("[yellow]Tidak ada host HTTP/HTTPS aktif yang merespons. Pipeline dihentikan.[/yellow]")
            return
        live_file.write_text("\n".join(live_list) + "\n", encoding="utf-8")
        console.print(f"[green]Ditemukan {len(live_list)} host aktif.[/green]")

        # Tahap 3: Nuclei
        console.print("\n[bold cyan][3/3] Memindai kerentanan dengan nuclei...[/bold cyan]")
        nuclei_res = run_command(
            cmd=["nuclei", "-l", str(live_file), "-severity", severity, "-silent"],
            tool_name="nuclei",
            target=domain,
            stream=True,
            auto_save=False,
        )
        nuclei_out = _extract_output(nuclei_res)

        _, plain_summary = analyze_and_render(
            tool_name="nuclei",
            target=domain,
            raw_output=nuclei_out,
        )

        combined_raw = (
            f"=== SUBFINDER ({len(subs_list)}) ===\n" + "\n".join(subs_list) + "\n\n"
            f"=== LIVE HOSTS ({len(live_list)}) ===\n" + "\n".join(live_list) + "\n\n"
            f"=== NUCLEI ===\n{nuclei_out}"
        )
        try:
            save_report("pipeline", domain, combined_raw, plain_summary)
        except Exception:
            pass
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


menu = run
main = run
