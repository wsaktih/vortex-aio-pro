from __future__ import annotations

from pathlib import Path

from rich import box
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from utils.analyzer import analyze_and_render
from utils.runner import (
    console,
    get_default_dir_wordlist,
    require_tool,
    run_command,
    save_report,
)


def _normalize_url(raw: str) -> str:
    """Pastikan target memiliki skema http:// atau https://."""
    url = raw.strip()
    if url and not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    return url


def _pause() -> None:
    try:
        console.print()
        console.input("Tekan [bold bright_cyan]Enter[/bold bright_cyan] untuk melanjutkan...")
    except (KeyboardInterrupt, EOFError):
        console.print()


def run_nuclei() -> None:
    """Modern template-based vulnerability scanning menggunakan Nuclei."""
    if not require_tool("nuclei"):
        _pause()
        return

    raw_url = Prompt.ask("\n[bold bright_cyan]Masukkan URL target[/bold bright_cyan] (contoh: http://192.168.56.50)")
    target = _normalize_url(raw_url)
    if not target:
        console.print("[bold red]URL target tidak boleh kosong.[/bold red]")
        _pause()
        return

    console.print("\n[bold white]Pilih Mode Scan Nuclei:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Standard Scan        (Semua tingkat kerentanan: Critical - Low)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Critical & High Only (Fokus celah berbahaya / cepat)")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] Exposures & Panels   (Cek file .env/.git, misconfig, & admin panel)")

    mode = Prompt.ask("[bold bright_cyan]Pilih mode[/bold bright_cyan]", choices=["1", "2", "3"], default="1")

    cmd = ["nuclei", "-u", target, "-nc"]
    if mode == "1":
        cmd.extend(["-severity", "critical,high,medium,low"])
    elif mode == "2":
        cmd.extend(["-severity", "critical,high"])
    elif mode == "3":
        cmd.extend(["-tags", "exposure,panel,misconfig,config,cve"])

    res = run_command(
        cmd,
        tool_name="nuclei",
        target=target,
        stream=True,
        auto_save=False,
    )

    if res.stdout.strip():
        _, summary_text = analyze_and_render("nuclei", target, res.stdout)
        report_path = save_report("nuclei", target, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada temuan atau proses Nuclei dibatalkan.[/yellow]")

    _pause()


def run_ffuf() -> None:
    """Directory, file, dan parameter fuzzing super cepat menggunakan FFUF."""
    if not require_tool("ffuf"):
        _pause()
        return

    raw_url = Prompt.ask(
        "\n[bold bright_cyan]Masukkan URL target[/bold bright_cyan] "
        "(contoh: http://192.168.56.50 atau http://target/FUZZ)"
    )
    target = _normalize_url(raw_url)
    if not target:
        console.print("[bold red]URL target tidak boleh kosong.[/bold red]")
        _pause()
        return

    if "FUZZ" not in target:
        target = f"{target.rstrip('/')}/FUZZ"
        console.print(f"[dim]Keyword FUZZ ditambahkan otomatis -> [bold bright_cyan]{target}[/bold bright_cyan][/dim]")

    default_wl = get_default_dir_wordlist() or ""
    wl_input = Prompt.ask(
        "[bold bright_cyan]Path wordlist[/bold bright_cyan]",
        default=default_wl if default_wl else None,
    ).strip()

    wl_path = Path(wl_input).expanduser()
    if not wl_path.is_file():
        console.print(f"[bold red]File wordlist tidak ditemukan: {wl_path}[/bold red]")
        _pause()
        return

    ext_input = Prompt.ask(
        "[bold bright_cyan]Ekstensi tambahan[/bold bright_cyan] (opsional, contoh: .php,.txt,.bak — Enter untuk skip)",
        default="",
    ).strip()

    filter_codes = Prompt.ask(
        "[bold bright_cyan]Filter HTTP status code (-fc)[/bold bright_cyan]",
        default="404",
    ).strip()

    cmd = ["ffuf", "-u", target, "-w", str(wl_path), "-t", "40"]
    if filter_codes:
        cmd.extend(["-fc", filter_codes])
    if ext_input:
        cmd.extend(["-e", ext_input])

    res = run_command(
        cmd,
        tool_name="ffuf",
        target=target,
        stream=True,
        auto_save=False,
    )

    if res.stdout.strip():
        _, summary_text = analyze_and_render("ffuf", target, res.stdout)
        report_path = save_report("ffuf", target, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada output dari FFUF.[/yellow]")

    _pause()


def run_sqlmap() -> None:
    """Otomasi pengujian & eksploitasi SQL Injection menggunakan SQLMap."""
    if not require_tool("sqlmap"):
        _pause()
        return

    raw_url = Prompt.ask(
        "\n[bold bright_cyan]Masukkan URL target berparameter[/bold bright_cyan] "
        "(contoh: http://192.168.56.50/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit)"
    )
    target = _normalize_url(raw_url)
    if not target:
        console.print("[bold red]URL target tidak boleh kosong.[/bold red]")
        _pause()
        return

    console.print("\n[bold white]Pilih Mode SQLMap:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Quick Parameter Test  (--batch --banner)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Auto Crawl & Forms    (--batch --crawl=2 --forms)")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] Deep Scan + Dump DBs  (--batch --level=3 --risk=2 --dbs)")

    mode = Prompt.ask("[bold bright_cyan]Pilih mode[/bold bright_cyan]", choices=["1", "2", "3"], default="1")
    cookie = Prompt.ask(
        "[bold bright_cyan]Session Cookie[/bold bright_cyan] (opsional, misal: security=low; PHPSESSID=xyz — Enter untuk skip)",
        default="",
    ).strip()

    random_agent = Confirm.ask("[bold bright_cyan]Gunakan --random-agent?[/bold bright_cyan]", default=True)

    cmd = ["sqlmap", "-u", target, "--batch"]
    if mode == "1":
        cmd.append("--banner")
    elif mode == "2":
        cmd.extend(["--crawl=2", "--forms", "--banner"])
    elif mode == "3":
        cmd.extend(["--level=3", "--risk=2", "--dbs"])

    if cookie:
        cmd.extend(["--cookie", cookie])
    if random_agent:
        cmd.append("--random-agent")

    res = run_command(
        cmd,
        tool_name="sqlmap",
        target=target,
        stream=True,
        auto_save=False,
    )

    if res.stdout.strip():
        _, summary_text = analyze_and_render("sqlmap", target, res.stdout)
        report_path = save_report("sqlmap", target, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada output dari SQLMap.[/yellow]")

    _pause()


def menu() -> None:
    """Menu interaktif modul Web Vuln & Fuzzing."""
    while True:
        console.clear()
        table = Table(
            title="[bold bright_magenta]MODUL 2: WEB VULN & FUZZING[/bold bright_magenta]",
            box=box.ROUNDED,
            border_style="bright_cyan",
            header_style="bold bright_magenta",
            expand=True,
        )
        table.add_column("No", justify="center", width=5, style="bold bright_magenta")
        table.add_column("Tool / Fitur", style="bold white", ratio=3)
        table.add_column("Deskripsi", style="dim white", ratio=6)

        table.add_row("1", "Nuclei Scanner", "Pemindaian kerentanan berbasis template modern (CVE, exposure, misconfig)")
        table.add_row("2", "FFUF Fuzzer", "Brute-force direktori, file tersembunyi, & parameter web super cepat")
        table.add_row("3", "SQLMap Auto", "Deteksi otomatis SQL Injection (GET/Forms/Cookie) & enumerasi DB")
        table.add_row("0", "Kembali", "Kembali ke menu utama VortexAIO Pro")

        console.print(Panel(table, border_style="bright_magenta", padding=(0, 1)))

        choice = Prompt.ask(
            "[bold bright_cyan]Pilih sub-menu Web[/bold bright_cyan]",
            choices=["0", "1", "2", "3"],
            default="1",
        )

        if choice == "0":
            return
        elif choice == "1":
            run_nuclei()
        elif choice == "2":
            run_ffuf()
        elif choice == "3":
            run_sqlmap()