"""
Modul Online Brute-Force (THC-Hydra) untuk VortexAIO Pro.
Mendukung target SSH, FTP, HTTP/HTTPS POST Form Web Login, dan layanan kustom.
"""

from typing import List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from utils.analyzer import analyze_and_render
from utils.runner import (
    get_default_password_wordlist,
    require_tool,
    run_command,
    save_report,
)

console = Console()


def _extract_output(result) -> str:
    """Ambil teks output dari CommandResult secara aman."""
    for attr in ("output", "raw_output", "combined_output", "stdout"):
        val = getattr(result, attr, None)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _prompt_credentials() -> Optional[List[str]]:
    """Minta input username & password (tunggal atau wordlist) dari user."""
    user_mode = Prompt.ask(
        "[cyan]Mode Username[/cyan]",
        choices=["single", "wordlist"],
        default="single",
    )
    if user_mode == "single":
        username = Prompt.ask("[cyan]Masukkan Username[/cyan]", default="admin").strip()
        if not username:
            console.print("[red]Username tidak boleh kosong.[/red]")
            return None
        user_args = ["-l", username]
    else:
        user_list = Prompt.ask("[cyan]Path Wordlist Username[/cyan]").strip()
        if not user_list:
            console.print("[red]Path wordlist username tidak boleh kosong.[/red]")
            return None
        user_args = ["-L", user_list]

    default_pass_wl = get_default_password_wordlist() or "/usr/share/wordlists/rockyou.txt"
    pass_mode = Prompt.ask(
        "[cyan]Mode Password[/cyan]",
        choices=["wordlist", "single"],
        default="wordlist",
    )
    if pass_mode == "wordlist":
        pass_list = Prompt.ask(
            "[cyan]Path Wordlist Password[/cyan]",
            default=default_pass_wl,
        ).strip()
        if not pass_list:
            console.print("[red]Path wordlist password tidak boleh kosong.[/red]")
            return None
        pass_args = ["-P", pass_list]
    else:
        password = Prompt.ask("[cyan]Masukkan Password[/cyan]").strip()
        if not password:
            console.print("[red]Password tidak boleh kosong.[/red]")
            return None
        pass_args = ["-p", password]

    return user_args + pass_args


def _execute_hydra(cmd: List[str], target_label: str) -> None:
    """Jalankan Hydra, analisis output ke bahasa manusia, dan simpan laporan."""
    console.print(
        Panel(
            f"[bold green]Command:[/bold green] {' '.join(cmd)}",
            title="[bold cyan]Menjalankan THC-Hydra[/bold cyan]",
            border_style="cyan",
        )
    )

    result = run_command(
        cmd=cmd,
        tool_name="hydra",
        target=target_label,
        stream=True,
        auto_save=False,
    )

    raw_output = _extract_output(result)
    _, plain_summary = analyze_and_render(
        tool_name="hydra",
        target=target_label,
        raw_output=raw_output,
    )

    try:
        save_report("hydra", target_label, raw_output, plain_summary)
    except TypeError:
        try:
            save_report(
                tool_name="hydra",
                target=target_label,
                raw_output=raw_output,
                summary=plain_summary,
            )
        except Exception:
            pass


def _run_service_bruteforce(service: str, default_port: str) -> None:
    target = Prompt.ask(f"[cyan]Target IP / Host ({service.upper()})[/cyan]").strip()
    if not target:
        return
    port = Prompt.ask("[cyan]Port[/cyan]", default=default_port).strip()
    threads = Prompt.ask("[cyan]Jumlah Threads (-t)[/cyan]", default="4").strip()
    stop_on_first = Confirm.ask("[cyan]Berhenti otomatis saat password pertama ketemu (-f)?[/cyan]", default=True)

    cred_args = _prompt_credentials()
    if not cred_args:
        return

    cmd = ["hydra", *cred_args, "-s", port, "-t", threads, "-V"]
    if stop_on_first:
        cmd.append("-f")
    cmd.extend([target, service])

    _execute_hydra(cmd, f"{service}_{target}")


def _run_http_post_form() -> None:
    console.print(
        Panel(
            "[dim]Contoh isian:\n"
            "• Target Host   : 192.168.56.50 atau testphp.vulnweb.com\n"
            "• Login Path    : /login.php\n"
            "• Form Body     : username=^USER^&password=^PASS^&Login=Login\n"
            "• Failure Text  : Invalid username (teks error saat login gagal)[/dim]",
            title="[bold yellow]Panduan HTTP-POST-FORM[/bold yellow]",
            border_style="yellow",
        )
    )

    use_https = Confirm.ask("[cyan]Gunakan HTTPS (port 443)?[/cyan]", default=False)
    service = "https-post-form" if use_https else "http-post-form"
    default_port = "443" if use_https else "80"

    target = Prompt.ask("[cyan]Target Host / IP (tanpa http://)[/cyan]").strip()
    if not target:
        return
    port = Prompt.ask("[cyan]Port[/cyan]", default=default_port).strip()
    login_path = Prompt.ask("[cyan]Path Halaman Login[/cyan]", default="/login.php").strip()
    if not login_path.startswith("/"):
        login_path = "/" + login_path

    form_body = Prompt.ask(
        "[cyan]Form Body (gunakan ^USER^ dan ^PASS^)[/cyan]",
        default="username=^USER^&password=^PASS^",
    ).strip()
    fail_string = Prompt.ask(
        "[cyan]Failure String (teks saat login gagal)[/cyan]",
        default="Invalid",
    ).strip()

    threads = Prompt.ask("[cyan]Jumlah Threads (-t)[/cyan]", default="4").strip()
    stop_on_first = Confirm.ask("[cyan]Berhenti saat kredensial pertama ketemu (-f)?[/cyan]", default=True)

    cred_args = _prompt_credentials()
    if not cred_args:
        return

    form_spec = f"{login_path}:{form_body}:F={fail_string}"
    cmd = ["hydra", *cred_args, "-s", port, "-t", threads, "-V"]
    if stop_on_first:
        cmd.append("-f")
    cmd.extend([target, service, form_spec])

    _execute_hydra(cmd, f"webform_{target}")


def _run_custom_service() -> None:
    service = Prompt.ask(
        "[cyan]Nama Service Hydra (misal: mysql, telnet, smb, rdp, postgres)[/cyan]"
    ).strip().lower()
    if not service:
        return
    default_port = Prompt.ask("[cyan]Port Target[/cyan]").strip()
    if not default_port:
        return
    _run_service_bruteforce(service, default_port)


def run() -> None:
    """Entry point utama modul Online Brute-Force."""
    if not require_tool("hydra"):
        return

    while True:
        table = Table(
            title="[bold magenta]Online Brute-Force (THC-Hydra)[/bold magenta]",
            border_style="magenta",
            show_header=True,
            header_style="bold cyan",
        )
        table.add_column("No", style="bold yellow", width=4, justify="center")
        table.add_column("Target / Layanan", style="bold white")
        table.add_column("Keterangan", style="dim")

        table.add_row("1", "SSH Brute-Force", "Port default 22 (Remote Linux/Server)")
        table.add_row("2", "FTP Brute-Force", "Port default 21 (File Transfer Server)")
        table.add_row("3", "HTTP/HTTPS POST Form", "Login form website (otomatis susun sintaks)")
        table.add_row("4", "Custom Service", "MySQL, Telnet, SMB, RDP, PostgreSQL, dll.")
        table.add_row("0", "Kembali", "Kembali ke menu utama VortexAIO Pro")

        console.print()
        console.print(table)

        try:
            choice = Prompt.ask(
                "[bold cyan]Pilih mode[/bold cyan]",
                choices=["1", "2", "3", "4", "0"],
                default="0",
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]Kembali ke menu utama...[/yellow]")
            break

        if choice == "0":
            break
        elif choice == "1":
            _run_service_bruteforce("ssh", "22")
        elif choice == "2":
            _run_service_bruteforce("ftp", "21")
        elif choice == "3":
            _run_http_post_form()
        elif choice == "4":
            _run_custom_service()


# Alias agar kompatibel jika main.py memanggil menu() atau main()
menu = run
main = run
