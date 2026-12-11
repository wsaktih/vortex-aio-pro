from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from rich import box
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from utils.analyzer import analyze_and_render
from utils.config import SESSION, SessionConfig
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


def _check_scope(target: str) -> bool:
    """Scope Guard: tolak eksekusi jika target berada di luar daftar In-Scope aktif."""
    ok, reason = SESSION.is_in_scope(target)
    if not ok:
        console.print(
            Panel(
                f"[bold red]Target diblokir oleh Scope Guard![/bold red]\n{reason}\n\n"
                "[dim]Hanya uji target yang resmi diotorisasi (program bug bounty / scope tertulis).[/dim]",
                title="[bold red]SCOPE GUARD[/bold red]",
                border_style="red",
            )
        )
    return ok


def _session_with_overrides(extra_headers: Optional[Dict[str, str]] = None) -> SessionConfig:
    """
    Buat salinan ad-hoc (tidak disimpan ke disk) dari SessionConfig aktif dengan header
    tambahan (mis. Cookie/Bearer yang dimasukkan khusus untuk satu kali scan).
    """
    base = SESSION.to_dict()
    merged_headers = dict(base.get("custom_headers", {}))
    merged_headers.update(extra_headers or {})
    return SessionConfig(
        mode=base["mode"],
        rate_limit=base["rate_limit"],
        threads=base["threads"],
        delay=base["delay"],
        custom_headers=merged_headers,
        user_agent=base["user_agent"],
        proxy=base["proxy"],
        in_scope=base["in_scope"],
        out_of_scope=base["out_of_scope"],
    )


def _strip_flag(flags: List[str], flag: str) -> List[str]:
    """Hapus satu flag CLI beserta value-nya dari daftar flags (format: [..., flag, value, ...])."""
    result: List[str] = []
    skip_next = False
    for item in flags:
        if skip_next:
            skip_next = False
            continue
        if item == flag:
            skip_next = True
            continue
        result.append(item)
    return result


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

    if not _check_scope(target):
        _pause()
        return

    console.print("\n[bold white]Pilih Mode Scan Nuclei:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Standard Scan        (Semua tingkat kerentanan: Critical - Low)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Critical & High Only (Fokus celah berbahaya / cepat)")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] Exposures & Panels   (Cek file .env/.git, misconfig, & admin panel)")

    mode = Prompt.ask("[bold bright_cyan]Pilih mode[/bold bright_cyan]", choices=["1", "2", "3"], default="1")

    cmd = ["nuclei", "-u", target, "-nc", "-stats", "-si", "10"]
    if mode == "1":
        cmd.extend(["-severity", "critical,high,medium,low"])
    elif mode == "2":
        cmd.extend(["-severity", "critical,high"])
    elif mode == "3":
        cmd.extend(["-tags", "exposure,panel,misconfig,config,cve"])

    # Suntikkan SessionConfig aktif: Stealth/Paranoid rate-limit, Cookie/Bearer, Proxy, dsb.
    cmd.extend(SESSION.build_tool_flags("nuclei"))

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

    if not _check_scope(target):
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

    session_flags = SESSION.build_tool_flags("ffuf")

    cmd = ["ffuf", "-u", target, "-w", str(wl_path)]
    if "-t" not in session_flags:
        cmd.extend(["-t", "40"])
    if filter_codes:
        cmd.extend(["-fc", filter_codes])
    if ext_input:
        cmd.extend(["-e", ext_input])

    # Auto-calibration: filter otomatis respons soft-404 (halaman "not found" dengan status 200)
    cmd.append("-ac")

    # Suntikkan SessionConfig aktif (Cookie/Bearer/Header custom, Proxy, rate-limit stealth/paranoid)
    cmd.extend(session_flags)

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

    if not _check_scope(target):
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

    # Cookie yang diinput manual digabung ke salinan ad-hoc SessionConfig (tidak menimpa sesi global)
    extra_headers = {"Cookie": cookie} if cookie else {}
    effective_session = _session_with_overrides(extra_headers=extra_headers)
    session_flags = effective_session.build_tool_flags("sqlmap")
    if random_agent:
        # --user-agent dan --random-agent saling bertentangan di SQLMap, prioritaskan --random-agent
        session_flags = _strip_flag(session_flags, "--user-agent")
    cmd.extend(session_flags)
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


def run_dalfox() -> None:
    """Pemindaian XSS terarah (reflected/DOM/blind) menggunakan Dalfox, terintegrasi dengan SessionConfig."""
    if not require_tool("dalfox"):
        _pause()
        return

    console.print("\n[bold white]Pilih Sumber Target Dalfox:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Single URL        (dalfox url <target>)")
    console.print(
        "  [bold bright_cyan][2][/bold bright_cyan] File List URL .txt (dalfox file <path>, misal: candidates_xss.txt hasil Tahap 2)"
    )

    input_type = Prompt.ask("[bold bright_cyan]Pilih sumber target[/bold bright_cyan]", choices=["1", "2"], default="1")

    target = ""
    in_scope_urls: List[str] = []
    report_target = ""

    if input_type == "1":
        raw_url = Prompt.ask(
            "\n[bold bright_cyan]Masukkan URL target berparameter[/bold bright_cyan] "
            "(contoh: http://target.com/search?q=test)"
        )
        target = _normalize_url(raw_url)
        if not target:
            console.print("[bold red]URL target tidak boleh kosong.[/bold red]")
            _pause()
            return

        if not _check_scope(target):
            _pause()
            return
        report_target = target
    else:
        raw_path = Prompt.ask(
            "\n[bold bright_cyan]Masukkan path file daftar URL (.txt)[/bold bright_cyan] "
            "(contoh: reports/candidates_xss.txt)"
        ).strip()
        if not raw_path:
            console.print("[bold red]Path file tidak boleh kosong.[/bold red]")
            _pause()
            return

        url_file = Path(raw_path).expanduser()
        if not url_file.is_file():
            console.print(f"[bold red]File daftar URL tidak ditemukan: {url_file}[/bold red]")
            _pause()
            return

        raw_lines = url_file.read_text(encoding="utf-8", errors="replace").splitlines()
        seen_urls = set()
        blocked_count = 0
        for line in raw_lines:
            cleaned = line.strip()
            if not cleaned or cleaned.startswith("#"):
                continue
            normalized = _normalize_url(cleaned)
            if not normalized or normalized in seen_urls:
                continue
            seen_urls.add(normalized)
            allowed, _ = SESSION.is_in_scope(normalized)
            if allowed:
                in_scope_urls.append(normalized)
            else:
                blocked_count += 1

        if blocked_count > 0:
            console.print(
                f"[yellow][!] Scope Guard menyaring keluar {blocked_count} URL di luar scope aktif.[/yellow]"
            )

        if not in_scope_urls:
            console.print(
                Panel(
                    "[bold red]Tidak ada URL In-Scope yang tersisa dari file tersebut![/bold red]\n"
                    "[dim]Periksa isi file atau aturan Scope pada menu [S].[/dim]",
                    title="[bold red]SCOPE GUARD[/bold red]",
                    border_style="red",
                )
            )
            _pause()
            return

        console.print(
            f"[bold bright_green][+] {len(in_scope_urls)} URL In-Scope siap dipindai dengan Dalfox.[/bold bright_green]"
        )
        report_target = url_file.name

    console.print("\n[bold white]Pilih Mode Dalfox:[/bold white]")
    console.print("  [bold bright_cyan][1][/bold bright_cyan] Quick Scan       (parameter yang sudah ada di URL)")
    console.print("  [bold bright_cyan][2][/bold bright_cyan] Deep Mining Scan (--mining-dom --mining-dict, temukan parameter baru)")
    console.print("  [bold bright_cyan][3][/bold bright_cyan] Blind XSS        (kirim payload ke callback/webhook eksternal)")

    mode = Prompt.ask("[bold bright_cyan]Pilih mode[/bold bright_cyan]", choices=["1", "2", "3"], default="1")

    cookie = Prompt.ask(
        "[bold bright_cyan]Session Cookie[/bold bright_cyan] (opsional — Enter untuk skip)",
        default="",
    ).strip()

    blind_callback = ""
    if mode == "3":
        blind_callback = Prompt.ask(
            "[bold bright_cyan]URL callback Blind XSS[/bold bright_cyan] (contoh: https://xxxx.xss.ht)"
        ).strip()

    extra_headers = {"Cookie": cookie} if cookie else {}
    effective_session = _session_with_overrides(extra_headers=extra_headers)
    extra_flags: List[str] = []
    if mode == "2":
        extra_flags.extend(["--mining-dom", "--mining-dict"])
    elif mode == "3" and blind_callback:
        extra_flags.extend(["-b", blind_callback])
    extra_flags.extend(effective_session.build_tool_flags("dalfox"))

    temp_file_path: Optional[Path] = None
    try:
        if input_type == "1":
            cmd = ["dalfox", "url", target, *extra_flags]
        else:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                suffix=".txt",
                prefix="vortex_dalfox_",
                delete=False,
            ) as tmp:
                tmp.write("\n".join(in_scope_urls) + "\n")
                temp_file_path = Path(tmp.name)
            cmd = ["dalfox", "file", str(temp_file_path), *extra_flags]

        res = run_command(
            cmd,
            tool_name="dalfox",
            target=report_target,
            stream=True,
            auto_save=False,
        )
    finally:
        if temp_file_path is not None:
            temp_file_path.unlink(missing_ok=True)

    if res.stdout.strip():
        _, summary_text = analyze_and_render("dalfox", report_target, res.stdout)
        report_path = save_report("dalfox", report_target, res.stdout, summary_text)
        console.print(f"\n[bold bright_green][+] Laporan & Ringkasan tersimpan di:[/bold bright_green] {report_path}")
    else:
        console.print("[yellow][!] Tidak ada output dari Dalfox.[/yellow]")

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
        table.add_row("2", "FFUF Fuzzer", "Brute-force direktori, file tersembunyi, & parameter web super cepat (+ auto-calibration)")
        table.add_row("3", "SQLMap Auto", "Deteksi otomatis SQL Injection (GET/Forms/Cookie) & enumerasi DB")
        table.add_row("4", "Dalfox XSS", "Pemindaian XSS reflected/DOM/blind + mining parameter tersembunyi")
        table.add_row("0", "Kembali", "Kembali ke menu utama VortexAIO Pro")

        console.print(Panel(table, border_style="bright_magenta", padding=(0, 1)))

        choice = Prompt.ask(
            "[bold bright_cyan]Pilih sub-menu Web[/bold bright_cyan]",
            choices=["0", "1", "2", "3", "4"],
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
        elif choice == "4":
            run_dalfox()
