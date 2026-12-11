from __future__ import annotations

import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

# Console global agar gaya UI neon konsisten di seluruh modul
console = Console()

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# Direktori tambahan yang sering menampung binary Go / Python di Kali & Termux
EXTRA_BIN_DIRS = [
    Path.home() / "go" / "bin",
    Path.home() / ".local" / "bin",
    Path(sys.executable).parent,
    Path(sys.executable).resolve().parent,
    BASE_DIR / ".venv" / "bin",
    Path("/usr/local/bin"),
    Path("/usr/sbin"),
    Path("/sbin"),
]
if os.environ.get("PREFIX"):
    EXTRA_BIN_DIRS.insert(2, Path(os.environ["PREFIX"]) / "bin")

# Daftar tool resmi VortexAIO Pro + perintah instalasi pintar per OS
TOOL_INSTALL_HINTS: Dict[str, Dict[str, str]] = {
    "subfinder": {
        "kali": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "termux": "pkg install golang -y && go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "desc": "Subdomain enumeration cepat",
    },
    "httpx": {
        "kali": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "termux": "pkg install golang -y && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "desc": "Cek live host, status code, & tech stack",
    },
    "nmap": {
        "kali": "sudo apt update && sudo apt install -y nmap",
        "termux": "pkg install -y nmap",
        "desc": "Port, service, & vulnerability scanner",
    },
    "nuclei": {
        "kali": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "termux": "pkg install golang -y && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "desc": "Template-based vulnerability scanner modern",
    },
    "ffuf": {
        "kali": "sudo apt install -y ffuf  # atau: go install github.com/ffuf/ffuf/v2@latest",
        "termux": "pkg install golang -y && go install github.com/ffuf/ffuf/v2@latest",
        "desc": "Web directory & parameter fuzzer super cepat",
    },
    "sqlmap": {
        "kali": "sudo apt install -y sqlmap",
        "termux": "pip install sqlmap  # atau git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git",
        "desc": "Otomasi deteksi & eksploitasi SQL Injection",
    },
    "hydra": {
        "kali": "sudo apt install -y hydra",
        "termux": "pkg install -y hydra",
        "desc": "Online brute-force login (SSH, FTP, HTTP-POST-FORM)",
    },
    "apktool": {
        "kali": "sudo apt install -y apktool",
        "termux": "pkg install -y openjdk-17 && curl -sL https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -o $PREFIX/bin/apktool && chmod +x $PREFIX/bin/apktool",
        "desc": "Decompiler APK untuk static analysis Android",
    },
    "sherlock": {
        "kali": "sudo apt install -y sherlock  # atau: pip install sherlock-project",
        "termux": "pip install sherlock-project",
        "desc": "OSINT pelacakan username lintas platform",
    },
    "exiftool": {
        "kali": "sudo apt install -y libimage-exiftool-perl",
        "termux": "pkg install -y exiftool",
        "desc": "Ekstraksi metadata & GPS file gambar/dokumen",
    },
    "whois": {
        "kali": "sudo apt install -y whois",
        "termux": "pkg install -y whois",
        "desc": "Lookup informasi registrasi domain & IP",
    },
    "dig": {
        "kali": "sudo apt install -y dnsutils",
        "termux": "pkg install -y dnsutils",
        "desc": "DNS record lookup (A, MX, TXT, SPF, DMARC)",
    },
    "katana": {
        "kali": "CGO_ENABLED=1 go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "termux": "pkg install -y golang clang && CGO_ENABLED=1 go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "desc": "Next-gen web crawler & JS endpoint discovery",
    },
    "gau": {
        "kali": "go install github.com/lc/gau/v2/cmd/gau@latest",
        "termux": "pkg install -y golang && go install github.com/lc/gau/v2/cmd/gau@latest",
        "desc": "Pengumpul arsip URL historis (Wayback, CommonCrawl, OTX)",
    },
    "dalfox": {
        "kali": "go install github.com/hahwul/dalfox/v2@latest",
        "termux": "pkg install -y golang && go install github.com/hahwul/dalfox/v2@latest",
        "desc": "Pemindai parameter & analisis celah XSS terotomasi",
    },
    "arjun": {
        "kali": "sudo apt install -y arjun  # atau: pipx install arjun",
        "termux": "pip install arjun",
        "desc": "Penemuan parameter HTTP tersembunyi (GET/POST/JSON)",
    },
    "wafw00f": {
        "kali": "sudo apt install -y wafw00f  # atau: pipx install wafw00f",
        "termux": "pip install wafw00f",
        "desc": "Fingerprinting aktif produk Web Application Firewall",
    },
}


@dataclass
class EnvInfo:
    os_name: str          # "termux", "kali", "linux", "other"
    display_name: str     # Label rapi untuk dashboard
    is_termux: bool
    is_root: bool
    default_wordlist_dir: Path


@dataclass
class CommandResult:
    success: bool
    returncode: int
    stdout: str
    interrupted: bool
    duration: float
    report_path: Optional[Path] = None


def detect_environment() -> EnvInfo:
    """Deteksi otomatis apakah script berjalan di Termux Android atau Kali/Linux."""
    prefix = os.environ.get("PREFIX", "")
    is_termux = bool(
        os.environ.get("TERMUX_VERSION")
        or "com.termux" in prefix
        or Path("/data/data/com.termux").exists()
    )

    is_root = False
    if hasattr(os, "geteuid"):
        is_root = os.geteuid() == 0

    if is_termux:
        wordlist_dir = Path.home() / "wordlists"
        return EnvInfo(
            os_name="termux",
            display_name="Android Termux (Non-Root)" if not is_root else "Android Termux (Root)",
            is_termux=True,
            is_root=is_root,
            default_wordlist_dir=wordlist_dir,
        )

    sys_name = platform.system().lower()
    if sys_name == "linux":
        os_release = ""
        release_file = Path("/etc/os-release")
        if release_file.exists():
            os_release = release_file.read_text(errors="ignore").lower()
        if "kali" in os_release:
            return EnvInfo(
                os_name="kali",
                display_name="Kali Linux (Root)" if is_root else "Kali Linux (User)",
                is_termux=False,
                is_root=is_root,
                default_wordlist_dir=Path("/usr/share/wordlists"),
            )
        return EnvInfo(
            os_name="linux",
            display_name="Linux Desktop (Root)" if is_root else "Linux Desktop (User)",
            is_termux=False,
            is_root=is_root,
            default_wordlist_dir=Path("/usr/share/wordlists"),
        )

    return EnvInfo(
        os_name="other",
        display_name=platform.system(),
        is_termux=False,
        is_root=is_root,
        default_wordlist_dir=Path.home() / "wordlists",
    )


ENV = detect_environment()


def find_wordlist(candidates: List[str]) -> Optional[str]:
    """Cari wordlist yang tersedia secara otomatis lintas-platform."""
    for path_str in candidates:
        p = Path(path_str).expanduser()
        if p.is_file():
            return str(p)
    return None


def get_default_dir_wordlist() -> Optional[str]:
    """Wordlist default untuk FFUF directory fuzzing."""
    return find_wordlist([
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
        "~/wordlists/common.txt",
        str(BASE_DIR / "wordlists" / "common.txt"),
    ])


def get_default_password_wordlist() -> Optional[str]:
    """Wordlist default untuk Hydra brute-force."""
    return find_wordlist([
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
        "/usr/share/wordlists/fasttrack.txt",
        "~/wordlists/rockyou.txt",
        "~/wordlists/passwords.txt",
        str(BASE_DIR / "wordlists" / "passwords.txt"),
    ])


def get_tool_binary(tool_name: str) -> Optional[str]:
    """Cari lokasi binary tool di PATH maupun folder Go/Python lokal."""
    # Penanganan khusus bentrok Kali Linux: /usr/bin/httpx adalah Python httpx,
    # sedangkan ProjectDiscovery httpx bernama 'httpx-toolkit' atau berada di ~/go/bin/httpx
    if tool_name == "httpx":
        go_httpx = Path.home() / "go" / "bin" / "httpx"
        if go_httpx.is_file() and os.access(go_httpx, os.X_OK):
            return str(go_httpx)

        toolkit = shutil.which("httpx-toolkit")
        if toolkit:
            return toolkit

        # Cek apakah binary 'httpx' di PATH benar-benar ProjectDiscovery (bukan Python CLI)
        found_httpx = shutil.which("httpx")
        if found_httpx:
            try:
                head = Path(found_httpx).read_bytes()[:64]
                if not head.startswith(b"#!") or b"python" not in head.lower():
                    return found_httpx
            except OSError:
                pass
        return None

    # Prioritaskan EXTRA_BIN_DIRS (~/go/bin) lalu PATH sistem
    for directory in EXTRA_BIN_DIRS:
        candidate = directory / tool_name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    return shutil.which(tool_name)


def check_tool(tool_name: str) -> bool:
    """Cek cepat apakah binary tool tersedia."""
    return get_tool_binary(tool_name) is not None


def get_all_tools_status() -> Dict[str, bool]:
    """Kembalikan status ketersediaan semua tool untuk dashboard main.py."""
    return {tool: check_tool(tool) for tool in TOOL_INSTALL_HINTS}


def require_tool(tool_name: str) -> bool:
    """
    Validasi tool sebelum dijalankan.
    Jika belum terinstal, tampilkan panel saran instalasi sesuai OS (Kali/Termux).
    """
    if check_tool(tool_name):
        return True

    hint_entry = TOOL_INSTALL_HINTS.get(tool_name, {})
    os_key = "termux" if ENV.is_termux else "kali"
    install_cmd = hint_entry.get(os_key, f"Instal tool '{tool_name}' terlebih dahulu.")

    body = Text()
    body.append(f"Binary '{tool_name}' tidak ditemukan di sistem ({ENV.display_name}).\n\n", style="bold red")
    body.append("Jalankan perintah berikut untuk menginstal:\n", style="white")
    body.append(f"  {install_cmd}\n", style="bold bright_cyan")
    if "go install" in install_cmd:
        body.append(
            "\nPastikan ~/go/bin masuk PATH: export PATH=$PATH:$HOME/go/bin",
            style="dim yellow",
        )

    console.print(
        Panel(
            body,
            title=f"[bold red]DEPENDENCY MISSING: {tool_name.upper()}[/bold red]",
            border_style="red",
        )
    )
    return False


def sanitize_filename(value: str) -> str:
    """Bersihkan string target agar aman dipakai sebagai nama file laporan."""
    cleaned = re.sub(r"^https?://", "", value.strip())
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", cleaned)
    return cleaned.strip("_")[:60] or "target"


def save_report(
    tool_name: str,
    target: str,
    raw_output: str,
    summary_text: str = "",
) -> Path:
    """
    Simpan hasil scan mentah dan ringkasan bahasa manusia ke:
    reports/<nama_tool>_<target>_<timestamp>.txt
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_tool = sanitize_filename(tool_name.lower())
    safe_target = sanitize_filename(target)
    report_path = REPORTS_DIR / f"{safe_tool}_{safe_target}_{timestamp}.txt"

    sections = [
        "=" * 72,
        f"VORTEXAIO PRO - LAPORAN SCAN ({tool_name.upper()})",
        f"Target      : {target}",
        f"Waktu       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Lingkungan  : {ENV.display_name}",
        "=" * 72,
    ]

    if summary_text.strip():
        sections.extend([
            "",
            "[ RINGKASAN KERENTANAN (BAHASA MANUSIA) ]",
            "-" * 72,
            summary_text.strip(),
            "",
        ])

    sections.extend([
        "[ OUTPUT MENTAH (RAW LOG) ]",
        "-" * 72,
        raw_output.strip() if raw_output.strip() else "(Tidak ada output)",
        "",
    ])

    report_path.write_text("\n".join(sections), encoding="utf-8", errors="replace")
    return report_path


def _terminate_process(proc: subprocess.Popen) -> None:
    """Hentikan subprocess dan seluruh child process-nya dengan bersih."""
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except Exception:
            pass


def run_command(
    cmd: List[str],
    tool_name: str,
    target: str,
    stream: bool = True,
    auto_save: bool = False,
    spinner_text: Optional[str] = None,
    timeout: Optional[int] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> CommandResult:
    """
    Eksekutor utama lintas-platform dengan penanganan Ctrl+C bersih.
    - Otomatis resolve binary dari EXTRA_BIN_DIRS jika perlu.
    - stream=True: tampilkan output live (cocok untuk nmap, sqlmap, hydra, ffuf).
    - stream=False: tampilkan neon spinner Rich (cocok untuk subfinder, whois, dig).
    """
    if not cmd:
        return CommandResult(False, 1, "Command kosong.", False, 0.0)

    resolved_cmd = list(cmd)
    binary_path = get_tool_binary(resolved_cmd[0])
    if binary_path:
        resolved_cmd[0] = binary_path

    # Pastikan subprocess juga tahu PATH ekstra (~/go/bin, ~/.local/bin)
    proc_env = os.environ.copy()
    extra_paths = os.pathsep.join(str(p) for p in EXTRA_BIN_DIRS if p.exists())
    if extra_paths:
        proc_env["PATH"] = f"{extra_paths}{os.pathsep}{proc_env.get('PATH', '')}"
    if extra_env:
        proc_env.update(extra_env)

    cmd_preview = " ".join(resolved_cmd)
    console.print(
        Panel(
            f"[bold bright_cyan]$ {cmd_preview}[/bold bright_cyan]",
            title=f"[bold magenta]EXECUTING: {tool_name.upper()}[/bold magenta]",
            border_style="cyan",
            padding=(0, 1),
        )
    )

    output_lines: List[str] = []
    interrupted = False
    returncode = -1
    start_time = time.monotonic()

    popen_kwargs = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "bufsize": 1,
        "errors": "replace",
        "env": proc_env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    proc: Optional[subprocess.Popen] = None
    try:
        proc = subprocess.Popen(resolved_cmd, **popen_kwargs)

        if stream:
            assert proc.stdout is not None
            for line in proc.stdout:
                output_lines.append(line)
                console.print(line.rstrip("\r\n"), markup=False, highlight=False)
                if timeout and (time.monotonic() - start_time) > timeout:
                    _terminate_process(proc)
                    output_lines.append(f"\n[!] Timeout tercapai ({timeout}s), proses dihentikan.\n")
                    break
            proc.wait()
            returncode = proc.returncode
        else:
            status_msg = spinner_text or f"[bold bright_cyan]Menjalankan {tool_name} pada {target}... (Tekan Ctrl+C untuk batal)[/bold bright_cyan]"
            with console.status(status_msg, spinner="dots12", spinner_style="bright_magenta"):
                stdout_data, _ = proc.communicate(timeout=timeout)
                if stdout_data:
                    output_lines.append(stdout_data)
                returncode = proc.returncode

    except subprocess.TimeoutExpired:
        if proc:
            _terminate_process(proc)
        output_lines.append(f"\n[!] Timeout tercapai ({timeout}s), proses dihentikan.\n")
        console.print(f"[bold yellow][!] Proses {tool_name} melebihi batas waktu ({timeout}s).[/bold yellow]")
    except KeyboardInterrupt:
        interrupted = True
        if proc:
            _terminate_process(proc)
        console.print(
            f"\n[bold yellow][!] Scan {tool_name} dihentikan oleh pengguna (Ctrl+C). Kembali dengan aman...[/bold yellow]"
        )
    except FileNotFoundError:
        console.print(f"[bold red][!] Executable '{resolved_cmd[0]}' tidak ditemukan.[/bold red]")
        return CommandResult(False, 127, "", False, time.monotonic() - start_time)
    except Exception as exc:
        if proc:
            _terminate_process(proc)
        console.print(f"[bold red][!] Error eksekusi {tool_name}: {exc}[/bold red]")
        return CommandResult(False, 1, str(exc), False, time.monotonic() - start_time)

    duration = time.monotonic() - start_time
    raw_output = "".join(output_lines)

    report_path: Optional[Path] = None
    if auto_save:
        report_path = save_report(tool_name, target, raw_output)
        console.print(f"[dim bright_green][+] Log tersimpan: {report_path}[/dim bright_green]")

    return CommandResult(
        success=(returncode == 0 and not interrupted),
        returncode=returncode,
        stdout=raw_output,
        interrupted=interrupted,
        duration=duration,
        report_path=report_path,
    )


__all__ = [
    "BASE_DIR",
    "CommandResult",
    "ENV",
    "EXTRA_BIN_DIRS",
    "EnvInfo",
    "REPORTS_DIR",
    "TOOL_INSTALL_HINTS",
    "check_tool",
    "console",
    "detect_environment",
    "find_wordlist",
    "get_all_tools_status",
    "get_default_dir_wordlist",
    "get_default_password_wordlist",
    "get_tool_binary",
    "require_tool",
    "run_command",
    "sanitize_filename",
    "save_report",
]