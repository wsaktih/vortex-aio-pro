"""
Modul Static Security Scanner untuk file .apk di VortexAIO Pro.
Menggunakan apktool + Python parser untuk mendeteksi misconfiguration manifest & hardcoded secrets.
"""

import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

from utils.analyzer import analyze_and_render
from utils.runner import require_tool, run_command, save_report

console = Console()

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

SECRET_PATTERNS = {
    "Google / Firebase API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "Firebase Database URL": re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com"),
    "AWS Access Key ID": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Private Key Block": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "Generic Bearer / Token": re.compile(r"(?i)(?:api_key|apikey|secret_key|access_token)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]"),
}


def _scan_manifest(manifest_path: Path) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    if not manifest_path.exists():
        return findings

    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except Exception as e:
        console.print(f"[yellow]Gagal parsing AndroidManifest.xml: {e}[/yellow]")
        return findings

    app = root.find("application")
    if app is not None:
        if app.attrib.get(f"{ANDROID_NS}debuggable") == "true":
            findings.append({
                "title": "Aplikasi Debuggable (android:debuggable=true)",
                "severity": "TINGGI",
                "explanation": "Aplikasi dapat di-attach debugger (seperti jdb/Frida) tanpa perlu akses root.",
                "impact": "Penyerang bisa mengintip memori, mem-bypass autentikasi, atau mengubah logika aplikasi secara live.",
            })
        if app.attrib.get(f"{ANDROID_NS}allowBackup") == "true":
            findings.append({
                "title": "Backup Data Diizinkan (android:allowBackup=true)",
                "severity": "SEDANG",
                "explanation": "Data lokal aplikasi dapat dicadangkan lewat adb backup.",
                "impact": "Token sesi atau database lokal bisa diekstrak dari perangkat yang terhubung USB.",
            })
        if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            findings.append({
                "title": "Traffic HTTP Tanpa Enkripsi (usesCleartextTraffic=true)",
                "severity": "SEDANG",
                "explanation": "Aplikasi mengizinkan komunikasi jaringan menggunakan HTTP biasa (tidak terenkripsi).",
                "impact": "Rentan terhadap penyadapan (MITM) di jaringan Wi-Fi publik.",
            })

        exported_count = 0
        for tag in ("activity", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                if comp.attrib.get(f"{ANDROID_NS}exported") == "true" and not comp.attrib.get(f"{ANDROID_NS}permission"):
                    exported_count += 1
        if exported_count > 0:
            findings.append({
                "title": f"{exported_count} Komponen Exported Tanpa Permission",
                "severity": "SEDANG",
                "explanation": "Ditemukan Activity/Service/Receiver/Provider dengan android:exported='true' tanpa proteksi permission.",
                "impact": "Aplikasi lain di HP bisa memicu komponen tersebut secara paksa untuk mencuri data atau melewati layar login.",
            })

    return findings


def _scan_secrets(decompiled_dir: Path) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    seen = set()
    target_exts = {".xml", ".json", ".properties", ".txt", ".js", ".smali"}

    for root_dir, _, files in os.walk(decompiled_dir):
        for fname in files:
            fpath = Path(root_dir) / fname
            if fpath.suffix.lower() not in target_exts:
                continue
            try:
                if fpath.stat().st_size > 2 * 1024 * 1024:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            for label, pattern in SECRET_PATTERNS.items():
                for match in pattern.findall(content):
                    val = match if isinstance(match, str) else match[0]
                    key = (label, val[:20])
                    if key in seen:
                        continue
                    seen.add(key)
                    rel_path = fpath.relative_to(decompiled_dir)
                    findings.append({
                        "title": f"Hardcoded Secret: {label}",
                        "severity": "TINGGI",
                        "explanation": f"Ditemukan pola {label} ({val[:24]}...) di file {rel_path}.",
                        "impact": "Kunci API atau kredensial yang tertanam di APK bisa disalahgunakan pihak luar.",
                    })
                    if len(findings) >= 15:
                        return findings
    return findings


def run() -> None:
    """Entry point utama modul APK Static Security Scanner."""
    if not require_tool("apktool"):
        return

    console.print(
        Panel(
            "[dim]Masukkan path lengkap file .apk yang ingin diaudit secara statis.\n"
            "Contoh: ~/Downloads/target.apk[/dim]",
            title="[bold magenta]APK Static Security Scanner[/bold magenta]",
            border_style="magenta",
        )
    )

    apk_input = Prompt.ask("[cyan]Path file .apk[/cyan]").strip()
    if not apk_input:
        return

    apk_path = Path(os.path.expanduser(apk_input)).resolve()
    if not apk_path.is_file():
        console.print(f"[red]File tidak ditemukan: {apk_path}[/red]")
        return

    tmp_dir = Path(tempfile.mkdtemp(prefix="vortex_apk_"))
    out_dir = tmp_dir / "decoded"

    try:
        console.print(f"[cyan]Membongkar {apk_path.name} dengan apktool...[/cyan]")
        run_command(
            cmd=["apktool", "d", "-f", str(apk_path), "-o", str(out_dir)],
            tool_name="apktool",
            target=apk_path.name,
            stream=False,
            auto_save=False,
            spinner_text=f"Decompiling {apk_path.name}...",
        )

        if not out_dir.exists():
            console.print("[red]Gagal membongkar APK. Pastikan file APK valid.[/red]")
            return

        console.print("[cyan]Memindai AndroidManifest.xml dan hardcoded secrets...[/cyan]")
        manifest_findings = _scan_manifest(out_dir / "AndroidManifest.xml")
        secret_findings = _scan_secrets(out_dir)
        all_findings = manifest_findings + secret_findings

        raw_lines = [f"APK Target: {apk_path.name}", f"Total Temuan: {len(all_findings)}", ""]
        for f in all_findings:
            raw_lines.append(f"[{f['severity']}] {f['title']} - {f['explanation']}")
        raw_output = "\n".join(raw_lines)

        _, plain_summary = analyze_and_render(
            tool_name="apk",
            target=apk_path.name,
            raw_output=raw_output,
            structured_findings=all_findings,
        )

        try:
            save_report("apk_scan", apk_path.name, raw_output, plain_summary)
        except Exception:
            pass
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


menu = run
main = run
