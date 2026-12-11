from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent
SESSION_FILE = BASE_DIR / ".vortex_session.json"

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

MODE_PRESETS: Dict[str, Dict[str, Any]] = {
    "normal": {"rate_limit": None, "threads": 25, "delay": 0.0},
    "stealth": {"rate_limit": 10, "threads": 5, "delay": 0.5},
    "paranoid": {"rate_limit": 2, "threads": 1, "delay": 2.0},
}


def extract_hostname(target: str) -> str:
    """Ekstrak hostname lowercase dari URL atau domain mentah."""
    raw = (target or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        return host
    except ValueError:
        return ""


def normalize_scope_pattern(pattern: str) -> str:
    """Normalisasi pola domain/wildcard scope (pertahankan prefix '*.' bila ada)."""
    cleaned = (pattern or "").strip()
    if not cleaned:
        return ""
    cleaned = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", cleaned)
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
    if "@" in cleaned:
        cleaned = cleaned.rsplit("@", 1)[-1]
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1:
        host_part, port_part = cleaned.split(":", 1)
        if port_part.isdigit() or port_part == "*":
            cleaned = host_part
    return cleaned.strip().lower().rstrip(".")


def _dedupe_patterns(items: List[str]) -> List[str]:
    """Normalisasi dan deduplikasi daftar pola scope dengan menjaga urutan."""
    seen = set()
    result: List[str] = []
    for item in items:
        norm = normalize_scope_pattern(str(item))
        if norm and norm not in seen:
            seen.add(norm)
            result.append(norm)
    return result


@dataclass
class SessionConfig:
    """Pengelola profil sesi global, rate-limit, autentikasi, proxy, dan filter scope."""

    mode: str = "normal"
    rate_limit: Optional[int] = None
    threads: int = 25
    delay: float = 0.0
    custom_headers: Dict[str, str] = field(default_factory=dict)
    user_agent: str = DEFAULT_USER_AGENT
    proxy: str = ""
    in_scope: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    _config_path: Path = field(default=SESSION_FILE, repr=False, compare=False)

    def __post_init__(self) -> None:
        normalized_mode = (self.mode or "normal").strip().lower()
        if normalized_mode not in MODE_PRESETS:
            normalized_mode = "normal"
        self.mode = normalized_mode

        if (self.rate_limit, self.threads, self.delay) == (None, 25, 0.0) and self.mode != "normal":
            preset = MODE_PRESETS[self.mode]
            self.rate_limit = preset["rate_limit"]
            self.threads = preset["threads"]
            self.delay = preset["delay"]

        self.proxy = (self.proxy or "").strip()
        self.user_agent = (self.user_agent or DEFAULT_USER_AGENT).strip()
        self.custom_headers = {
            str(k).strip(): str(v).strip()
            for k, v in (self.custom_headers or {}).items()
            if str(k).strip()
        }
        self.in_scope = _dedupe_patterns(list(self.in_scope or []))
        self.out_of_scope = _dedupe_patterns(list(self.out_of_scope or []))

    def set_mode(self, mode: str, save: bool = True) -> None:
        """Terapkan preset mode kecepatan/compliance ('normal', 'stealth', 'paranoid')."""
        m = (mode or "").strip().lower()
        if m not in MODE_PRESETS:
            raise ValueError(f"Mode tidak dikenal: '{mode}'. Pilih normal, stealth, atau paranoid.")
        preset = MODE_PRESETS[m]
        self.mode = m
        self.rate_limit = preset["rate_limit"]
        self.threads = int(preset["threads"])
        self.delay = float(preset["delay"])
        if save:
            self.save()

    def to_dict(self) -> Dict[str, Any]:
        """Konversi konfigurasi sesi menjadi dictionary serializable."""
        return {
            "mode": self.mode,
            "rate_limit": self.rate_limit,
            "threads": self.threads,
            "delay": self.delay,
            "custom_headers": dict(self.custom_headers),
            "user_agent": self.user_agent,
            "proxy": self.proxy,
            "in_scope": list(self.in_scope),
            "out_of_scope": list(self.out_of_scope),
        }

    def save(self, path: Optional[Path] = None) -> Path:
        """Simpan konfigurasi sesi secara persisten ke file JSON lokal."""
        target_path = Path(path) if path is not None else self._config_path
        target_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
        target_path.write_text(payload + "\n", encoding="utf-8")
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass
        return target_path

    @classmethod
    def load(cls, path: Optional[Path] = None) -> SessionConfig:
        """Muat konfigurasi sesi dari file JSON; kembalikan default jika belum ada/rusak."""
        target_path = Path(path) if path is not None else SESSION_FILE
        if not target_path.is_file():
            return cls(_config_path=target_path)

        try:
            raw = json.loads(target_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return cls(_config_path=target_path)

        if not isinstance(raw, dict):
            return cls(_config_path=target_path)

        mode_val = str(raw.get("mode", "normal")).strip().lower()
        if mode_val not in MODE_PRESETS:
            mode_val = "normal"
        preset = MODE_PRESETS[mode_val]

        rate_raw = raw.get("rate_limit", preset["rate_limit"])
        rate_limit = int(rate_raw) if isinstance(rate_raw, (int, float)) and not isinstance(rate_raw, bool) else None

        threads_raw = raw.get("threads", preset["threads"])
        threads = int(threads_raw) if isinstance(threads_raw, (int, float)) and not isinstance(threads_raw, bool) else int(preset["threads"])

        delay_raw = raw.get("delay", preset["delay"])
        delay = float(delay_raw) if isinstance(delay_raw, (int, float)) and not isinstance(delay_raw, bool) else float(preset["delay"])

        headers_raw = raw.get("custom_headers", {})
        custom_headers = (
            {str(k): str(v) for k, v in headers_raw.items() if str(k).strip()}
            if isinstance(headers_raw, dict)
            else {}
        )

        ua_raw = raw.get("user_agent", DEFAULT_USER_AGENT)
        user_agent = str(ua_raw).strip() if isinstance(ua_raw, str) and ua_raw.strip() else DEFAULT_USER_AGENT

        proxy_raw = raw.get("proxy", "")
        proxy = str(proxy_raw).strip() if isinstance(proxy_raw, str) else ""

        in_scope_raw = raw.get("in_scope", [])
        in_scope = [str(x) for x in in_scope_raw] if isinstance(in_scope_raw, list) else []

        out_scope_raw = raw.get("out_of_scope", [])
        out_of_scope = [str(x) for x in out_scope_raw] if isinstance(out_scope_raw, list) else []

        return cls(
            mode=mode_val,
            rate_limit=rate_limit,
            threads=max(1, threads),
            delay=max(0.0, delay),
            custom_headers=custom_headers,
            user_agent=user_agent,
            proxy=proxy,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            _config_path=target_path,
        )

    def reload(self) -> SessionConfig:
        """Muat ulang konfigurasi dari disk dan perbarui instance ini secara in-place."""
        fresh = self.load(self._config_path)
        self.mode = fresh.mode
        self.rate_limit = fresh.rate_limit
        self.threads = fresh.threads
        self.delay = fresh.delay
        self.custom_headers = fresh.custom_headers
        self.user_agent = fresh.user_agent
        self.proxy = fresh.proxy
        self.in_scope = fresh.in_scope
        self.out_of_scope = fresh.out_of_scope
        return self

    def reset(self, save: bool = True) -> None:
        """Reset seluruh konfigurasi sesi ke nilai default bawaan."""
        self.mode = "normal"
        self.rate_limit = None
        self.threads = 25
        self.delay = 0.0
        self.custom_headers = {}
        self.user_agent = DEFAULT_USER_AGENT
        self.proxy = ""
        self.in_scope = []
        self.out_of_scope = []
        if save:
            self.save()

    def summary(self) -> str:
        """Kembalikan ringkasan singkat status konfigurasi sesi dalam satu baris."""
        rl_text = str(self.rate_limit) if self.rate_limit is not None else "∞"
        proxy_text = self.proxy or "OFF"
        return (
            f"Mode: {self.mode.upper()} (RL:{rl_text}, T:{self.threads}, D:{self.delay}s) | "
            f"Headers: {len(self.custom_headers)} | "
            f"Proxy: {proxy_text} | "
            f"Scope: In({len(self.in_scope)})/Out({len(self.out_of_scope)})"
        )

    def is_in_scope(self, target: str) -> Tuple[bool, str]:
        """
        Validasi apakah target URL/domain berada di dalam scope yang diizinkan.
        Urutan evaluasi: out_of_scope terlebih dahulu, lalu in_scope.
        """
        host = extract_hostname(target)
        if not host:
            return False, "Target tidak memiliki hostname yang valid"

        for pat in self.out_of_scope:
            if fnmatch.fnmatchcase(host, pat):
                return False, f"Target '{host}' cocok dengan aturan Out-of-Scope '{pat}'"

        if not self.in_scope:
            return True, "No scope restriction set"

        for pat in self.in_scope:
            if fnmatch.fnmatchcase(host, pat):
                return True, f"Target '{host}' diizinkan oleh aturan In-Scope '{pat}'"

        return False, f"Target '{host}' berada di luar daftar In-Scope aktif"

    def _effective_headers(self) -> Dict[str, str]:
        """Gabungkan User-Agent default/aktif dengan custom headers tanpa duplikasi User-Agent."""
        headers: Dict[str, str] = {}
        has_custom_ua = any(k.lower() == "user-agent" for k in self.custom_headers)
        if not has_custom_ua and self.user_agent:
            headers["User-Agent"] = self.user_agent
        for key, value in self.custom_headers.items():
            headers[key] = value
        return headers

    def build_tool_flags(self, tool_name: str) -> List[str]:
        """Bangun daftar argumen CLI spesifik sesuai profil aktif untuk masing-masing tool."""
        tool = (tool_name or "").strip().lower()
        if tool == "httpx-toolkit":
            tool = "httpx"

        headers = self._effective_headers()
        flags: List[str] = []

        if tool == "httpx":
            for k, v in headers.items():
                flags.extend(["-H", f"{k}: {v}"])
            if self.proxy:
                flags.extend(["-http-proxy", self.proxy])
            if self.rate_limit is not None:
                flags.extend(["-rl", str(self.rate_limit)])
            flags.extend(["-t", str(self.threads)])
            return flags

        if tool == "nuclei":
            for k, v in headers.items():
                flags.extend(["-H", f"{k}: {v}"])
            if self.proxy:
                flags.extend(["-proxy", self.proxy])
            if self.rate_limit is not None:
                flags.extend(["-rl", str(self.rate_limit)])
            flags.extend(["-c", str(self.threads)])
            return flags

        if tool == "ffuf":
            for k, v in headers.items():
                flags.extend(["-H", f"{k}: {v}"])
            if self.proxy:
                flags.extend(["-x", self.proxy])
            if self.rate_limit is not None:
                flags.extend(["-rate", str(self.rate_limit)])
            flags.extend(["-t", str(self.threads)])
            if self.delay and self.delay > 0:
                flags.extend(["-p", str(self.delay)])
            return flags

        if tool == "katana":
            for k, v in headers.items():
                flags.extend(["-H", f"{k}: {v}"])
            if self.proxy:
                flags.extend(["-proxy", self.proxy])
            if self.rate_limit is not None:
                flags.extend(["-rl", str(self.rate_limit)])
            flags.extend(["-c", str(self.threads)])
            int_delay = int(self.delay) if self.delay else 0
            if int_delay > 0:
                flags.extend(["-delay", str(int_delay)])
            return flags

        if tool == "sqlmap":
            ua = ""
            cookie = ""
            extra_headers: Dict[str, str] = {}
            for k, v in headers.items():
                lk = k.lower()
                if lk == "user-agent":
                    ua = v
                elif lk == "cookie":
                    cookie = v
                else:
                    extra_headers[k] = v

            if ua:
                flags.extend(["--user-agent", ua])
            if cookie:
                flags.extend(["--cookie", cookie])
            if extra_headers:
                joined = "\\n".join(f"{k}: {v}" for k, v in extra_headers.items())
                flags.extend(["--headers", joined])
            if self.proxy:
                flags.extend(["--proxy", self.proxy])
            sqlmap_threads = max(1, min(int(self.threads), 10))
            flags.extend(["--threads", str(sqlmap_threads)])
            if self.delay and self.delay > 0:
                flags.extend(["--delay", str(self.delay)])
            return flags

        if tool == "dalfox":
            ua = ""
            cookie = ""
            extra_headers = {}
            for k, v in headers.items():
                lk = k.lower()
                if lk == "user-agent":
                    ua = v
                elif lk == "cookie":
                    cookie = v
                else:
                    extra_headers[k] = v

            if ua:
                flags.extend(["--user-agent", ua])
            if cookie:
                flags.extend(["-C", cookie])
            for k, v in extra_headers.items():
                flags.extend(["-H", f"{k}: {v}"])
            if self.proxy:
                flags.extend(["--proxy", self.proxy])
            flags.extend(["-w", str(self.threads)])
            if self.delay and self.delay > 0:
                flags.extend(["--delay", str(int(round(self.delay * 1000)))])
            return flags

        if tool == "gau":
            if self.proxy:
                flags.extend(["--proxy", self.proxy])
            gau_threads = max(1, min(int(self.threads), 10))
            flags.extend(["--threads", str(gau_threads)])
            return flags

        if tool == "arjun":
            if headers:
                joined = "\\n".join(f"{k}: {v}" for k, v in headers.items())
                flags.extend(["--headers", joined])
            arjun_threads = max(1, min(int(self.threads), 10))
            flags.extend(["-t", str(arjun_threads)])
            if self.delay and self.delay > 0:
                flags.extend(["-d", str(self.delay)])
            if self.rate_limit is not None:
                flags.extend(["--rate-limit", str(self.rate_limit)])
            return flags

        return flags

    def get_http_kwargs(self, timeout: int = 10) -> Dict[str, Any]:
        """Kembalikan kwargs siap pakai untuk modul Python native (requests / urllib)."""
        headers = self._effective_headers()
        proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else {}
        return {
            "headers": headers,
            "proxies": proxies,
            "timeout": timeout,
        }


SESSION: SessionConfig = SessionConfig.load()


def get_session() -> SessionConfig:
    """Kembalikan singleton SessionConfig yang aktif."""
    return SESSION


__all__ = [
    "BASE_DIR",
    "DEFAULT_USER_AGENT",
    "MODE_PRESETS",
    "SESSION",
    "SESSION_FILE",
    "SessionConfig",
    "extract_hostname",
    "get_session",
    "normalize_scope_pattern",
]
