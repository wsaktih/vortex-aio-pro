from __future__ import annotations

import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from utils.config import SESSION, SessionConfig
from utils.runner import console

try:
    import requests  # type: ignore

    HAS_REQUESTS = True
except ImportError:
    requests = None  # type: ignore
    HAS_REQUESTS = False

F5_TS_COOKIE_RE = re.compile(r"^ts[0-9a-f]{6,}$", re.IGNORECASE)
FOLDED_SET_COOKIE_SPLIT_RE = re.compile(r",\s*(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)")


@dataclass
class WafDetectionResult:
    """Hasil terstruktur dari deteksi WAF/CDN pasif-ringan."""

    target_url: str
    reachable: bool
    status_code: Optional[int]
    detected: bool
    waf_name: str
    providers: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    recommended_mode: str = "normal"
    reason: str = ""
    engine: str = "urllib"
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_url": self.target_url,
            "reachable": self.reachable,
            "status_code": self.status_code,
            "detected": self.detected,
            "waf_name": self.waf_name,
            "providers": list(self.providers),
            "evidence": list(self.evidence),
            "recommended_mode": self.recommended_mode,
            "reason": self.reason,
            "engine": self.engine,
            "error": self.error,
        }


def _extract_cookie_names_from_headers(raw_headers: Iterable[str]) -> List[str]:
    """Ekstrak nama cookie lowercase dari satu atau lebih header Set-Cookie."""
    names: List[str] = []
    seen = set()
    for raw in raw_headers:
        if not raw:
            continue
        parts = FOLDED_SET_COOKIE_SPLIT_RE.split(raw)
        for item in parts:
            first_segment = item.split(";", 1)[0].strip()
            if "=" in first_segment:
                cookie_name = first_segment.split("=", 1)[0].strip().lower()
                if cookie_name and cookie_name not in seen:
                    seen.add(cookie_name)
                    names.append(cookie_name)
    return names


def _fetch_via_requests(
    url: str,
    http_kwargs: Dict[str, Any],
) -> Tuple[int, Dict[str, str], List[str], str]:
    """Kirim GET pasif menggunakan library `requests`."""
    assert requests is not None
    proxies = http_kwargs.get("proxies") or None
    resp = requests.get(
        url,
        headers=http_kwargs.get("headers") or {},
        proxies=proxies,
        timeout=http_kwargs.get("timeout", 10),
        allow_redirects=True,
    )

    headers_lower = {str(k).lower(): str(v) for k, v in resp.headers.items()}
    raw_set_cookies: List[str] = []
    raw_obj = getattr(resp, "raw", None)
    raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
    if raw_hdrs is not None:
        if hasattr(raw_hdrs, "getlist"):
            raw_set_cookies.extend(raw_hdrs.getlist("Set-Cookie") or [])
        elif hasattr(raw_hdrs, "get_all"):
            raw_set_cookies.extend(raw_hdrs.get_all("Set-Cookie") or [])
    if not raw_set_cookies and "set-cookie" in headers_lower:
        raw_set_cookies.append(headers_lower["set-cookie"])

    cookie_names: List[str] = []
    seen = set()
    for c_name in resp.cookies.keys():
        lc = str(c_name).strip().lower()
        if lc and lc not in seen:
            seen.add(lc)
            cookie_names.append(lc)
    for c_name in _extract_cookie_names_from_headers(raw_set_cookies):
        if c_name not in seen:
            seen.add(c_name)
            cookie_names.append(c_name)

    return resp.status_code, headers_lower, cookie_names, "requests"


def _fetch_via_urllib(
    url: str,
    http_kwargs: Dict[str, Any],
) -> Tuple[int, Dict[str, str], List[str], str]:
    """Fallback GET pasif menggunakan `urllib.request` standar Python."""
    handlers = []
    proxies = http_kwargs.get("proxies") or {}
    if proxies:
        handlers.append(urllib.request.ProxyHandler(proxies))

    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url,
        headers=http_kwargs.get("headers") or {},
        method="GET",
    )
    timeout = http_kwargs.get("timeout", 10)

    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = int(getattr(resp, "status", resp.getcode()))
            msg = resp.headers
            headers_lower = {str(k).lower(): str(v) for k, v in msg.items()}
            raw_cookies = msg.get_all("Set-Cookie") if hasattr(msg, "get_all") else []
            cookie_names = _extract_cookie_names_from_headers(raw_cookies or [])
            return status_code, headers_lower, cookie_names, "urllib"
    except urllib.error.HTTPError as http_err:
        # 403/429/503 dari WAF adalah respons HTTP valid yang membawa signature WAF
        status_code = int(http_err.code)
        msg = http_err.headers
        headers_lower = {str(k).lower(): str(v) for k, v in msg.items()} if msg else {}
        raw_cookies = msg.get_all("Set-Cookie") if (msg and hasattr(msg, "get_all")) else []
        cookie_names = _extract_cookie_names_from_headers(raw_cookies or [])
        return status_code, headers_lower, cookie_names, "urllib"


def _fetch_http_metadata(
    url: str,
    session: SessionConfig,
    timeout: int = 10,
) -> Tuple[int, Dict[str, str], List[str], str]:
    """Ambil status code, header lowercase, dan nama cookie dengan hormati SessionConfig."""
    http_kwargs = session.get_http_kwargs(timeout=timeout)
    if HAS_REQUESTS:
        return _fetch_via_requests(url, http_kwargs)
    return _fetch_via_urllib(url, http_kwargs)


def analyze_waf_headers(
    status_code: int,
    headers: Dict[str, str],
    cookie_names: List[str],
) -> Tuple[bool, str, List[str], List[str], str, str]:
    """
    Analisis pasif response header dan nama cookie untuk mendeteksi WAF / CDN.
    Mengembalikan: (detected, waf_name, providers, evidence, recommended_mode, reason).
    """
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    cookies = [str(c).strip().lower() for c in (cookie_names or []) if str(c).strip()]

    server_val = hdrs.get("server", "").lower()
    x_cdn_val = hdrs.get("x-cdn", "").lower()
    x_cache_val = hdrs.get("x-cache", "").lower()
    via_val = hdrs.get("via", "").lower()
    x_served_by_val = hdrs.get("x-served-by", "").lower()

    providers: List[str] = []
    evidence: List[str] = []
    rec_modes: List[str] = []

    def _add_match(provider: str, ev_list: List[str], mode: str) -> None:
        if ev_list:
            providers.append(provider)
            evidence.extend(ev_list)
            rec_modes.append(mode)

    # 1. Cloudflare
    cf_ev: List[str] = []
    for key in ("cf-ray", "cf-cache-status", "cf-mitigated", "cf-chl-bypass"):
        if key in hdrs:
            cf_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if "cloudflare" in server_val:
        cf_ev.append(f"Header: server = {hdrs.get('server', '')[:80]}")
    for c in cookies:
        if c in ("__cf_bm", "cf_clearance", "__cfduid", "_cfuvid"):
            cf_ev.append(f"Cookie: {c}")
    if cf_ev:
        cf_mode = (
            "paranoid"
            if ("cf-mitigated" in hdrs or "cf_clearance" in cookies or status_code in (403, 429, 503))
            else "stealth"
        )
        _add_match("Cloudflare", cf_ev, cf_mode)

    # 2. Akamai
    ak_ev: List[str] = []
    for key in (
        "x-akamai-transformed",
        "akamai-grn",
        "x-akamai-request-id",
        "akamai-origin-hop",
        "x-akamai-session-info",
    ):
        if key in hdrs:
            ak_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if "akamai" in server_val:
        ak_ev.append(f"Header: server = {hdrs.get('server', '')[:80]}")
    for c in cookies:
        if c in ("_abck", "bm_sz", "ak_bmsc") or c.startswith("akaalb_"):
            ak_ev.append(f"Cookie: {c}")
    _add_match("Akamai", ak_ev, "paranoid")

    # 3. AWS WAF / CloudFront
    aws_ev: List[str] = []
    for key in ("x-amz-cf-id", "x-amz-cf-pop", "x-amzn-waf-action"):
        if key in hdrs:
            aws_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if "x-amzn-requestid" in hdrs and "cloudfront" in x_cache_val:
        aws_ev.append(f"Header: x-amzn-requestid + x-cache = {hdrs.get('x-cache', '')[:60]}")
    if "cloudfront" in x_cache_val or "cloudfront" in via_val or "cloudfront" in server_val:
        aws_ev.append("Header: signature CloudFront pada x-cache/via/server")
    if "awselb" in server_val:
        aws_ev.append(f"Header: server = {hdrs.get('server', '')[:80]}")
    for c in cookies:
        if c in ("awsalb", "awsalbcors", "awselb", "aws-waf-token"):
            aws_ev.append(f"Cookie: {c}")
    if aws_ev:
        aws_mode = (
            "paranoid"
            if ("x-amzn-waf-action" in hdrs or "aws-waf-token" in cookies or status_code in (403, 429))
            else "stealth"
        )
        _add_match("AWS WAF / CloudFront", aws_ev, aws_mode)

    # 4. Imperva / Incapsula
    imp_ev: List[str] = []
    if "x-iinfo" in hdrs:
        imp_ev.append(f"Header: x-iinfo = {hdrs['x-iinfo'][:80]}")
    if "incapsula" in x_cdn_val or "imperva" in x_cdn_val:
        imp_ev.append(f"Header: x-cdn = {hdrs.get('x-cdn', '')[:80]}")
    for c in cookies:
        if c.startswith(("incap_ses_", "visid_incap_", "nlbi_")):
            imp_ev.append(f"Cookie: {c}")
    _add_match("Imperva / Incapsula", imp_ev, "paranoid")

    # 5. Sucuri
    suc_ev: List[str] = []
    for key in ("x-sucuri-id", "x-sucuri-cache", "x-sucuri-block"):
        if key in hdrs:
            suc_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if "sucuri" in server_val:
        suc_ev.append(f"Header: server = {hdrs.get('server', '')[:80]}")
    for c in cookies:
        if c.startswith("sucuri_cloudproxy_uuid_"):
            suc_ev.append(f"Cookie: {c}")
    _add_match("Sucuri", suc_ev, "paranoid")

    # 6. Fastly
    fast_ev: List[str] = []
    for key in ("x-fastly-request-id", "fastly-restarts"):
        if key in hdrs:
            fast_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if "cache-" in x_served_by_val and "x-timer" in hdrs:
        fast_ev.append(f"Header: x-served-by = {hdrs.get('x-served-by', '')[:60]} + x-timer")
    for c in cookies:
        if c.startswith("_fastly_"):
            fast_ev.append(f"Cookie: {c}")
    if fast_ev:
        fast_mode = "paranoid" if status_code in (403, 429) else "stealth"
        _add_match("Fastly", fast_ev, fast_mode)

    # 7. ModSecurity
    mod_ev: List[str] = []
    for key in ("x-mod-security", "x-modsecurity"):
        if key in hdrs:
            mod_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if any(sig in server_val for sig in ("mod_security", "modsecurity", "noyb")):
        mod_ev.append(f"Header: server = {hdrs.get('server', '')[:80]}")
    _add_match("ModSecurity", mod_ev, "paranoid")

    # 8. F5 BIG-IP
    f5_ev: List[str] = []
    for key in ("x-wa-info", "x-cnection"):
        if key in hdrs:
            f5_ev.append(f"Header: {key} = {hdrs[key][:80]}")
    if "bigip" in server_val or "big-ip" in server_val:
        f5_ev.append(f"Header: server = {hdrs.get('server', '')[:80]}")
    for c in cookies:
        if c.startswith(("bigipserver", "f5_cspm", "f5avr")) or F5_TS_COOKIE_RE.match(c):
            f5_ev.append(f"Cookie: {c}")
    _add_match("F5 BIG-IP", f5_ev, "paranoid")

    # Deduplikasi evidence
    dedup_evidence: List[str] = []
    seen_ev = set()
    for item in evidence:
        if item not in seen_ev:
            seen_ev.add(item)
            dedup_evidence.append(item)

    if providers:
        recommended = "paranoid" if "paranoid" in rec_modes else "stealth"
        if recommended == "paranoid":
            reason = (
                "WAF/Bot Manager ketat terdeteksi pada respons target; disarankan mode PARANOID "
                "(2 req/s, 1 thread, delay 2.0s) agar IP tidak terkena blokir/challenge."
            )
        else:
            reason = (
                "Proteksi CDN/WAF standar terdeteksi; disarankan mode STEALTH "
                "(10 req/s, 5 threads, delay 0.5s) agar pemindaian tetap patuh rate-limit."
            )
        return True, " + ".join(providers), providers, dedup_evidence, recommended, reason

    if status_code == 429:
        return (
            False,
            "Tidak Terdeteksi / Direct",
            [],
            ["Status HTTP 429 (Too Many Requests) terdeteksi tanpa signature WAF spesifik"],
            "stealth",
            "Target mengembalikan HTTP 429 (rate-limit aktif); disarankan mode STEALTH.",
        )

    return (
        False,
        "Tidak Terdeteksi / Direct",
        [],
        [],
        "normal",
        "Tidak ada signature WAF/CDN pasif yang muncul pada response header maupun cookie.",
    )


def detect_waf(
    url: str,
    session: Optional[SessionConfig] = None,
    timeout: int = 10,
) -> WafDetectionResult:
    """
    Lakukan deteksi WAF/CDN pasif-ringan terhadap sebuah URL menggunakan konfigurasi sesi aktif
    (menghormati User-Agent, custom headers/Cookie, dan Proxy dari SessionConfig).
    """
    active_session = session if session is not None else SESSION
    raw_target = (url or "").strip()
    if not raw_target:
        return WafDetectionResult(
            target_url="",
            reachable=False,
            status_code=None,
            detected=False,
            waf_name="Tidak Terdeteksi / Direct",
            recommended_mode="normal",
            reason="URL target kosong.",
            engine="requests" if HAS_REQUESTS else "urllib",
            error="URL target tidak boleh kosong.",
        )

    has_scheme = raw_target.lower().startswith(("http://", "https://"))
    candidates = [raw_target] if has_scheme else [f"https://{raw_target}", f"http://{raw_target}"]

    last_error: Optional[Exception] = None
    for candidate_url in candidates:
        try:
            status_code, headers_lower, cookie_names, engine = _fetch_http_metadata(
                candidate_url,
                active_session,
                timeout=timeout,
            )
            detected, waf_name, providers, evidence, rec_mode, reason = analyze_waf_headers(
                status_code,
                headers_lower,
                cookie_names,
            )
            return WafDetectionResult(
                target_url=candidate_url,
                reachable=True,
                status_code=status_code,
                detected=detected,
                waf_name=waf_name,
                providers=providers,
                evidence=evidence,
                recommended_mode=rec_mode,
                reason=reason,
                engine=engine,
                error=None,
            )
        except Exception as exc:
            last_error = exc

    return WafDetectionResult(
        target_url=candidates[0],
        reachable=False,
        status_code=None,
        detected=False,
        waf_name="Tidak Dapat Dijangkau",
        recommended_mode="stealth",
        reason="Gagal menghubungi target; disarankan tetap berhati-hati atau periksa koneksi/proxy.",
        engine="requests" if HAS_REQUESTS else "urllib",
        error=str(last_error) if last_error else "Koneksi gagal.",
    )


def render_waf_result(result: WafDetectionResult) -> None:
    """Tampilkan hasil deteksi WAF/CDN menggunakan tabel dan panel neon Rich."""
    table = Table(
        title="[bold bright_magenta]HASIL DETEKSI WAF / CDN (PASIF)[/bold bright_magenta]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold bright_cyan",
        expand=True,
    )
    table.add_column("Atribut", style="bold white", width=22)
    table.add_column("Detail", style="white")

    table.add_row("Target URL", result.target_url or "-")
    table.add_row("Engine HTTP", result.engine)

    if not result.reachable:
        table.add_row("Status Koneksi", Text("GAGAL TERHUBUNG", style="bold red"))
        table.add_row("Error", Text(result.error or "-", style="red"))
        console.print(Panel(table, border_style="red", padding=(0, 1)))
        return

    status_style = "bold bright_green" if (result.status_code or 0) < 400 else "bold yellow"
    table.add_row("HTTP Status", Text(str(result.status_code), style=status_style))

    waf_text = (
        Text(result.waf_name, style="bold yellow")
        if result.detected
        else Text(result.waf_name, style="bold bright_green")
    )
    table.add_row("WAF / CDN", waf_text)

    ev_display = "\n".join(f"• {item}" for item in result.evidence) if result.evidence else "-"
    table.add_row("Bukti Header/Cookie", ev_display)

    rec_style = {
        "paranoid": "bold bright_red",
        "stealth": "bold yellow",
        "normal": "bold bright_green",
    }.get(result.recommended_mode, "bold white")
    table.add_row("Rekomendasi Mode", Text(result.recommended_mode.upper(), style=rec_style))
    table.add_row("Analisis", result.reason)

    border = "yellow" if result.detected else "bright_green"
    console.print(Panel(table, border_style=border, padding=(0, 1)))


__all__ = [
    "HAS_REQUESTS",
    "WafDetectionResult",
    "analyze_waf_headers",
    "detect_waf",
    "render_waf_result",
]
