from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
TRAILING_META_RE = re.compile(r"\s+\[.*$")
SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
EXPLICIT_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://")
CAMEL_TO_SNAKE_RE = re.compile(r"([a-z0-9])([A-Z])")
BRACKET_PARAM_RE = re.compile(r"^([^\[\]]+)\[([^\[\]]+)\]")

IGNORED_SCHEMES = frozenset({
    "javascript",
    "mailto",
    "tel",
    "data",
    "blob",
    "about",
    "chrome-extension",
})

ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss"})

STATIC_EXTENSIONS = frozenset({
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".webp",
})

JS_EXTENSIONS = (".js", ".js.map")

API_PATH_SEGMENT_RE = re.compile(
    r"(?:^|/)(?:api|v1|v2|v3|rest|internal)(?:/|$)",
    re.IGNORECASE,
)
API_DOC_RE = re.compile(r"/(?:graphql|swagger|openapi)(?:/|$|\.)", re.IGNORECASE)

SQLI_PARAMS = frozenset({
    "id",
    "cat",
    "category",
    "order",
    "sort",
    "dir",
    "query",
    "search",
    "item",
    "product",
    "user_id",
    "page_id",
    "filter",
})

XSS_PARAMS = frozenset({
    "q",
    "s",
    "search",
    "query",
    "msg",
    "message",
    "name",
    "title",
    "comment",
    "callback",
    "error",
    "lang",
    "ref",
    "keyword",
})

SSRF_REDIRECT_PARAMS = frozenset({
    "url",
    "uri",
    "next",
    "redirect",
    "return",
    "returnurl",
    "return_url",
    "dest",
    "destination",
    "go",
    "out",
    "image_url",
    "webhook",
    "continue",
    "target",
    "redirect_uri",
    "redirect_url",
})

LFI_PARAMS = frozenset({
    "file",
    "path",
    "page",
    "template",
    "doc",
    "document",
    "folder",
    "root",
    "view",
    "include",
    "load",
    "download",
})

IDOR_PARAM_NAMES = frozenset({
    "id",
    "uid",
    "uuid",
    "guid",
    "userid",
    "user_id",
    "account_id",
    "accountid",
    "acct_id",
    "profile_id",
    "member_id",
    "customer_id",
    "client_id",
    "order_id",
    "invoice_id",
    "doc_id",
    "document_id",
    "item_id",
    "product_id",
    "record_id",
    "ticket_id",
    "project_id",
    "org_id",
    "team_id",
    "emp_id",
})

IDOR_NUMERIC_ENTITY_PARAMS = frozenset({
    "user",
    "account",
    "acct",
    "profile",
    "member",
    "customer",
    "client",
    "order",
    "invoice",
    "ticket",
    "doc",
    "document",
    "item",
    "product",
    "record",
})

NON_IDOR_SUFFIX_PARAMS = frozenset({"utm_id"})
IDOR_SUFFIXES = ("_id", "_uid", "_uuid", "_guid")

UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
NUMERIC_PATH_ID_RE = re.compile(r"/\d+(?:\.json)?(?:/|$)", re.IGNORECASE)

CATEGORY_KEYS = (
    "all_clean",
    "js_files",
    "api_endpoints",
    "sqli",
    "xss",
    "ssrf_redirect",
    "lfi",
    "idor",
)

CATEGORY_FILENAMES: dict[str, str] = {
    "all_clean": "all_clean_urls.txt",
    "js_files": "js_files.txt",
    "api_endpoints": "api_endpoints.txt",
    "sqli": "candidates_sqli.txt",
    "xss": "candidates_xss.txt",
    "ssrf_redirect": "candidates_ssrf_redirect.txt",
    "lfi": "candidates_lfi.txt",
    "idor": "candidates_idor.txt",
}


def _normalize_netloc(scheme: str, netloc: str) -> str:
    """Normalisasi netloc ke lowercase dan hilangkan port default (:80 / :443)."""
    lowered = (netloc or "").strip().lower()
    if not lowered:
        return ""
    if scheme == "http" and lowered.endswith(":80"):
        return lowered[:-3]
    if scheme == "https" and lowered.endswith(":443"):
        return lowered[:-4]
    return lowered


def _clean_and_parse_url(
    raw_url: str,
) -> tuple[str, tuple[str, str, str, str], str, str] | None:
    """
    Bersihkan baris URL mentah dari ANSI/kutipan/metadata log dan bangun kunci deduplikasi.
    Mengembalikan (clean_url, dedup_key, path, query) atau None jika baris tidak valid/diabaikan.
    """
    if not isinstance(raw_url, str):
        return None

    cleaned = ANSI_ESCAPE_RE.sub("", raw_url).strip()
    if not cleaned or cleaned.startswith("#"):
        return None

    cleaned = TRAILING_META_RE.sub("", cleaned).strip()
    cleaned = cleaned.strip("\"'`")
    if not cleaned:
        return None

    # Ambil token pertama bila masih ada kolom tambahan seperti status code/size
    if any(ch.isspace() for ch in cleaned):
        cleaned = cleaned.split()[0].strip("\"'`")
    if not cleaned:
        return None

    # Hilangkan fragment (#...) agar URL identik tidak terhitung ganda
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0].strip()
    if not cleaned:
        return None

    explicit_match = EXPLICIT_SCHEME_RE.match(cleaned)
    if explicit_match:
        scheme = explicit_match.group(1).lower()
        if scheme not in ALLOWED_SCHEMES:
            return None
        parse_target = cleaned
    else:
        scheme_match = SCHEME_PREFIX_RE.match(cleaned)
        if scheme_match and scheme_match.group(1).lower() in IGNORED_SCHEMES:
            return None
        scheme = ""
        if cleaned.startswith("//"):
            parse_target = f"http:{cleaned}"
        elif cleaned.startswith("/"):
            parse_target = cleaned
        else:
            # Cegah urlsplit menganggap host:port/path sebagai scheme:path
            parse_target = f"http://{cleaned}"

    try:
        parsed = urlsplit(parse_target)
    except ValueError:
        return None

    eff_scheme = scheme or (parsed.scheme.lower() if explicit_match or cleaned.startswith("//") else "")
    norm_netloc = _normalize_netloc(eff_scheme or "http", parsed.netloc)
    path = parsed.path or ""
    query = parsed.query or ""

    # Pastikan path relatif diawali "/" jika netloc ada namun path kosong untuk konsistensi dedup
    dedup_path = "/" if (norm_netloc and path == "") else path
    dedup_key = (eff_scheme, norm_netloc, dedup_path, query)
    return cleaned, dedup_key, path, query


def _is_static_asset(path: str) -> bool:
    """Cek apakah path URL mengarah ke file aset statis (CSS, gambar, font, video)."""
    clean_path = unquote(path or "").split(";", 1)[0].strip().lower()
    if not clean_path:
        return False
    return clean_path.endswith(tuple(STATIC_EXTENSIONS))


def _extract_param_aliases(raw_key: str) -> set[str]:
    """Hasilkan variasi nama parameter (lowercase & snake_case) untuk pencocokan OWASP."""
    key = (raw_key or "").strip()
    if not key:
        return set()

    tokens = [key]
    bracket_match = BRACKET_PARAM_RE.match(key)
    if bracket_match:
        tokens.append(bracket_match.group(1).strip())
        tokens.append(bracket_match.group(2).strip())
    elif "[" in key:
        tokens.append(key.split("[", 1)[0].strip())

    aliases: set[str] = set()
    for token in tokens:
        if not token:
            continue
        aliases.add(token.lower())
        snake = CAMEL_TO_SNAKE_RE.sub(r"\1_\2", token).lower()
        aliases.add(snake)
    return aliases


def classify_urls(urls: list[str]) -> dict[str, list[str]]:
    """
    Deduplikasi daftar URL secara offline, buang aset statis, dan kelompokkan ke
    kategori inventaris serta kandidat parameter uji OWASP.
    """
    results: dict[str, list[str]] = {key: [] for key in CATEGORY_KEYS}
    seen_keys: set[tuple[str, str, str, str]] = set()

    for raw in urls or []:
        parsed = _clean_and_parse_url(raw)
        if parsed is None:
            continue

        clean_url, dedup_key, path, query = parsed
        if _is_static_asset(path):
            continue

        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        results["all_clean"].append(clean_url)

        clean_path = unquote(path or "").split(";", 1)[0].strip().lower()
        is_js = clean_path.endswith(JS_EXTENSIONS)
        if is_js:
            results["js_files"].append(clean_url)

        if (
            API_PATH_SEGMENT_RE.search(clean_path)
            or API_DOC_RE.search(clean_path)
            or clean_path.endswith(".json")
        ):
            results["api_endpoints"].append(clean_url)

        pairs = parse_qsl(query, keep_blank_values=True) if query else []
        all_aliases: set[str] = set()
        for param_key, _ in pairs:
            all_aliases.update(_extract_param_aliases(param_key))

        if all_aliases & SQLI_PARAMS:
            results["sqli"].append(clean_url)

        if all_aliases & XSS_PARAMS:
            results["xss"].append(clean_url)

        if all_aliases & SSRF_REDIRECT_PARAMS:
            results["ssrf_redirect"].append(clean_url)

        if all_aliases & LFI_PARAMS:
            results["lfi"].append(clean_url)

        is_idor = False
        if not is_js and (NUMERIC_PATH_ID_RE.search(clean_path) or UUID_RE.search(clean_path)):
            is_idor = True
        else:
            for param_key, param_val in pairs:
                aliases = _extract_param_aliases(param_key)
                if aliases & IDOR_PARAM_NAMES:
                    is_idor = True
                    break
                if any(
                    alias not in NON_IDOR_SUFFIX_PARAMS and alias.endswith(IDOR_SUFFIXES)
                    for alias in aliases
                ):
                    is_idor = True
                    break
                decoded_val = unquote(param_val or "").strip()
                if UUID_RE.search(decoded_val):
                    is_idor = True
                    break
                if (aliases & IDOR_NUMERIC_ENTITY_PARAMS) and decoded_val.isdigit():
                    is_idor = True
                    break

        if is_idor:
            results["idor"].append(clean_url)

    return results


def save_classified_results(
    results: dict[str, list[str]],
    output_dir: str,
) -> dict[str, str]:
    """
    Simpan setiap kategori URL yang tidak kosong ke file .txt terpisah di `output_dir`.
    Mengembalikan mapping {kategori: path_file_tersimpan}.
    """
    out_path = Path(os.path.expanduser(str(output_dir)))
    out_path.mkdir(parents=True, exist_ok=True)

    saved_files: dict[str, str] = {}
    for category in CATEGORY_KEYS:
        items = results.get(category) or []
        if not items:
            continue
        filename = CATEGORY_FILENAMES.get(category, f"{category}.txt")
        file_path = out_path / filename
        file_path.write_text("\n".join(items) + "\n", encoding="utf-8")
        saved_files[category] = str(file_path)

    return saved_files


__all__ = [
    "CATEGORY_FILENAMES",
    "CATEGORY_KEYS",
    "STATIC_EXTENSIONS",
    "classify_urls",
    "save_classified_results",
]
