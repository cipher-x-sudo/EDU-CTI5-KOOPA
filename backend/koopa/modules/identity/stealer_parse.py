"""Parse infostealer log artefacts (combo lines, Passwords.txt, Cookies/)."""

from __future__ import annotations

import contextlib
import io
import logging
import re
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any, BinaryIO
from urllib.parse import urlparse

log = logging.getLogger("koopa.identity.stealer")

_URL_USER_PASS = re.compile(
    r"^(?P<url>https?://[^\s:]+(?::\d+)?(?:/[^\s:]*)?):(?P<user>[^:]+):(?P<pass>.+)$"
)


@dataclass
class ParsedCookie:
    name: str
    domain: str = ""
    expires_at: datetime | None = None


@dataclass
class ParsedCredential:
    url: str = ""
    username: str = ""
    password: str = ""
    application: str = ""
    cookies: list[ParsedCookie] = field(default_factory=list)
    malware_family: str = ""
    observed_at: datetime | None = None
    meta: dict[str, Any] = field(default_factory=dict)


def _safe_zip_read(
    data: bytes,
    *,
    max_files: int,
    max_uncompressed: int,
) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        if len(zf.namelist()) > max_files:
            raise ValueError(f"zip contains more than {max_files} files")
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = PurePosixPath(info.filename)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError("zip path traversal rejected")
            total += info.file_size
            if total > max_uncompressed:
                raise ValueError("zip uncompressed size limit exceeded")
            out[str(name)] = zf.read(info)
    return out


def _parse_cookie_file(text: str, domain_hint: str = "") -> list[ParsedCookie]:
    cookies: list[ParsedCookie] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 6:
            dom, _path, _secure, exp, _http_only, name = parts[:6]
            exp_dt = None
            with contextlib.suppress(Exception):
                exp_dt = datetime.fromtimestamp(int(exp), UTC) if exp.isdigit() else None
            cookies.append(ParsedCookie(name=name, domain=dom or domain_hint, expires_at=exp_dt))
        elif "=" in line:
            name = line.split("=", 1)[0].strip()
            if name:
                cookies.append(ParsedCookie(name=name, domain=domain_hint))
    return cookies


def _parse_passwords_txt(text: str) -> list[ParsedCredential]:
    creds: list[ParsedCredential] = []
    current: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if current:
                creds.append(
                    ParsedCredential(
                        url=current.get("url", current.get("host", "")),
                        username=current.get("username", current.get("login", "")),
                        password=current.get("password", ""),
                        application=current.get("application", current.get("soft", "")),
                    )
                )
                current = {}
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            key = key.strip().lower()
            current[key] = val.strip()
    if current:
        creds.append(
            ParsedCredential(
                url=current.get("url", current.get("host", "")),
                username=current.get("username", current.get("login", "")),
                password=current.get("password", ""),
                application=current.get("application", current.get("soft", "")),
            )
        )
    return creds


def _parse_combo_line(line: str) -> ParsedCredential | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _URL_USER_PASS.match(line)
    if m:
        return ParsedCredential(
            url=m.group("url"), username=m.group("user"), password=m.group("pass")
        )
    if "://" in line and line.count(":") >= 2:
        scheme_end = line.find("://") + 3
        rest = line[scheme_end:]
        cut = rest.rfind(":")
        if cut > 0:
            user_part = rest[:cut]
            password = rest[cut + 1 :]
            at = user_part.rfind("@")
            if at >= 0:
                user = user_part[at + 1 :]
                url = line[: scheme_end + at]
            else:
                user = user_part
                url = line[: scheme_end + cut]
            return ParsedCredential(url=url, username=user, password=password)
    return None


def parse_text_blob(
    text: str,
    *,
    default_category: str = "leaked-credential",
) -> list[ParsedCredential]:
    text = text.replace("\r\n", "\n")
    if "Password:" in text or "Login:" in text or "URL:" in text:
        return _parse_passwords_txt(text)
    creds: list[ParsedCredential] = []
    for line in text.splitlines():
        if c := _parse_combo_line(line):
            c.meta["category_hint"] = default_category
            creds.append(c)
    return creds


def parse_bytes(
    data: bytes,
    *,
    filename: str = "",
    max_files: int = 500,
    max_uncompressed_mb: int = 50,
) -> list[ParsedCredential]:
    max_uncompressed = max_uncompressed_mb * 1024 * 1024
    name = filename.lower()
    if name.endswith(".zip"):
        files = _safe_zip_read(data, max_files=max_files, max_uncompressed=max_uncompressed)
        creds: list[ParsedCredential] = []
        for path, blob in files.items():
            lower = path.lower()
            if lower.endswith("passwords.txt") or "password" in lower:
                family = (
                    "RedLine" if "redline" in lower else "Raccoon" if "raccoon" in lower else ""
                )
                for c in _parse_passwords_txt(blob.decode("utf-8", errors="replace")):
                    c.malware_family = family or c.malware_family
                    creds.append(c)
            elif "/cookies/" in f"/{lower}" or lower.startswith("cookies/"):
                cookies = _parse_cookie_file(blob.decode("utf-8", errors="replace"))
                if cookies:
                    creds.append(ParsedCredential(cookies=cookies, malware_family="stealer"))
            else:
                creds.extend(parse_text_blob(blob.decode("utf-8", errors="replace")))
        return creds
    return parse_text_blob(data.decode("utf-8", errors="replace"))


def parse_stream(
    fh: BinaryIO,
    *,
    filename: str = "",
    max_files: int = 500,
    max_uncompressed_mb: int = 50,
) -> list[ParsedCredential]:
    return parse_bytes(
        fh.read(),
        filename=filename,
        max_files=max_files,
        max_uncompressed_mb=max_uncompressed_mb,
    )


def service_domain(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""
