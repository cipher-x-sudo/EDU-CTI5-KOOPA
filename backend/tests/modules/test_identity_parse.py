"""Stealer log parser and zip-bomb guards."""

import io
import zipfile

import pytest

from koopa.modules.identity.stealer_parse import parse_bytes, service_domain


def test_combo_and_passwords_txt():
    combo = b"https://portal.demobank.com.pk/login:alice@demobank.com.pk:Secret1!\n"
    creds = parse_bytes(combo, filename="combo.txt")
    assert len(creds) == 1
    assert creds[0].username == "alice@demobank.com.pk"
    assert creds[0].password == "Secret1!"

    txt = (
        "URL: https://vpn.demobank.com.pk/\n"
        "Username: bkhan\n"
        "Password: ReuseSame!99\n\n"
        "URL: https://mail.example/\n"
        "Login: other\n"
        "Password: x\n"
    )
    pw = parse_bytes(txt.encode(), filename="Passwords.txt")
    assert len(pw) >= 2
    assert pw[0].username == "bkhan"


def test_zip_passwords_and_cookies():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "RedLine/Passwords.txt",
            "URL: https://a.demobank.com.pk/\nUsername: u@demobank.com.pk\nPassword: p\n",
        )
        # Netscape cookie: domain, flag, path, secure, expiry, name, value
        far = "1893456000"  # year 2030
        zf.writestr(
            "Cookies/demobank.txt",
            f".demobank.com.pk\tTRUE\t/\tFALSE\t{far}\tSESSION\tabc\n",
        )
    creds = parse_bytes(buf.getvalue(), filename="loot.zip")
    assert any(c.malware_family == "RedLine" for c in creds)
    assert any(c.cookies for c in creds)


def test_zip_bomb_and_traversal_rejected():
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.txt", "A" * 200_000)
    with pytest.raises(ValueError, match="uncompressed"):
        parse_bytes(bomb.getvalue(), filename="b.zip", max_uncompressed_mb=0)

    trav = io.BytesIO()
    with zipfile.ZipFile(trav, "w") as zf:
        zf.writestr("../evil.txt", "x")
    with pytest.raises(ValueError, match="traversal"):
        parse_bytes(trav.getvalue(), filename="t.zip")


def test_service_domain():
    assert service_domain("https://portal.demobank.com.pk/login") == "portal.demobank.com.pk"
    assert service_domain("not-a-url") == ""
