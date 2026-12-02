"""IOC / TTP extraction corpus: defanged, noisy and report-like text (pure, offline)."""

import pytest

from koopa.modules.analyst.extract import (
    ExtractOptions,
    IocType,
    extract,
    refang,
    technique_url,
)


def values(text: str, type_: IocType, options: ExtractOptions | None = None) -> list[str]:
    return [i.value for i in extract(text, options).of(type_)]


# ---------------------------------------------------------------- refanging


@pytest.mark.parametrize(
    ("defanged", "expected"),
    [
        ("hxxp://evil[.]com/a", "http://evil.com/a"),
        ("hxxps://evil(.)com", "https://evil.com"),
        ("hXXps[://]evil[dot]com", "https://evil.com"),
        ("evil{.}com", "evil.com"),
        ("evil\\.com", "evil.com"),
        ("user[@]evil[.]com", "user@evil.com"),
        ("user(at)evil(dot)com", "user@evil.com"),
        ("1.2.3[.]4", "1.2.3.4"),
        ("http[:]//x[.]io", "http://x.io"),
        ("fxp://files[.]evil[.]com", "ftp://files.evil.com"),
        ("ev​il[.]com", "evil.com"),
    ],
)
def test_refang(defanged, expected):
    assert refang(defanged) == expected


def test_defanged_indicators_are_extracted_and_flagged():
    text = (
        "Victims were sent to hxxps://secure-login-meezan[.]com/verify?session=1 "
        "and to update-portal(.)top; replies went to collector[@]proton[.]me. "
        "C2: 45.77.12[.]34 and hxxp://185[.]220[.]101[.]5:8080/gate.php"
    )
    ex = extract(text)
    by_type = {(i.type, i.value): i for i in ex.indicators}
    url = by_type[(IocType.URL, "https://secure-login-meezan.com/verify?session=1")]
    assert url.defanged
    assert by_type[(IocType.DOMAIN, "update-portal.top")].defanged
    assert by_type[(IocType.EMAIL, "collector@proton.me")].defanged
    assert by_type[(IocType.IPV4, "45.77.12.34")].defanged
    assert (IocType.URL, "http://185.220.101.5:8080/gate.php") in by_type
    # the hosts of URLs are not repeated as separate domain IOCs (the pipeline derives them)
    assert values(text, IocType.DOMAIN) == ["update-portal.top"]


# ---------------------------------------------------------------- noise filtering


def test_allowlisted_domains_are_dropped_but_paths_on_them_kept():
    text = (
        "See https://www.microsoft.com/ and learn.microsoft.com, google.com. "
        "Payload hosted at https://drive.google.com/file/d/1AbC/view and at evil-cdn.net."
    )
    assert values(text, IocType.DOMAIN) == ["evil-cdn.net"]
    assert values(text, IocType.URL) == ["https://drive.google.com/file/d/1AbC/view"]


def test_allowlist_is_configurable():
    text = "beacons to evil-cdn.net and partner.example-bank.com"
    opts = ExtractOptions.build(extra_allowlist=["example-bank.com"])
    assert values(text, IocType.DOMAIN, opts) == ["evil-cdn.net"]
    no_default = ExtractOptions.build(use_default_allowlist=False)
    assert values("microsoft.com", IocType.DOMAIN, no_default) == ["microsoft.com"]


def test_private_reserved_and_version_numbers_are_not_ips():
    text = (
        "Internal hosts 10.0.0.5, 192.168.1.10, 127.0.0.1 and 172.16.4.4 were scanned. "
        "Docs use 198.51.100.7. The loader is version 10.0.19041.1 (v1.2.3.4, build 6.1.7601.2). "
        "OID 1.3.6.1.4.1.311. Real C2 at 91.215.85.17."
    )
    assert values(text, IocType.IPV4) == ["91.215.85.17"]
    with_private = values(text, IocType.IPV4, ExtractOptions.build(include_private_ips=True))
    assert "10.0.0.5" in with_private and "127.0.0.1" not in with_private


def test_file_extensions_that_look_like_tlds():
    text = (
        "The archive invoice.zip contained payload.exe, stage2.ps1 and readme.md. "
        "The kit was later served from invoice[.]zip and cdn.files.zip. "
        "ASP.NET and System.IO are not hosts; node.js neither."
    )
    files = values(text, IocType.FILENAME)
    assert {"invoice.zip", "payload.exe", "stage2.ps1", "readme.md"} <= set(files)
    domains = values(text, IocType.DOMAIN)
    assert set(domains) == {"invoice.zip", "cdn.files.zip"}


def test_degenerate_hashes_are_dropped():
    text = "md5 00000000000000000000000000000000 and ffffffffffffffffffffffffffffffff"
    assert extract(text).iocs == []


# ---------------------------------------------------------------- types


def test_hashes_by_length():
    md5 = "44d88612fea8a8f36de82e1278abb02f"
    sha1 = "3395856ce81f2b7382dee72602f798b642f14140"
    sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    ex = extract(f"MD5: {md5.upper()}\nSHA1 {sha1}\nSHA-256={sha256}")
    assert [i.value for i in ex.of(IocType.MD5)] == [md5]
    assert [i.value for i in ex.of(IocType.SHA1)] == [sha1]
    assert [i.value for i in ex.of(IocType.SHA256)] == [sha256]
    sha = ex.of(IocType.SHA256)[0]
    assert sha.entity_type.value == "file" and sha.key == f"SHA-256:{sha256}"


def test_cve_and_attack_ids():
    text = (
        "Exploits cve-2023-23397, CVE-2021-44228 and CVE 2024 3400. "
        "Techniques: T1566.001 (spearphishing attachment), T1059.001, T1566.001 again, "
        "T1190. Not techniques: XT1234, T1566.1, T12345, CT1059."
    )
    ex = extract(text)
    assert [c.value for c in ex.cves] == ["CVE-2023-23397", "CVE-2021-44228", "CVE-2024-3400"]
    ttps = {t.value: t for t in ex.ttps}
    assert list(ttps) == ["T1566.001", "T1059.001", "T1190"]
    assert ttps["T1566.001"].count == 2
    assert ttps["T1566.001"].attributes["name"] == "Spearphishing Attachment"
    assert technique_url("T1566.001") == "https://attack.mitre.org/techniques/T1566/001/"


def test_crypto_addresses_are_checksum_validated():
    text = (
        "Ransom to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa or "
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq or "
        "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297 (taproot). "
        "ETH 0x52908400098527886E0F7030069857D2E4169EE7. "
        "Not addresses: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb, "
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdx"
    )
    btc = values(text, IocType.BTC)
    assert btc == [
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    ]
    assert values(text, IocType.ETH) == ["0x52908400098527886e0f7030069857d2e4169ee7"]
    # the 40 hex digits of the ETH address are not also a SHA-1
    assert values(text, IocType.SHA1) == []


def test_ipv6():
    text = "Seen from 2a03:2880:f12f:83:face:b00c:0:25de and fe80::1, 2001:db8::5, at 12:30:45."
    assert values(text, IocType.IPV6) == ["2a03:2880:f12f:83:face:b00c:0:25de"]


def test_urls_trailing_punctuation_and_normalisation():
    text = (
        "(see https://Evil-Site.TOP/Login.php?a=1&b=2), then <http://evil-site.top:80/x>. "
        "Also 'https://xn--mezan-bank-abc.com/'."
    )
    urls = values(text, IocType.URL)
    assert "https://evil-site.top/Login.php?a=1&b=2" in urls
    assert "http://evil-site.top/x" in urls


def test_emails_on_allowlisted_domains_dropped_freemail_kept():
    text = "Contact security@microsoft.com. The operator used darkops1337@gmail.com."
    assert values(text, IocType.EMAIL) == ["darkops1337@gmail.com"]


def test_counts_and_deduplication():
    ex = extract("evil.top evil.top Evil.top evil[.]top")
    [d] = ex.of(IocType.DOMAIN)
    assert d.value == "evil.top" and d.count == 4 and d.defanged


# ---------------------------------------------------------------- a report-like document

REPORT = """
# FIN-PK targets Pakistani banks with fake e-banking portals

**TLP:CLEAR** · Published 2026-11-20 · Version 1.2.0.4 of our tooling was used for analysis.

## Summary
Since October 2026 the group we track as FIN-PK (also "Wire Kite") sent SMS lures that link
to fake login pages of local banks. The pages harvest credentials and OTPs and forward them to
a Telegram bot. The group also deployed the LummaC2 stealer through a fake banking app update
(`MeezanUpdate.apk`) and exploited CVE-2024-3400 on exposed firewalls.

## Infrastructure
| Indicator | Type |
|---|---|
| hxxps://meezan-secure-login[.]com/auth/index.php | phishing URL |
| meezanbank-verify[.]top | phishing domain |
| hbl-online-support[.]xyz | phishing domain |
| 91.215.85[.]17 | hosting |
| 2a0e:1c80:1:1:45:15:149:9 | hosting (IPv6) |
| ops.wirekite[@]protonmail[.]com | registrant |

Exfiltration: hxxps://api.telegram[.]org/bot6123456789:AAE-secret/sendMessage

## Malware
| SHA-256 | Name |
|---|---|
| 0b1e5c8f6f3c7a3b9a4f5e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b | MeezanUpdate.apk |
| 5f4dcc3b5aa765d61d8327deb882cf99 | loader.dll |

## ATT&CK
- T1566.002 Spearphishing Link (SMS lure)
- T1056.003 Web Portal Capture
- T1204.002 Malicious File
- T1190 Exploit Public-Facing Application

References: https://attack.mitre.org/techniques/T1566/002/ , https://www.cisa.gov/kev,
internal ticket at 10.20.30.40, our sandbox at 192.168.56.101.
"""


def test_report_like_document():
    ex = extract(REPORT)
    got = {(i.type.value, i.value) for i in ex.indicators}
    expected = {
        ("url", "https://meezan-secure-login.com/auth/index.php"),
        ("url", "https://api.telegram.org/bot6123456789:AAE-secret/sendMessage"),
        ("domain", "meezanbank-verify.top"),
        ("domain", "hbl-online-support.xyz"),
        ("ipv4", "91.215.85.17"),
        ("ipv6", "2a0e:1c80:1:1:45:15:149:9"),
        ("email", "ops.wirekite@protonmail.com"),
        (
            "sha256",
            "0b1e5c8f6f3c7a3b9a4f5e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b",
        ),
        ("md5", "5f4dcc3b5aa765d61d8327deb882cf99"),
        ("filename", "MeezanUpdate.apk"),
        ("filename", "loader.dll"),
        ("cve", "CVE-2024-3400"),
        ("attack-technique", "T1566.002"),
        ("attack-technique", "T1056.003"),
        ("attack-technique", "T1204.002"),
        ("attack-technique", "T1190"),
    }
    assert expected <= got
    noise = {
        ("ipv4", "1.2.0.4"),
        ("ipv4", "10.20.30.40"),
        ("ipv4", "192.168.56.101"),
        ("domain", "attack.mitre.org"),
        ("domain", "cisa.gov"),
        ("domain", "www.cisa.gov"),
    }
    assert not (noise & got)
    # the reference URLs on allowlisted sites with a path are kept as URLs; that is expected,
    # but they are not domains
    assert not [i for i in ex.of(IocType.DOMAIN) if "mitre" in i.value or "cisa" in i.value]
    assert ex.counts()["attack-technique"] == 4
