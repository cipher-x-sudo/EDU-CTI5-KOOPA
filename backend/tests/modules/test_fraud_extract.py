"""Indicator extraction and redaction (pure, offline)."""

import pytest

from koopa.modules.fraud.extract import (
    classify_phone,
    extract,
    iban_checksum_valid,
    iban_with_checksum,
    luhn_valid,
    redact,
    refang,
)
from koopa.modules.fraud.textnorm import clean, fold

VALID_IBAN = "PK36SCBL0000001123456702"  # ISO 13616 sample IBAN for Pakistan


@pytest.mark.parametrize(
    "raw,value,kind",
    [
        ("03001234567", "+923001234567", "mobile"),
        ("0300-1234567", "+923001234567", "mobile"),
        ("0300 123 4567", "+923001234567", "mobile"),
        ("+92 300 1234567", "+923001234567", "mobile"),
        ("+92-345-7654321", "+923457654321", "mobile"),
        ("923211234567", "+923211234567", "mobile"),
        ("0092 333 1112223", "+923331112223", "mobile"),
        ("(+92) 312 3456789", "+923123456789", "mobile"),
        ("111-111-425", "111111425", "uan"),
        ("(021) 111-111-425", "111111425", "uan"),
        ("+92 21 111 222 333", "111222333", "uan"),
        ("021-34567890", "+922134567890", "landline"),
        ("042 35761234", "+924235761234", "landline"),
        ("051-2345678", "+92512345678", "landline"),
        ("0800-12345", "080012345", "toll-free"),
        ("+44 7700 900123", "+447700900123", "international"),
        ("+971 50 123 4567", "+971501234567", "international"),
    ],
)
def test_phone_formats(raw, value, kind):
    v, k, attrs = classify_phone(raw)
    assert (v, k) == (value, kind)
    if kind == "mobile":
        assert attrs["operator"]


@pytest.mark.parametrize("raw", ["12-05-2024", "2024-01-15", "12345", "0300", "3001234567"])
def test_not_phone_numbers(raw):
    assert classify_phone(raw) is None


def test_mobile_operators():
    assert classify_phone("0300 1234567")[2]["operator"] == "Jazz"
    assert classify_phone("0311 1234567")[2]["operator"] == "Zong"
    assert classify_phone("0333 1234567")[2]["operator"] == "Ufone"
    assert classify_phone("0345 1234567")[2]["operator"] == "Telenor"


def test_extracts_many_numbers_in_one_message():
    text = (
        "Call +92 300 1234567, 0321 7654321 0333 1112223 or our UAN (021) 111-111-425. "
        "Office 042-35761234."
    )
    numbers = extract(text).numbers
    assert numbers == [
        "+923001234567",
        "+923217654321",
        "+923331112223",
        "111111425",
        "+924235761234",
    ]


def test_urdu_digits_are_normalised():
    assert extract("رابطہ کریں ۰۳۰۰۱۲۳۴۵۶۷").numbers == ["+923001234567"]


def test_dates_amounts_and_times_are_not_numbers():
    ex = extract("On 12-05-2024 at 10:30 you won Rs 25,000 (ref 2024-01-15).")
    assert ex.numbers == []


def test_whatsapp_links():
    ex = extract("Join wa.me/923001112233 or https://api.whatsapp.com/send?phone=923451234567")
    by_value = {p.value: p for p in ex.phones}
    assert by_value["+923001112233"].attributes["whatsapp"] is True
    assert by_value["+923451234567"].attributes["whatsapp"] is True
    assert ex.urls == []  # click-to-chat links become numbers, not URLs


def test_whatsapp_group_invite_is_a_url():
    ex = extract("Group: https://chat.whatsapp.com/AbCdEfGhIjKlMn")
    assert ex.urls[0].attributes["whatsapp_group"] is True


@pytest.mark.parametrize(
    "text,url",
    [
        ("visit hxxps://bisp-gov[.]com/apply", "https://bisp-gov.com/apply"),
        ("go to meezan-kyc(.)top/login", "http://meezan-kyc.top/login"),
        ("hxxp://jazzcash-reward[dot]xyz", "http://jazzcash-reward.xyz/"),
        ("link: hxxps[://]ehsaas-8171{.}online/form", "https://ehsaas-8171.online/form"),
    ],
)
def test_defanged_urls(text, url):
    ex = extract(text)
    assert [u.value for u in ex.urls] == [url]
    assert ex.urls[0].attributes["defanged"] is True


def test_plain_urls_and_bare_domains():
    ex = extract("Apply at https://bisp8171.online/reg?id=5. Also bit.ly/3xYz and hbl-help.com.")
    values = [u.value for u in ex.urls]
    assert "https://bisp8171.online/reg?id=5" in values
    assert "http://bit.ly/3xYz" in values
    assert "http://hbl-help.com/" in values
    assert next(u for u in ex.urls if "bit.ly" in u.value).attributes["shortener"] is True
    assert all(not u.attributes["defanged"] for u in ex.urls)


def test_sentence_typos_are_not_domains():
    assert extract("Thanks.Please call back.ok sir. Rs.500 only").urls == []


def test_refang():
    assert refang("hxxps://a[.]b(.)c{.}d[dot]e") == "https://a.b.c.d.e"


def test_iban_checksum():
    assert iban_checksum_valid(VALID_IBAN)
    assert iban_checksum_valid("pk36 scbl 0000 0011 2345 6702")
    assert not iban_checksum_valid("PK37SCBL0000001123456702")
    built = iban_with_checksum("PK", "MEZN0001230104567890")
    assert iban_checksum_valid(built) and built.startswith("PK")


def test_iban_extraction_validates_checksum():
    good = iban_with_checksum("PK", "HABB0012345678901234")
    ex = extract(f"Send to IBAN {good[:4]} {good[4:8]} {good[8:]} or PK00HABB0012345678901234")
    assert [i.value for i in ex.ibans] == [good]
    assert ex.ibans[0].attributes["bank"] == "HBL"
    assert ex.numbers == []  # IBAN digits are not phone numbers


def test_wallet_numbers_in_context():
    ex = extract(
        "Fee Easypaisa 0345-1234567 pe bhejein. JazzCash account: 03001234567. "
        "Helpline ke liye 0321-7654321 par call karein."
    )
    wallets = {w.value for w in ex.wallets}
    assert wallets == {"easypaisa:+923451234567", "jazzcash:+923001234567"}
    assert len(ex.phones) == 3


def test_bank_account_numbers_need_context():
    ex = extract("Account no 01234567890123 Meezan Bank mein jama karwayen")
    assert [a.value for a in ex.accounts] == ["01234567890123"]
    assert extract("Order 01234567890123 shipped").accounts == []


def test_email_and_telegram():
    ex = extract(
        "Email help@bisp-relief.com or join Telegram t.me/bispofficial, @EhsaasHelp2024 "
        "and t.me/+AbCdEfGhIjKl"
    )
    assert [e.value for e in ex.emails] == ["help@bisp-relief.com"]
    values = {t.value for t in ex.telegram}
    assert values == {"@bispofficial", "@ehsaashelp2024", "https://t.me/+AbCdEfGhIjKl"}
    handle = next(t for t in ex.telegram if t.value == "@ehsaashelp2024")
    assert handle.attributes["platform"] == "telegram"
    assert all("bisp-relief" not in u.value for u in ex.urls)


@pytest.mark.parametrize(
    "text,value",
    [
        ("Rs 25,000", "25000"),
        ("Rs.500 fee", "500"),
        ("PKR 1,500.50", "1500.50"),
        ("Rs 5 lakh", "500000"),
        ("50k rupees", "50000"),
        ("25000 روپے", "25000"),
        ("2 crore rupay", "20000000"),
    ],
)
def test_amounts(text, value):
    assert [a.value for a in extract(text).amounts] == [value]


def test_cnic_is_masked_and_never_stored_in_full():
    text = "Mera CNIC 35202-1234567-1 hai aur bhai ka shanakhti card 4210112345671"
    ex = extract(text)
    assert "1234567" not in ex.redacted_text
    assert "4210112345671" not in ex.redacted_text
    assert {c.value for c in ex.cnics} == {"35202-*******-*", "42101-*******-*"}
    assert "1234567" not in str(ex.as_dict())
    assert ex.numbers == []


def test_bare_13_digits_without_context_are_kept():
    redacted, cnics = redact("Tracking 1234567890123")
    assert cnics == [] and "1234567890123" in redacted


def test_card_numbers_and_otps_are_masked():
    redacted, _ = redact("Card 4111 1111 1111 1111, OTP is 482913, code: 5521")
    assert "411111******1111" in redacted
    assert "482913" not in redacted and "5521" not in redacted
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")


def test_otp_masking_keeps_phone_numbers():
    ex = extract("OTP batayen 0300-1234567 par")
    assert ex.numbers == ["+923001234567"]


def test_extra_numbers_come_first():
    ex = extract("He said he is from the bank", extra_numbers=["0300 7654321"])
    assert ex.numbers == ["+923007654321"]


def test_text_normalisation():
    assert clean("​OTP‌") == "OTP"
    assert fold("ٱپ كا اكاؤنٹ") == "اپ کا اکاونٹ"
    assert fold("L0TTERY winnnner") == "lottery winner"
    assert fold("Rs 500") == "rs 500"
