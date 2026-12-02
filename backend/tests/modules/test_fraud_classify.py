"""Scam classifier on realistic English, Urdu and Roman-Urdu messages (pure, offline)."""

import pytest

from koopa.modules.fraud.classify import CUES, LABELS, SCAM_THRESHOLD, classify, detect_language

SCAMS = [
    # English
    (
        "Congratulations! You have won Rs 50,000 in the Jeeto Pakistan lucky draw. "
        "Call 0300-1234567 now to claim your prize.",
        "prize-lottery",
        "en",
    ),
    (
        "Dear customer, your account has been blocked due to incomplete KYC. Update your CNIC "
        "immediately at hxxp://meezan-kyc[.]top otherwise it will be closed.",
        "account-block-kyc",
        "en",
    ),
    (
        "Your TCS parcel is on hold due to incomplete address. Pay customs fee Rs 350 at "
        "tcs-redeliver.xyz within 24 hours.",
        "delivery-parcel",
        "en",
    ),
    (
        "Invest 10000 and get 30% monthly profit guaranteed. USDT trading, join t.me/fastprofitpk",
        "job-investment",
        "en",
    ),
    (
        "This is the fraud department of your bank speaking. Please tell me the 6 digit code "
        "you just received to stop the transaction.",
        "otp-theft",
        "en",
    ),
    # Roman Urdu
    (
        "Mubarak ho! Aap ka BISP 8171 ki taraf se 25000 ka inaam nikla hai. Raqam lene ke "
        "liye apna CNIC aur code batayen.",
        "govt-aid",
        "ur-Latn",
    ),
    (
        "Aap ka account block ho gaya hai, biometric verification ke liye abhi call karein "
        "0311-2223334",
        "account-block-kyc",
        "ur-Latn",
    ),
    (
        "Main HBL head office se bol raha hoon, aap ke mobile pe jo code aya hai woh "
        "jaldi bata dein warna card band ho jayega",
        "otp-theft",
        "ur-Latn",
    ),
    (
        "Ghar baithe online job karein, daily profit 3000 rs. Registration fee sirf 500, "
        "WhatsApp pe rabta karein 0345-1234567",
        "job-investment",
        "ur-Latn",
    ),
    (
        "Bhai galti se aap ke number pe 5000 ka balance chala gaya hai, please wapis kar dein",
        "romance-other",
        "ur-Latn",
    ),
    (
        "Ehsaas kafalat program ki qist 12000 aap ke naam aa gayi hai. Fori 8171 pe message karein",
        "govt-aid",
        "ur-Latn",
    ),
    (
        "Sir main State Bank complaint cell se baat kar raha hoon, aap ki ATM card ki OTP "
        "share kar dein",
        "otp-theft",
        "ur-Latn",
    ),
    # Urdu script
    (
        "مبارک ہو! آپ کا نمبر لکی ڈرا میں نکل آیا ہے، انعام حاصل کرنے کے لیے رابطہ کریں",
        "prize-lottery",
        "ur",
    ),
    (
        "آپ کا اکاؤنٹ بند کر دیا گیا ہے۔ فوری طور پر بائیو میٹرک تصدیق کے لیے رابطہ کریں",
        "account-block-kyc",
        "ur",
    ),
    ("بینظیر انکم سپورٹ پروگرام کی طرف سے آپ کو 25000 روپے کی امداد ملی ہے", "govt-aid", "ur"),
    ("آپ کے موبائل پر آنے والا کوڈ ہمیں بتائیں ورنہ سم بند ہو جائے گی", "otp-theft", "ur"),
    ("گھر بیٹھے روزانہ 5000 روپے کمائی کریں، منافع کی گارنٹی", "job-investment", "ur"),
]

BENIGN = [
    "Your OTP for login is 4821. Do not share it with anyone. Meezan Bank will never ask for it.",
    "Apna OTP kisi ko na batayen. Bank kabhi bhi OTP nahi mangta.",
    "Kal office mein meeting 3 baje hai, report le kar aana",
    "Your Daraz order has been delivered. Thank you for shopping.",
    "Hi, are we still on for dinner tonight?",
    "Assalam o alaikum, Ammi ki tabiyat kaisi hai?",
    "Your account statement for November is ready. Login to internet banking to view.",
    "Please call our helpline 111-111-425 for any queries about your credit card.",
    "Rs 2,500 debited from your account for electricity bill. Avl bal Rs 10,000.",
    "کل شام کو کھانے پر آ جائیں، امی نے بلایا ہے",
    "اپنا او ٹی پی کسی کو نہ بتائیں۔ بینک کبھی بھی آپ سے کوڈ نہیں مانگتا",
]


@pytest.mark.parametrize("text,label,language", SCAMS)
def test_scams_are_detected(text, label, language):
    c = classify(text)
    assert c.label == label, (c.label, c.label_scores)
    assert c.score >= SCAM_THRESHOLD
    assert c.language == language
    assert any(cue["label"] == label for cue in c.cues)  # explainable


@pytest.mark.parametrize("text", BENIGN)
def test_benign_messages(text):
    c = classify(text)
    assert c.label is None, (c.score, c.cues)
    assert c.score < SCAM_THRESHOLD


def test_obfuscated_spelling():
    c = classify("C0ngratulati0ns!!! L0TTERY winnnner, inaaam claim karein")
    assert c.label == "prize-lottery"
    c = classify("apna O.T.P batayein")
    assert c.label == "otp-theft"


def test_zero_width_characters_do_not_hide_keywords():
    assert classify("Your acc​ount is bl‌ocked, update K‍YC now").label == ("account-block-kyc")


def test_indicators_raise_the_score():
    text = "Lucky draw winner, contact us"
    plain = classify(text).score
    boosted = classify(text, {"phones": 1, "urls": 1, "accounts": 1}).score
    assert boosted > plain


def test_cue_output_is_explainable():
    c = classify("BISP inaam 25000, abhi fee bhejein")
    ids = {cue["id"] for cue in c.cues}
    assert {"govt.bisp", "prize.inaam", "generic.urgency"} <= ids
    assert all(cue["match"] for cue in c.cues if cue["label"] != "indicator")
    assert set(c.label_scores) <= set(LABELS)


def test_language_detection():
    assert detect_language("Your account is blocked") == "en"
    assert detect_language("aap ka account block ho gaya hai") == "ur-Latn"
    assert detect_language("آپ کا اکاؤنٹ بند ہو گیا ہے") == "ur"
    assert detect_language("آپ کا account block ہو گیا ہے") == "mixed"
    assert detect_language("0300 1234567") == "unknown"


def test_lexicon_is_well_formed():
    ids = [c.id for c in CUES]
    assert len(ids) == len(set(ids))
    for cue in CUES:
        assert cue.label in (*LABELS, "generic", "negative")
        assert 0 < cue.weight < 1
        cue.compiled()
    assert {c.label for c in CUES} >= set(LABELS)
