from koopa.sharing.misp import _attr, _bmp


def test_misp_text_drops_emoji_for_utf8mb3():
    assert _bmp("💰 Free cash — JazzCash ✓") == " Free cash — JazzCash ✓"
    assert _attr("domain", "x.test", comment="💰 promo")["comment"] == " promo"
