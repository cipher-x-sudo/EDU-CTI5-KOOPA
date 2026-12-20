"""Report HTML → text extraction (trafilatura with the built-in parser as fallback)."""

from koopa.modules.analyst.fetch import html_to_text

ARTICLE = """<html><head><title>FIN-PK phishing campaign</title></head><body>
<nav>Home About Contact Login</nav>
<article>
<h1>FIN-PK phishing campaign targets Pakistani banks</h1>
<p>Researchers observed a phishing campaign targeting customers of Pakistani banks at
hbl-secure-login.top and meezan-verify.example since January. The kit harvests OTP codes and
forwards them to a Telegram bot. Indicators include 198.51.100.10 and evil@example.com.</p>
<p>The operators rotate domains every few days and reuse the same landing page template. Victims
receive SMS messages that claim their account will be suspended unless they verify their CNIC.</p>
</article>
<footer>Copyright 2026 Example News</footer></body></html>"""


def test_html_to_text_extracts_article_and_title():
    text, title = html_to_text(ARTICLE)
    assert "phishing campaign" in text
    assert "hbl-secure-login.top" in text
    assert "Home About Contact Login" not in text
    assert title == "FIN-PK phishing campaign"


def test_html_to_text_fallback_on_minimal_html():
    text, title = html_to_text(
        "<html><head><title>T</title></head><body><p>Hello</p></body></html>"
    )
    assert "Hello" in text
    assert title == "T"
