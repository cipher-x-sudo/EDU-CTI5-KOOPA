"""Permutation engine: every type, determinism, bounds, IDNA validity."""

from collections import Counter

import idna
import pytest

from koopa.modules.exposure.permutations import (
    FUZZERS,
    PermutationConfig,
    generate,
    split_domain,
    to_ascii,
)


def kinds(domain: str, fuzzer: str, **kw) -> set[str]:
    cfg = PermutationConfig(max_candidates=100_000, fuzzers=(fuzzer,), **kw)
    return {p.domain for p in generate(domain, cfg)}


def test_every_type_is_produced():
    perms = generate("meezanbank.com", PermutationConfig(max_candidates=100_000))
    assert set(Counter(p.kind for p in perms)) == set(FUZZERS)


@pytest.mark.parametrize(
    ("fuzzer", "expected", "absent"),
    [
        ("addition", {"meezanbanka.com", "meezanbank1.com"}, set()),
        ("bitsquatting", {"meezanbanj.com", "eeezanbank.com"}, set()),  # k^1=j, m^8=e
        ("hyphenation", {"meezan-bank.com", "m-eezanbank.com"}, {"-meezanbank.com"}),
        ("insertion", {"meezanbnank.com", "mewezanbank.com"}, set()),
        ("omission", {"meezanbnk.com", "mezanbank.com"}, set()),
        ("repetition", {"meezanbankk.com", "meezzanbank.com"}, set()),
        ("replacement", {"meezanbanl.com", "neezanbank.com"}, set()),
        ("transposition", {"meezanbnak.com", "emezanbank.com"}, set()),
        ("vowel-swap", {"meezonbank.com", "miezanbank.com"}, set()),
        ("subdomain", {"meezan.bank.com", "m.eezanbank.com"}, set()),
    ],
)
def test_label_fuzzers(fuzzer, expected, absent):
    out = kinds("meezanbank.com", fuzzer)
    assert expected <= out
    assert not (absent & out)
    assert "meezanbank.com" not in out


def test_homoglyphs_latin_cyrillic_greek_and_multichar():
    out = kinds("meezanbank.com", "homoglyph")
    cyrillic_a = idna.encode("meezаnbank.com").decode()  # U+0430
    greek_o = idna.encode("bοok.com").decode()  # U+03BF
    assert cyrillic_a in out
    assert "rneezanbank.com" in out  # m -> rn
    assert "meezanbankcom" not in out
    assert greek_o in kinds("book.com", "homoglyph")
    assert "b0ok.com" in kinds("book.com", "homoglyph")
    assert "b00k.com" in kinds("book.com", "homoglyph")  # every occurrence swapped
    perms = generate("meezanbank.com", PermutationConfig(fuzzers=("homoglyph",)))
    idn = [p for p in perms if p.unicode]
    assert idn and all(p.domain.startswith("xn--") for p in idn)
    assert all(idna.decode(p.domain) == p.unicode for p in idn)


def test_tld_swap_handles_multi_label_suffixes():
    out = kinds("meezanbank.com.pk", "tld-swap")
    assert {"meezanbank.com", "meezanbank.pk", "meezanbank.net.pk"} <= out
    assert "meezanbank.com.pk" not in out
    custom = kinds("meezanbank.com", "tld-swap", tlds=("pk", "com.pk", "com"))
    assert custom == {"meezanbank.pk", "meezanbank.com.pk"}


def test_dictionary_combosquats():
    out = kinds("hbl.com.pk", "dictionary", dictionary=("login", "secure"), tlds=("com.pk",))
    assert out == {
        "hbl-login.com.pk",
        "login-hbl.com.pk",
        "hbllogin.com.pk",
        "loginhbl.com.pk",
        "hbl-secure.com.pk",
        "secure-hbl.com.pk",
        "hblsecure.com.pk",
        "securehbl.com.pk",
    }


def test_jazzcash_combosquat_examples():
    """Brand + common words (hyphen and concatenated) under .com."""
    domains = {
        p.domain
        for p in generate(
            "jazzcash.com.pk",
            PermutationConfig(
                max_candidates=50_000,
                fuzzers=("dictionary",),
                dictionary=("login", "pk"),
                tlds=("com", "com.pk"),
            ),
        )
    }
    assert "jazzcash-login.com" in domains
    assert "jazzcashpk.com" in domains


def test_deterministic_deduplicated_bounded():
    cfg = PermutationConfig(max_candidates=300)
    a, b = generate("meezanbank.com", cfg), generate("meezanbank.com", cfg)
    assert a == b
    assert len(a) == 300
    assert len({p.domain for p in a}) == 300
    # round-robin: a bounded run still covers every type
    assert set(Counter(p.kind for p in a)) == set(FUZZERS)
    assert generate("meezanbank.com", PermutationConfig(max_candidates=0)) == []


def test_all_candidates_are_idna_valid():
    for p in generate("meezanbank.com.pk", PermutationConfig(max_candidates=100_000)):
        assert p.domain == p.domain.lower() and p.domain.isascii()
        assert len(p.domain) <= 253
        for label in p.domain.split("."):
            assert 1 <= len(label) <= 63
            assert not label.startswith("-") and not label.endswith("-")
        idna.decode(p.domain)  # raises if invalid


def test_exclude_and_subdomain_input():
    cfg = PermutationConfig(fuzzers=("tld-swap",), tlds=("net", "org"), exclude={"meezanbank.net"})
    out = {p.domain for p in generate("login.meezanbank.com", cfg)}
    assert out == {"meezanbank.org"}  # the registered domain is permuted


def test_idn_input_and_validation():
    ace = idna.encode("mézanbank.com").decode()
    assert split_domain(ace) == (ace, "mézanbank", "com")
    assert to_ascii("ab--cd.com") is None
    assert to_ascii("-bad.com") is None
    assert to_ascii("a" * 64 + ".com") is None
    assert to_ascii("good.com") == ("good.com", None)
    assert to_ascii("bücher.de") == ("xn--bcher-kva.de", "bücher.de")
    for bad in ("not a domain", "com", "localhost", ""):
        with pytest.raises(ValueError):
            generate(bad)


def test_unknown_fuzzer_rejected():
    with pytest.raises(ValueError):
        PermutationConfig(fuzzers=("nope",))
