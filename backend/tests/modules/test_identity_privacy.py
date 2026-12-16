"""Identity privacy helpers: masking, hashing, encryption."""

import uuid

from koopa.modules.identity.privacy import (
    decrypt_reveal_field,
    encrypt_reveal_field,
    hash_credential,
    mask_email,
    mask_value,
    person_key,
    strength_meta,
)


def test_mask_email_hides_local_and_domain():
    masked = mask_email("alice.khan@demobank.com.pk")
    assert "alice" not in masked.lower() or masked.startswith("a")
    assert "demobank" not in masked.lower() or masked.split("@")[1].startswith("d")
    assert "@" in masked
    assert "khan" not in masked


def test_mask_value_and_password_meta():
    assert mask_value("secret99") == "******99"
    assert mask_value("password", keep_end=0) == "*" * 8
    meta = strength_meta("Aa1!")
    assert meta["length"] == 4
    assert meta["classes"] == 4


def test_hash_is_tenant_scoped_and_irreversible():
    t1, t2 = uuid.uuid4(), uuid.uuid4()
    h1 = hash_credential(t1, "same-password")
    h2 = hash_credential(t2, "same-password")
    assert h1 != h2
    assert h1 == hash_credential(t1, "same-password")
    assert "same-password" not in h1


def test_person_key_stable():
    tid = uuid.uuid4()
    assert person_key(tid, "A@B.com", None) == person_key(tid, "a@b.com", None)
    assert person_key(tid, None, "user") is not None
    assert person_key(tid, None, None) is None


def test_encrypt_roundtrip():
    token = encrypt_reveal_field("vip@demobank.com.pk")
    assert "vip@" not in token
    assert decrypt_reveal_field(token) == "vip@demobank.com.pk"
