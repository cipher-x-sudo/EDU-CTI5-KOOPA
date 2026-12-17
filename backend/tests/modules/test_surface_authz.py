"""Attack Surface scan authorisation helpers."""

import uuid

import pytest

from koopa.modules.surface.authz import (
    ATTESTATION,
    NotAuthorized,
    filter_authorized,
    host_in_authorized_scope,
    is_scan_authorized,
    require_active_auth,
)


def test_filter_authorized_and_host_scope():
    assets = [
        {
            "id": "1",
            "type": "domain",
            "value": "demobank.com.pk",
            "attributes": {"scan_authorized": True},
        },
        {
            "id": "2",
            "type": "ip_range",
            "value": "203.0.113.0/24",
            "attributes": {"scan_authorized": True},
        },
        {"id": "3", "type": "brand", "value": "Demo Bank", "attributes": {"scan_authorized": True}},
    ]
    authorized = filter_authorized(assets)
    assert len(authorized) == 2
    assert all(is_scan_authorized(a) for a in authorized)

    assert host_in_authorized_scope("portal.demobank.com.pk", ["203.0.113.10"], authorized)
    assert host_in_authorized_scope("x", ["203.0.113.50"], authorized)
    assert not host_in_authorized_scope("evil.example", ["192.0.2.1"], authorized)


def test_require_active_auth_raises():
    with pytest.raises(NotAuthorized, match="not authorised"):
        require_active_auth(
            [{"type": "domain", "value": "a.com", "attributes": {}}], operation="http-probe"
        )


def test_attestation_constant():
    assert "authorised to test" in ATTESTATION.lower()


def test_ip_range_asset_id_ignored():
    assets = [
        {
            "id": str(uuid.uuid4()),
            "type": "domain",
            "value": "hbl.com",
            "attributes": {"scan_authorized": True},
        }
    ]
    assert host_in_authorized_scope("sub.hbl.com", [], assets)
