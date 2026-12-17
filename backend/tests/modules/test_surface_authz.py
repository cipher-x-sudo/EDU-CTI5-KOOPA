"""Attack Surface scan authorisation helpers."""

import uuid

import pytest

from koopa.modules.surface.authz import (
    ATTESTATION,
    NotAuthorized,
    active_scan_allowed,
    authorized_targets,
    cname_targets_third_party,
    filter_authorized,
    host_in_authorized_scope,
    is_scan_authorized,
    require_active_auth,
    strip_scan_authorization,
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


def test_strip_scan_authorization():
    cleaned = strip_scan_authorization(
        {
            "scan_authorized": True,
            "scan_authorized_at": "2026-01-01",
            "scan_attestation": ATTESTATION,
            "note": "keep",
        }
    )
    assert cleaned == {"note": "keep"}


def test_authorized_targets_filters_unauthorised_root():
    authorized = [
        {
            "type": "domain",
            "value": "demobank.com.pk",
            "attributes": {"scan_authorized": True},
        }
    ]
    hosts = [
        {
            "fqdn": "portal.demobank.com.pk",
            "root_domain": "demobank.com.pk",
            "addresses": ["203.0.113.10"],
            "cname_chain": [],
        },
        {
            "fqdn": "www.otherbank.com",
            "root_domain": "otherbank.com",
            "addresses": ["198.51.100.1"],
            "cname_chain": [],
        },
    ]
    urls = authorized_targets(hosts, authorized)
    assert urls == ["https://portal.demobank.com.pk"]


def test_third_party_cname_passive_only_unless_ip_range():
    domain_only = [
        {
            "type": "domain",
            "value": "demobank.com.pk",
            "attributes": {"scan_authorized": True},
        }
    ]
    assert cname_targets_third_party(["pages.github.io"], ["demobank.com.pk"])
    assert not active_scan_allowed(
        fqdn="pages.demobank.com.pk",
        root_domain="demobank.com.pk",
        addresses=["203.0.113.22"],
        cname_chain=["pages.github.io"],
        authorized=domain_only,
    )
    with_range = domain_only + [
        {
            "type": "ip_range",
            "value": "203.0.113.0/24",
            "attributes": {"scan_authorized": True},
        }
    ]
    assert active_scan_allowed(
        fqdn="pages.demobank.com.pk",
        root_domain="demobank.com.pk",
        addresses=["203.0.113.22"],
        cname_chain=["pages.github.io"],
        authorized=with_range,
    )
    urls = authorized_targets(
        [
            {
                "fqdn": "pages.demobank.com.pk",
                "root_domain": "demobank.com.pk",
                "addresses": ["203.0.113.22"],
                "cname_chain": ["pages.github.io"],
            }
        ],
        domain_only,
    )
    assert urls == []
