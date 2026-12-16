"""Enumerations shared by the data model, the pipeline and the API."""

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Module(StrEnum):
    """Intelligence modules. Every finding records which module produced it."""

    BRAND = "brand"
    IDENTITY = "identity"
    SURFACE = "surface"
    DARKWEB = "darkweb"
    FRAUD = "fraud"
    AI_THREATS = "ai_threats"
    CORE = "core"


class AssetType(StrEnum):
    """What a tenant protects (the Asset Registry)."""

    BRAND = "brand"  # brand name; attributes.aliases / attributes.keywords
    DOMAIN = "domain"  # official domain
    KEYWORD = "keyword"  # extra watch term
    MOBILE_APP = "mobile_app"  # package id; attributes.signing_cert_sha256
    SOCIAL_ACCOUNT = "social_account"  # official handle; attributes.platform
    PERSON = "person"  # VIP / employee name
    EMAIL_DOMAIN = "email_domain"
    IP_RANGE = "ip_range"  # CIDR
    PHONE_NUMBER = "phone_number"  # official helpline / UAN
    VENDOR = "vendor"  # third party; attributes.domains


class EntityType(StrEnum):
    """Graph entity types. Values follow STIX 2.1 names where STIX defines one."""

    # Observables (STIX cyber-observables)
    DOMAIN = "domain-name"
    URL = "url"
    IPV4 = "ipv4-addr"
    IPV6 = "ipv6-addr"
    EMAIL = "email-addr"
    FILE = "file"
    CERT = "x509-certificate"
    AUTONOMOUS_SYSTEM = "autonomous-system"
    USER_ACCOUNT = "user-account"
    # KOOPA extensions (exported as STIX custom observables)
    PHONE = "x-koopa-phone-number"
    MOBILE_APP = "x-koopa-mobile-app"
    SOCIAL_PROFILE = "x-koopa-social-profile"
    AI_MODEL = "x-koopa-ai-model"
    PACKAGE = "x-koopa-package"
    # STIX domain objects
    THREAT_ACTOR = "threat-actor"
    CAMPAIGN = "campaign"
    MALWARE = "malware"
    TOOL = "tool"
    ATTACK_PATTERN = "attack-pattern"
    VULNERABILITY = "vulnerability"
    INDICATOR = "indicator"
    IDENTITY = "identity"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class TLP(StrEnum):
    """Traffic Light Protocol 2.0 labels used on findings and exports."""

    CLEAR = "clear"
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber+strict"
    RED = "red"  # never exported (TAXII / STIX / MISP / CSV)


class CaseStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"
