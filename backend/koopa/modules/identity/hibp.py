"""Have I Been Pwned integration (stub — always not configured)."""

from koopa.collectors import NotConfigured


class HIBPClient:
    """Placeholder client; production HIBP is intentionally disabled."""

    async def breached_emails(self, email: str) -> list[dict]:
        raise NotConfigured("identity.hibp: HIBP integration is not configured in KOOPA")

    async def breaches_for_domain(self, domain: str) -> list[dict]:
        raise NotConfigured("identity.hibp: HIBP integration is not configured in KOOPA")


def client() -> HIBPClient:
    return HIBPClient()
