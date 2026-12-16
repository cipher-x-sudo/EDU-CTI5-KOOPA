"""Dark Web: ransomware leak-site metadata, onion indexes (Tor optional), Telegram chatter.

See docs/modules/darkweb.md. Migration branch ``7001`` / label ``darkweb``.
Safety: metadata only — never download dumps, never store screenshots of victim PII.
"""

from koopa.modules.darkweb import (  # noqa: F401
    collectors,  # registers collectors
    models,  # registers ORM tables
)
