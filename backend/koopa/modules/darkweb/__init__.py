"""Dark Web: ransomware leak-site metadata, onion indexes (Tor optional), Telegram chatter.

See docs/modules/darkweb.md. Migration branch ``7001`` / label ``darkweb``.
Safety: never download dumps. The only image kept is the tracker's public screenshot
of the leak post (darkweb.inspect, ransomware.live hosts only).
"""

from koopa.modules.darkweb import (  # noqa: F401
    collectors,  # registers collectors
    models,  # registers ORM tables
)
