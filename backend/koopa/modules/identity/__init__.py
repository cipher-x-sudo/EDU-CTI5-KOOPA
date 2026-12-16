"""Identity Exposure: stealer logs, Hudson Rock OSINT, GitHub secret search.

See docs/modules/identity.md. Migration branch ``6001`` / label ``identity``.
"""

from koopa.modules.identity import (  # noqa: F401
    collectors,  # registers collectors
    models,  # registers ORM tables
)
