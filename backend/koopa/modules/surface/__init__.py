"""Attack Surface: subdomains, live hosts, CVEs, email security, takeover candidates.

Migration branch ``8001`` / label ``surface``. Active scanning requires per-asset
authorisation (see :mod:`koopa.modules.surface.authz`).
"""

from koopa.modules.surface import (  # noqa: F401
    collectors,
    models,
)
