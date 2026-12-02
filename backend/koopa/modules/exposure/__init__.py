"""Exposure Intelligence: lookalike domains, CT monitoring and phishing-page analysis.

Importing the package registers its collectors (``exposure.typosquat``,
``exposure.ct-stream``, ``exposure.page-check``). See docs/modules/exposure.md.
"""

from koopa.modules.exposure import collectors  # noqa: F401  (registers collectors)
