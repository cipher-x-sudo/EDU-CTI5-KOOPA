"""Triage module: explainable URL, email (.eml) and IOC lookup/enrichment.

Importing the package registers ``triage.auto`` (triages new domain/URL findings).
"""

from koopa.modules.triage import collectors  # noqa: F401  (registers collectors)
