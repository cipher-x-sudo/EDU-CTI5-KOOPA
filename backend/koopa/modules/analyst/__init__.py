"""AI Analyst: threat reports → IOCs/TTPs/STIX, STIX export, Q&A over the graph, briefings.

The module has no collectors; its API (``koopa.modules.analyst.api``) is mounted
automatically. LLM features need the ``analyst`` extra and an Anthropic API key
(``KOOPA_ANTHROPIC_API_KEY``). See docs/modules/analyst.md.
"""
