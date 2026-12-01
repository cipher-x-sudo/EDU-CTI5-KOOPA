"""Intelligence modules.

Each module is a sub-package ``koopa.modules.<name>`` that plugs into the CTI core:

* ``koopa/modules/<name>/__init__.py`` — imports its collectors so ``@register`` runs.
* ``koopa/modules/<name>/api.py`` (optional) — defines ``router: fastapi.APIRouter``;
  it is mounted automatically by ``koopa.main``. Use the prefix ``/v1/<name>``.
* Database tables (optional) — added through an Alembic revision with
  ``down_revision = "0001"`` and a module-specific revision id (see docs/MODULES.md).

Modules never import each other; they share data only through the core
(pipeline, graph, findings, event bus).
"""

import importlib
import logging
import pkgutil
from types import ModuleType

log = logging.getLogger("koopa.modules")


def discover() -> list[ModuleType]:
    """Import every module package and return them (sorted by name)."""
    found = []
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda i: i.name):
        if not info.ispkg:
            continue
        found.append(importlib.import_module(f"{__name__}.{info.name}"))
    return found


def routers() -> list:
    out = []
    for mod in discover():
        try:
            api = importlib.import_module(f"{mod.__name__}.api")
        except ModuleNotFoundError as exc:
            if exc.name != f"{mod.__name__}.api":
                raise
            continue
        router = getattr(api, "router", None)
        if router is not None:
            out.append(router)
    return out
