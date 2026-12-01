"""KOOPA API gateway."""

from fastapi import FastAPI

from koopa import __version__
from koopa.api.routes import assets, cases, events, findings, graph, health
from koopa.modules import routers as module_routers


def create_app() -> FastAPI:
    app = FastAPI(
        title="KOOPA API",
        version=__version__,
        description="AI-powered unified threat intelligence — CTI core API.",
    )
    for r in (
        health.router,
        assets.router,
        events.router,
        findings.router,
        cases.router,
        graph.router,
    ):
        app.include_router(r)
    for r in module_routers():
        app.include_router(r)
    return app


app = create_app()
