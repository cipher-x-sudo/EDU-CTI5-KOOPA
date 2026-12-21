"""KOOPA API gateway."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from koopa import __version__
from koopa.api.routes import (
    alerts,
    assets,
    auth,
    cases,
    collectors,
    events,
    findings,
    graph,
    health,
    takedowns,
    workspaces,
)
from koopa.modules import routers as module_routers
from koopa.sharing import api as sharing_api
from koopa.sharing import taxii as taxii_api

DASHBOARD_DIR = Path(__file__).parent / "dashboard" / "static"


def create_app() -> FastAPI:
    app = FastAPI(
        title="KOOPA API",
        version=__version__,
        description="AI-powered unified threat intelligence — CTI core API.",
    )
    for r in (
        health.router,
        auth.router,
        workspaces.router,
        assets.router,
        events.router,
        findings.router,
        cases.router,
        graph.router,
        collectors.router,
        alerts.router,
        takedowns.router,
        sharing_api.router,
        taxii_api.router,
    ):
        app.include_router(r)
    for r in module_routers():
        app.include_router(r)

    # Web dashboard: a static single-page app that talks to the API above.
    app.mount("/app", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse("/app/")

    return app


app = create_app()
