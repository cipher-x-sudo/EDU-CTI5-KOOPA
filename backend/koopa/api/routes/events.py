from typing import Literal

from fastapi import APIRouter, Depends, Query

from koopa.api.deps import require
from koopa.api.schemas import EnqueueResult
from koopa.bus import publish_finding_change, publish_raw
from koopa.core.models.enums import Role
from koopa.core.pipeline.events import ProcessResult, RawEvent
from koopa.core.pipeline.processor import process_event
from koopa.db import tenant_session
from koopa.security import Principal

router = APIRouter(prefix="/v1/events", tags=["ingest"])


@router.post("", response_model=EnqueueResult | list[ProcessResult], status_code=202)
async def ingest(
    events: list[RawEvent],
    mode: Literal["async", "sync"] = Query("async"),
    principal: Principal = Depends(require(Role.ANALYST)),
):
    """Submit raw events from a collector.

    ``async`` (default) queues them on the event bus for the pipeline workers.
    ``sync`` processes them immediately and returns the results (small batches only).
    """
    if mode == "sync":
        results = []
        async with tenant_session(principal.tenant_id) as session:
            for ev in events[:100]:
                results.append(await process_event(session, principal.tenant_id, ev))
        # After commit: alert outbox for created / escalated / reopened findings.
        for res in results:
            if res.finding_id and res.change_kind:
                await publish_finding_change(principal.tenant_id, res.finding_id, res.change_kind)
        return results
    ids = [await publish_raw(principal.tenant_id, ev) for ev in events]
    return {"queued": len(ids), "ids": ids}
