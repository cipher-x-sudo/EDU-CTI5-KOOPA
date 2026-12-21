"""``koopa`` command-line tool: migrations, tenant bootstrap, API keys, worker."""

import argparse
import asyncio
import sys
from pathlib import Path

from sqlalchemy import select

from koopa.core.models import ApiKey, Tenant
from koopa.core.models.enums import Role
from koopa.db import admin_session
from koopa.security import generate_api_key
from koopa.workspaces import WorkspaceError, add_member, create_tenant, create_user

__all__ = ["create_api_key", "create_tenant", "migrate"]


def _alembic_root() -> Path:
    """Directory that contains ``alembic.ini`` and ``migrations/``.

    Editable checkouts keep them next to the ``koopa`` package; the Docker image
    installs the wheel into site-packages but still copies those paths to ``/app``.
    """
    here = Path(__file__).resolve().parent
    for candidate in (Path("/app"), here.parent, Path.cwd()):
        if (candidate / "alembic.ini").is_file() and (candidate / "migrations").is_dir():
            return candidate
    return here.parent


def migrate(url: str | None = None) -> None:
    from alembic import command
    from alembic.config import Config

    root = _alembic_root()
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    if url:
        cfg.attributes["url"] = url
    command.upgrade(cfg, "heads")


async def create_api_key(slug: str, name: str, role: Role) -> str:
    async with admin_session() as s:
        tenant = (await s.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
        if tenant is None:
            raise SystemExit(f"tenant not found: {slug}")
        key, prefix, digest = generate_api_key()
        s.add(
            ApiKey(tenant_id=tenant.id, name=name, prefix=prefix, key_hash=digest, role=role.value)
        )
    return key


async def _create_user_cli(
    email: str, name: str, platform_admin: bool, slug: str | None, role: str
) -> str | None:
    tenant_id = None
    if slug:
        async with admin_session() as s:
            tenant = (
                await s.execute(select(Tenant).where(Tenant.slug == slug))
            ).scalar_one_or_none()
        if tenant is None:
            raise WorkspaceError(f"tenant not found: {slug}")
        tenant_id = tenant.id
    user, temp = await create_user(email, name=name, platform_admin=platform_admin)
    if tenant_id:
        await add_member(user.id, tenant_id, Role(role))
    return temp


async def telegram_login() -> None:
    """Interactive Telethon login (phone + code); prints a StringSession for .env."""
    import os

    from telethon import TelegramClient
    from telethon.sessions import StringSession

    api_id = os.environ.get("KOOPA_TELEGRAM_API_ID")
    api_hash = os.environ.get("KOOPA_TELEGRAM_API_HASH")
    if not api_id or not api_hash:
        raise SystemExit("set KOOPA_TELEGRAM_API_ID and KOOPA_TELEGRAM_API_HASH in .env first")
    async with TelegramClient(StringSession(), int(api_id), api_hash) as client:
        me = await client.get_me()
        print(f"logged in as @{me.username or me.id}", file=sys.stderr)
        print("Put this line in .env (keep it secret, it is a login):", file=sys.stderr)
        print(f"KOOPA_TELEGRAM_SESSION={client.session.save()}")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="koopa")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="apply database migrations")
    t = sub.add_parser("create-tenant", help="create a tenant")
    t.add_argument("--name", required=True)
    t.add_argument("--slug", required=True)
    k = sub.add_parser("create-api-key", help="create an API key for a tenant")
    k.add_argument("--tenant", required=True, help="tenant slug")
    k.add_argument("--name", default="default")
    k.add_argument("--role", choices=[r.value for r in Role], default=Role.ADMIN.value)
    u = sub.add_parser("create-user", help="create a dashboard user (email + password)")
    u.add_argument("--email", required=True)
    u.add_argument("--name", default="")
    u.add_argument("--platform-admin", action="store_true", help="may create/delete workspaces")
    u.add_argument("--tenant", default=None, help="add to this workspace (slug)")
    u.add_argument("--role", choices=[r.value for r in Role], default=Role.ADMIN.value)
    sub.add_parser("worker", help="run a pipeline worker")
    sub.add_parser("scheduler", help="run the collector scheduler")
    sub.add_parser("notifier", help="run the alert notifier")
    coll = sub.add_parser("collectors", help="collector utilities")
    coll_sub = coll.add_subparsers(dest="collectors_cmd")
    coll_sub.add_parser("list", help="list registered collectors (default)")
    coll_du = coll_sub.add_parser(
        "disable-unready",
        help="disable optional collectors that are not configured",
    )
    coll_du.add_argument("--tenant", default=None, help="tenant slug (default: all tenants)")
    rc = sub.add_parser("run-collector", help="run a collector once for a tenant")
    rc.add_argument("name")
    rc.add_argument("--tenant", required=True, help="tenant slug")
    rc.add_argument("--limit", type=int, default=None)
    rc.add_argument("--config", default="{}", help="JSON config for the collector")
    vc = sub.add_parser(
        "verify-collectors",
        help="verify collectors against live sources or recorded fixtures",
    )
    vc.add_argument("--tenant", default="verify-hbl", help="tenant slug")
    vc.add_argument("--brand", default="HBL", help="test brand name")
    vc.add_argument(
        "--domains",
        default="hbl.com,hblibank.com.pk",
        help="comma-separated official domains",
    )
    vc.add_argument("--only", action="append", default=None, help="collector or helper name")
    vc.add_argument("--live", action="store_true", help="hit real network sources")
    vc.add_argument("--record", action="store_true", help="save trimmed fixtures")
    vc.add_argument(
        "--ingest",
        action="store_true",
        help="persist findings (default: dry-run acceptance only)",
    )
    vc.add_argument(
        "--output",
        default="scratch/verify-collectors",
        help="directory for JSON/text report",
    )
    sub.add_parser(
        "telegram-login",
        help="log in to Telegram once and print KOOPA_TELEGRAM_SESSION (interactive)",
    )
    du = sub.add_parser(
        "disable-unready-collectors",
        help="disable optional collectors that are not configured for each tenant",
    )
    du.add_argument("--tenant", default=None, help="tenant slug (default: all tenants)")
    args = p.parse_args(argv)

    if args.cmd == "migrate":
        migrate()
    elif args.cmd == "create-tenant":
        tenant = asyncio.run(create_tenant(args.name, args.slug))
        print(f"tenant {tenant.slug} created: {tenant.id}")
    elif args.cmd == "create-api-key":
        key = asyncio.run(create_api_key(args.tenant, args.name, Role(args.role)))
        print("API key (shown once, store it safely):", file=sys.stderr)
        print(key)
    elif args.cmd == "create-user":
        try:
            temp = asyncio.run(
                _create_user_cli(args.email, args.name, args.platform_admin, args.tenant, args.role)
            )
        except WorkspaceError as exc:
            raise SystemExit(str(exc)) from exc
        print("temporary password (shown once; change it at first sign-in):", file=sys.stderr)
        print(temp)
    elif args.cmd == "telegram-login":
        asyncio.run(telegram_login())
    elif args.cmd == "worker":
        from koopa.worker import main as worker_main

        worker_main()
    elif args.cmd == "scheduler":
        from koopa.scheduler import main as scheduler_main

        scheduler_main()
    elif args.cmd == "notifier":
        from koopa.alerts.notifier import main as notifier_main

        notifier_main()
    elif args.cmd == "collectors":
        subcmd = getattr(args, "collectors_cmd", None)
        if subcmd in (None, "list"):
            from koopa.collectors import registry
            from koopa.modules import discover

            discover()
            for name, cls in sorted(registry().items()):
                print(f"{name:32} {cls.module.value:12} {cls.schedule or 'streaming'}")
        elif subcmd == "disable-unready":
            from koopa.collectors.readiness import OPTIONAL_UNTIL_READY, collector_need
            from koopa.core.models import CollectorSchedule
            from koopa.db import tenant_session
            from koopa.scheduler.service import ensure_schedules, tenant_assets_snapshot

            async def _disable_unready() -> tuple[int, int]:
                disabled = 0
                tenants_seen = 0
                async with admin_session() as s:
                    q = select(Tenant)
                    if args.tenant:
                        q = q.where(Tenant.slug == args.tenant)
                    tenants = (await s.execute(q)).scalars().all()
                if args.tenant and not tenants:
                    raise SystemExit(f"tenant not found: {args.tenant}")
                for tenant in tenants:
                    tenants_seen += 1
                    async with tenant_session(tenant.id) as session:
                        await ensure_schedules(session, tenant.id)
                        assets = await tenant_assets_snapshot(session)
                        rows = (
                            (
                                await session.execute(
                                    select(CollectorSchedule).where(
                                        CollectorSchedule.collector_name.in_(OPTIONAL_UNTIL_READY)
                                    )
                                )
                            )
                            .scalars()
                            .all()
                        )
                        for row in rows:
                            need = collector_need(
                                row.collector_name,
                                config=dict(row.config or {}),
                                assets=assets,
                            )
                            if need is not None and row.enabled:
                                row.enabled = False
                                disabled += 1
                return tenants_seen, disabled

            seen, n = asyncio.run(_disable_unready())
            print(f"tenants: {seen}, collectors disabled: {n}")
        else:
            raise SystemExit(f"unknown collectors command: {subcmd}")
    elif args.cmd == "run-collector":
        import json

        from koopa.collectors.runner import run_collector, tenant_id_for

        async def _run() -> int:
            tid = await tenant_id_for(args.tenant)
            return await run_collector(args.name, tid, json.loads(args.config), args.limit)

        print(f"published {asyncio.run(_run())} events")
    elif args.cmd == "disable-unready-collectors":
        from koopa.collectors.readiness import OPTIONAL_UNTIL_READY, collector_need
        from koopa.core.models import CollectorSchedule
        from koopa.db import tenant_session
        from koopa.scheduler.service import ensure_schedules, tenant_assets_snapshot

        async def _disable() -> tuple[int, int]:
            disabled = 0
            tenants_seen = 0
            async with admin_session() as s:
                q = select(Tenant)
                if args.tenant:
                    q = q.where(Tenant.slug == args.tenant)
                tenants = (await s.execute(q)).scalars().all()
            if args.tenant and not tenants:
                raise SystemExit(f"tenant not found: {args.tenant}")
            for tenant in tenants:
                tenants_seen += 1
                async with tenant_session(tenant.id) as session:
                    await ensure_schedules(session, tenant.id)
                    assets = await tenant_assets_snapshot(session)
                    rows = (
                        (
                            await session.execute(
                                select(CollectorSchedule).where(
                                    CollectorSchedule.collector_name.in_(OPTIONAL_UNTIL_READY)
                                )
                            )
                        )
                        .scalars()
                        .all()
                    )
                    for row in rows:
                        need = collector_need(
                            row.collector_name,
                            config=dict(row.config or {}),
                            assets=assets,
                        )
                        if need is not None and row.enabled:
                            row.enabled = False
                            disabled += 1
            return tenants_seen, disabled

        seen, n = asyncio.run(_disable())
        print(f"tenants: {seen}, collectors disabled: {n}")
    elif args.cmd == "verify-collectors":
        from koopa.verify import VerifyOptions, run_verify
        from koopa.verify.harness import format_table

        opts = VerifyOptions(
            tenant=args.tenant,
            brand=args.brand,
            domains=[d.strip() for d in args.domains.split(",") if d.strip()],
            only=args.only,
            live=args.live,
            record=args.record,
            ingest=args.ingest,
            output_dir=Path(args.output),
        )
        rows = asyncio.run(run_verify(opts))
        print(format_table(rows))
        print(f"\nreport: {opts.output_dir / 'report.json'}", file=sys.stderr)


if __name__ == "__main__":
    main()
