"""OnionSearch CLI wrapper (GPL-3.0, https://github.com/megadose/OnionSearch).

Runs the external ``onionsearch`` process through a Tor SOCKS proxy and parses its CSV
output (engine, link, domain). No OnionSearch code is copied into KOOPA.
"""

from __future__ import annotations

import asyncio
import csv
import io
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class OnionHit:
    engine: str
    link: str
    domain: str = ""


def parse_onionsearch_csv(text: str) -> list[OnionHit]:
    """Parse OnionSearch CSV rows; skip headers and non-http links."""
    out: list[OnionHit] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        engine, link = row[0].strip(), row[1].strip()
        if not engine or engine.lower() == "engine":
            continue
        if not link.startswith(("http://", "https://")):
            continue
        domain = row[2].strip() if len(row) > 2 else ""
        out.append(OnionHit(engine=engine, link=link, domain=domain))
    return out


class OnionSearchRunner:
    def __init__(
        self,
        binary: str = "onionsearch",
        *,
        proxy: str = "127.0.0.1:9050",
        limit: int = 1,
        timeout: float = 120.0,
    ):
        self.binary = binary
        self.proxy = proxy
        self.limit = limit
        self.timeout = timeout

    def available(self) -> bool:
        return bool(shutil.which(self.binary) or Path(self.binary).is_file())

    async def search(self, query: str) -> list[OnionHit]:
        if not self.available():
            raise FileNotFoundError(f"onionsearch not found: {self.binary}")
        with tempfile.TemporaryDirectory(prefix="koopa-onionsearch-") as tmp:
            out_file = Path(tmp) / "out.csv"
            cmd = [
                self.binary,
                query,
                "--proxy",
                self.proxy,
                "--limit",
                str(self.limit),
                "--output",
                str(out_file),
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=tmp,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                _, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                raise TimeoutError(f"onionsearch timed out after {self.timeout}s") from None
            if not out_file.is_file():
                tail = (stderr or b"").decode("utf-8", errors="ignore").strip()[-300:]
                raise RuntimeError(f"onionsearch exited {proc.returncode} without output: {tail}")
            text = out_file.read_text(encoding="utf-8", errors="ignore")
        return parse_onionsearch_csv(text)
