import asyncio
import logging
import os
from collections import deque
from pathlib import Path

import uvicorn

from .config_parser import parse_awg_config
from .lists import ListManager
from .monitor import ServiceMonitor
from .router_engine import RouterEngine
from .web import create_app


class MemoryLogHandler(logging.Handler):
    def __init__(self, buf: deque[str]) -> None:
        super().__init__()
        self._buf = buf

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._buf.append(self.format(record))
        except Exception:
            pass


log_buffer: deque[str] = deque(maxlen=120)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
_mem_handler = MemoryLogHandler(log_buffer)
_mem_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
logging.getLogger().addHandler(_mem_handler)

logger = logging.getLogger(__name__)


async def _lists_loop(engine: RouterEngine, lists: ListManager, monitor: ServiceMonitor) -> None:
    while True:
        await asyncio.sleep(6 * 3600)
        try:
            direct_cidrs, vpn_cidrs = await lists.build_sets()
            if engine.is_running:
                engine.apply_sets(direct_cidrs, vpn_cidrs)
        except Exception as exc:
            logger.warning("Scheduled list refresh failed: %s", exc)
            await monitor.send_tg_alert(f"⚠️ <b>AWG-Router:</b> ошибка обновления списков GitHub: <code>{exc}</code>")


async def _fast_dns_loop(engine: RouterEngine, lists: ListManager) -> None:
    while True:
        await asyncio.sleep(600)
        try:
            updated = await lists.refresh_fast_domains()
            if updated and engine.is_running:
                direct_cidrs, vpn_cidrs = updated
                engine.apply_sets(direct_cidrs, vpn_cidrs)
        except Exception as exc:
            logger.debug("Fast DNS refresh warning: %s", exc)


async def _monitor_loop(monitor: ServiceMonitor) -> None:
    await asyncio.sleep(5)
    while True:
        try:
            await monitor.run_checks()
        except Exception as exc:
            logger.warning("Monitor check failed: %s", exc)
        await asyncio.sleep(120)


async def main() -> None:
    data_dir = Path(os.environ.get("DATA_DIR", "/app/data"))
    data_dir.mkdir(parents=True, exist_ok=True)

    web_port = int(os.environ.get("WEB_PORT", "8010"))
    web_user = os.environ.get("WEB_USER", "admin")
    web_password = os.environ.get("WEB_PASSWORD", "admin")
    tg_token = os.environ.get("TG_BOT_TOKEN") or None
    tg_chat_id = os.environ.get("TG_CHAT_ID") or None

    engine = RouterEngine(data_dir=data_dir)
    lists = ListManager(data_dir=data_dir)
    monitor = ServiceMonitor(
        engine=engine, lists=lists, data_dir=data_dir, tg_token=tg_token, tg_chat_id=tg_chat_id
    )

    raw_cfg_path = data_dir / "tunnel_input.txt"
    if raw_cfg_path.exists():
        try:
            parsed = parse_awg_config(raw_cfg_path.read_text(encoding="utf-8"))
            await engine.start(parsed)
            direct_cidrs, vpn_cidrs = await lists.build_sets()
            engine.apply_sets(direct_cidrs, vpn_cidrs)
        except Exception as exc:
            logger.exception("Auto-start tunnel failed: %s", exc)
            await monitor.send_tg_alert(f"🔴 <b>AWG-Router:</b> не удалось поднять туннель при старте: <code>{exc}</code>")

    app = create_app(
        engine=engine,
        lists=lists,
        monitor=monitor,
        data_dir=data_dir,
        web_user=web_user,
        web_password=web_password,
        log_buffer=log_buffer,
    )

    bg_tasks = [
        asyncio.create_task(_lists_loop(engine, lists, monitor)),
        asyncio.create_task(_fast_dns_loop(engine, lists)),
        asyncio.create_task(_monitor_loop(monitor)),
    ]

    config = uvicorn.Config(app, host="0.0.0.0", port=web_port, log_level="info")
    server = uvicorn.Server(config)
    try:
        await server.serve()
    finally:
        for t in bg_tasks:
            t.cancel()
        await engine.stop()


if __name__ == "__main__":
    asyncio.run(main())
