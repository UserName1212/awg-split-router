import asyncio
import html
import logging
import subprocess
import time
from datetime import datetime, timezone

import aiohttp

from .router_engine import IFACE, RouterEngine

logger = logging.getLogger(__name__)

TEST_TARGETS = [
    {"id": "tg_api", "name": "Telegram Bot API (api.telegram.org)", "url": "https://api.telegram.org", "route": "VPN"},
    {"id": "tg_mtproto", "name": "Telegram MTProto (149.154.167.50:443)", "tcp": ("149.154.167.50", 443), "route": "VPN"},
    {"id": "max_api", "name": "MAX Messenger (api2.oneme.ru:443)", "tcp": ("api2.oneme.ru", 443), "route": "Direct"},
    {"id": "youtube", "name": "YouTube (youtube.com)", "url": "https://www.youtube.com", "route": "VPN"},
    {"id": "openai", "name": "OpenAI (api.openai.com)", "url": "https://api.openai.com", "route": "VPN"},
    {"id": "discord", "name": "Discord (discord.com)", "url": "https://discord.com", "route": "VPN"},
]


class ServiceMonitor:
    """Runs periodic availability checks and sends Telegram alerts on failures."""

    def __init__(self, engine: RouterEngine, tg_token: str | None, tg_chat_id: str | None) -> None:
        self.engine = engine
        self.tg_token = tg_token
        self.tg_chat_id = tg_chat_id
        self.results: list[dict] = []
        self.direct_ip: str = "—"
        self.tunnel_ip: str = "—"
        self.last_check: str | None = None
        self._fail_streaks: dict[str, int] = {}
        self._alerted: set[str] = set()
        self._tunnel_was_down: bool = False

    async def send_tg_alert(self, text: str) -> bool:
        if not self.tg_token or not self.tg_chat_id:
            return False
        url = f"https://api.telegram.org/bot{self.tg_token}/sendMessage"
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as session:
                async with session.post(
                    url,
                    json={"chat_id": self.tg_chat_id, "text": text, "parse_mode": "HTML"},
                ) as resp:
                    return resp.status == 200
        except Exception as exc:
            logger.warning("Failed to send TG alert: %s", exc)
            return False

    def _curl_ip(self, iface: str | None = None) -> str:
        cmd = ["curl", "-4", "-sS", "--max-time", "8", "https://api.ipify.org"]
        if iface:
            cmd.extend(["--interface", iface])
        try:
            res = subprocess.run(cmd, text=True, capture_output=True, check=False)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except Exception:
            pass
        return "недоступен"

    async def _check_http(self, session: aiohttp.ClientSession, url: str) -> tuple[bool, int, str]:
        t0 = time.monotonic()
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10), allow_redirects=False) as resp:
                ms = int((time.monotonic() - t0) * 1000)
                return True, ms, f"HTTP {resp.status}"
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            return False, ms, str(exc)[:60]

    async def _check_tcp(self, host: str, port: int) -> tuple[bool, int, str]:
        t0 = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=8.0)
            writer.close()
            await writer.wait_closed()
            ms = int((time.monotonic() - t0) * 1000)
            return True, ms, "TCP OK"
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            return False, ms, str(exc)[:60]

    async def run_checks(self) -> None:
        loop = asyncio.get_running_loop()
        self.direct_ip = await loop.run_in_executor(None, self._curl_ip, "ens18")
        self.tunnel_ip = (
            await loop.run_in_executor(None, self._curl_ip, IFACE)
            if self.engine.is_running
            else "туннель выкл"
        )

        # Check tunnel health
        awg_stats = self.engine.get_awg_stats()
        if not awg_stats.get("up"):
            if not self._tunnel_was_down:
                self._tunnel_was_down = True
                await self.send_tg_alert("🔴 <b>AWG-Router:</b> туннель <code>awg0</code> не запущен или упал!")
        else:
            if self._tunnel_was_down:
                self._tunnel_was_down = False
                await self.send_tg_alert(f"🟢 <b>AWG-Router:</b> туннель <code>awg0</code> восстановлен (IP: <code>{html.escape(self.tunnel_ip)}</code>).")

        new_results: list[dict] = []
        async with aiohttp.ClientSession() as session:
            for item in TEST_TARGETS:
                if "url" in item:
                    ok, ms, detail = await self._check_http(session, item["url"])
                else:
                    host, port = item["tcp"]
                    ok, ms, detail = await self._check_tcp(host, port)

                tid = item["id"]
                if ok:
                    if tid in self._alerted:
                        self._alerted.discard(tid)
                        await self.send_tg_alert(f"🟢 <b>Восстановлен доступ:</b> {html.escape(item['name'])} ({ms} мс)")
                    self._fail_streaks[tid] = 0
                else:
                    self._fail_streaks[tid] = self._fail_streaks.get(tid, 0) + 1
                    if self._fail_streaks[tid] == 2 and tid not in self._alerted:
                        self._alerted.add(tid)
                        await self.send_tg_alert(
                            f"🔴 <b>Сбой сервиса:</b> {html.escape(item['name'])}\n"
                            f"Ошибка: <code>{html.escape(detail)}</code>"
                        )

                new_results.append(
                    {
                        "id": tid,
                        "name": item["name"],
                        "route": item["route"],
                        "ok": ok,
                        "ms": ms,
                        "detail": detail,
                    }
                )

        self.results = new_results
        self.last_check = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
