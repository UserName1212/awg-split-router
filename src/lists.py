import asyncio
import ipaddress
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import aiohttp

logger = logging.getLogger(__name__)

# Public community & official lists (GitHub / Telegram)
PRESET_SOURCES: dict[str, dict] = {
    "telegram": {
        "name": "Telegram (Bot API + MTProto)",
        "cidr_urls": [
            "https://core.telegram.org/resources/cidr.txt",
        ],
        "static_cidrs": [
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.20.0/22",
            "91.108.56.0/22",
            "149.154.160.0/20",
            "185.76.151.0/24",
        ],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/telegram.lst",
        ],
        "static_domains": [
            "api.telegram.org",
            "web.telegram.org",
            "t.me",
            "core.telegram.org",
            "desktop.telegram.org",
        ],
        "default_enabled": True,
    },
    "youtube": {
        "name": "YouTube & YouTube Music",
        "cidr_urls": [],
        "goog_json_urls": [
            "https://www.gstatic.com/ipranges/goog.json",
        ],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst",
        ],
        "static_domains": [
            "youtube.com",
            "www.youtube.com",
            "music.youtube.com",
            "youtu.be",
            "googlevideo.com",
            "redirector.googlevideo.com",
            "manifest.googlevideo.com",
            "youtubei.googleapis.com",
            "ytimg.com",
            "s.ytimg.com",
            "i.ytimg.com",
            "ggpht.com",
            "yt3.ggpht.com",
            "lh3.googleusercontent.com",
        ],
        "default_enabled": True,
    },
    "discord": {
        "name": "Discord",
        "cidr_urls": [
            "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/discord_ips.lst",
        ],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/discord.lst",
        ],
        "static_domains": [
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discord.media",
            "cdn.discordapp.com",
        ],
        "default_enabled": True,
    },
    "openai": {
        "name": "OpenAI / ChatGPT / Gemini",
        "cidr_urls": [],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Categories/geoblock.lst",
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/google_ai.lst",
        ],
        "static_domains": [
            "api.openai.com",
            "chatgpt.com",
            "openai.com",
            "generativelanguage.googleapis.com",
            "gemini.google.com",
        ],
        "default_enabled": True,
    },
    "meta": {
        "name": "Meta (Instagram / Facebook)",
        "cidr_urls": [],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/meta.lst",
        ],
        "static_domains": [
            "instagram.com",
            "www.instagram.com",
            "facebook.com",
            "fbcdn.net",
            "cdninstagram.com",
        ],
        "default_enabled": True,
    },
    "twitter": {
        "name": "X (Twitter)",
        "cidr_urls": [],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/twitter.lst",
        ],
        "static_domains": ["x.com", "twitter.com", "t.co", "twimg.com"],
        "default_enabled": True,
    },
    "tiktok": {
        "name": "TikTok",
        "cidr_urls": [],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/tiktok.lst",
        ],
        "static_domains": ["tiktok.com", "www.tiktok.com", "tiktokcdn.com", "musical.ly"],
        "default_enabled": False,
    },
    "spotify": {
        "name": "Spotify / SoundCloud",
        "cidr_urls": [],
        "domain_urls": [],
        "static_domains": ["spotify.com", "open.spotify.com", "scdn.co", "soundcloud.com"],
        "default_enabled": False,
    },
    "github_docker": {
        "name": "GitHub / Docker Hub / HuggingFace",
        "cidr_urls": [],
        "domain_urls": [],
        "static_domains": [
            "github.com",
            "raw.githubusercontent.com",
            "hub.docker.com",
            "registry-1.docker.io",
            "huggingface.co",
        ],
        "default_enabled": False,
    },
    "russia_blocked": {
        "name": "Общий список заблокированных (itdoginfo + Re-filter)",
        "cidr_urls": [
            "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/ipsum.lst",
        ],
        "domain_urls": [
            "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst",
        ],
        "static_domains": [],
        "default_enabled": True,
    },
}

# Always routed DIRECTLY (never through foreign tunnel)
DEFAULT_DIRECT_DOMAINS = [
    "api2.oneme.ru",
    "v2.oneme.ru",
    "oneme.ru",
    "max.ru",
    "dev.max.ru",
    "business.max.ru",
    "yandex.ru",
    "ya.ru",
    "vk.com",
    "gosuslugi.ru",
    "mail.ru",
]


class ListManager:
    """Fetches GitHub routing lists, manages custom services, resolves domains, and updates nftables sets."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.state_path = data_dir / "lists_state.json"
        self.enabled_presets: dict[str, bool] = {
            k: v["default_enabled"] for k, v in PRESET_SOURCES.items()
        }
        self.custom_services: list[dict] = []  # [{"id": str, "name": str, "enabled": bool, "entries": [str]}]
        self.custom_vpn_entries: list[str] = []
        self.custom_direct_entries: list[str] = list(DEFAULT_DIRECT_DOMAINS)
        self.last_refresh: str | None = None
        self.last_stats: dict = {"vpn_cidrs": 0, "direct_cidrs": 0, "domains_resolved": 0}
        self.last_error: str | None = None
        self.active_vpn_cidrs: set[str] = set()
        self.active_direct_cidrs: set[str] = set()
        self._base_vpn_cidrs: set[str] = set()
        self._base_direct_cidrs: set[str] = set()
        self._rolling_vpn_ips: set[str] = set()
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data.get("enabled_presets"), dict):
                for k in self.enabled_presets:
                    if k in data["enabled_presets"]:
                        self.enabled_presets[k] = bool(data["enabled_presets"][k])
            if isinstance(data.get("custom_services"), list):
                self.custom_services = data["custom_services"]
            if isinstance(data.get("custom_vpn_entries"), list):
                self.custom_vpn_entries = data["custom_vpn_entries"]
            if isinstance(data.get("custom_direct_entries"), list):
                self.custom_direct_entries = data["custom_direct_entries"]
            self.last_refresh = data.get("last_refresh")
            if isinstance(data.get("last_stats"), dict):
                self.last_stats = data["last_stats"]
        except Exception as exc:
            logger.warning("Failed to load lists state: %s", exc)

    def save_state(self) -> None:
        payload = {
            "enabled_presets": self.enabled_presets,
            "custom_services": self.custom_services,
            "custom_vpn_entries": self.custom_vpn_entries,
            "custom_direct_entries": self.custom_direct_entries,
            "last_refresh": self.last_refresh,
            "last_stats": self.last_stats,
        }
        self.state_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def export_json(self) -> str:
        return json.dumps(
            {
                "enabled_presets": self.enabled_presets,
                "custom_services": self.custom_services,
                "custom_vpn_entries": self.custom_vpn_entries,
                "custom_direct_entries": self.custom_direct_entries,
            },
            ensure_ascii=False,
            indent=2,
        )

    def import_json(self, raw_json: str) -> None:
        data = json.loads(raw_json)
        if isinstance(data.get("enabled_presets"), dict):
            for k in self.enabled_presets:
                if k in data["enabled_presets"]:
                    self.enabled_presets[k] = bool(data["enabled_presets"][k])
        if isinstance(data.get("custom_services"), list):
            self.custom_services = data["custom_services"]
        if isinstance(data.get("custom_vpn_entries"), list):
            self.custom_vpn_entries = [str(x).strip() for x in data["custom_vpn_entries"] if str(x).strip()]
        if isinstance(data.get("custom_direct_entries"), list):
            self.custom_direct_entries = [str(x).strip() for x in data["custom_direct_entries"] if str(x).strip()]
        self.save_state()

    async def _fetch_lines(self, session: aiohttp.ClientSession, url: str) -> list[str]:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=20)) as resp:
                if resp.status != 200:
                    logger.warning("List fetch %s returned HTTP %s", url, resp.status)
                    return []
                text = await resp.text()
                lines = []
                for ln in text.splitlines():
                    ln = ln.strip()
                    if not ln or ln.startswith("#") or ln.startswith(";"):
                        continue
                    lines.append(ln)
                return lines
        except Exception as exc:
            logger.warning("Failed to fetch list %s: %s", url, exc)
            return []

    async def _resolve_domains(self, domains: list[str], limit: int = 1200) -> set[str]:
        """Resolve domain names to IPv4 /32 CIDRs using async executor."""
        loop = asyncio.get_running_loop()
        sem = asyncio.Semaphore(40)
        ips: set[str] = set()

        async def _res_one(dom: str) -> None:
            async with sem:
                try:
                    infos = await asyncio.wait_for(
                        loop.getaddrinfo(dom, None, family=2),  # AF_INET
                        timeout=3.0,
                    )
                    for info in infos:
                        ip = info[4][0]
                        if ipaddress.ip_address(ip).version == 4:
                            ips.add(f"{ip}/32")
                except Exception:
                    pass

        unique_domains = list(dict.fromkeys(d.lstrip("*.") for d in domains if d))[:limit]
        await asyncio.gather(*(_res_one(d) for d in unique_domains))
        return ips

    def _split_cidrs_and_domains(self, entries: list[str]) -> tuple[set[str], list[str]]:
        cidrs: set[str] = set()
        domains: list[str] = []
        for item in entries:
            item = item.strip()
            if not item or item.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(item, strict=False)
                if net.version == 4:
                    cidrs.add(str(net))
                continue
            except ValueError:
                pass
            domains.append(item)
        return cidrs, domains

    async def build_sets(self) -> tuple[set[str], set[str]]:
        """Fetch enabled GitHub lists, resolve domains, and return (direct_cidrs, vpn_cidrs)."""
        self.last_error = None
        all_vpn_entries = list(self.custom_vpn_entries)
        for svc in self.custom_services:
            if svc.get("enabled"):
                all_vpn_entries.extend(svc.get("entries", []))

        vpn_cidrs, vpn_domains = self._split_cidrs_and_domains(all_vpn_entries)
        direct_cidrs, direct_domains = self._split_cidrs_and_domains(self.custom_direct_entries)

        async with aiohttp.ClientSession() as session:
            for key, preset in PRESET_SOURCES.items():
                if not self.enabled_presets.get(key):
                    continue
                for c in preset.get("static_cidrs", []):
                    vpn_cidrs.add(c)
                for url in preset["cidr_urls"]:
                    lines = await self._fetch_lines(session, url)
                    c, _ = self._split_cidrs_and_domains(lines)
                    vpn_cidrs.update(c)
                for url in preset.get("goog_json_urls", []):
                    try:
                        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                            if resp.status == 200:
                                data = await resp.json(content_type=None)
                                for pref in data.get("prefixes", []):
                                    if "ipv4Prefix" in pref:
                                        vpn_cidrs.add(pref["ipv4Prefix"])
                    except Exception as exc:
                        logger.warning("Failed to fetch goog_json %s: %s", url, exc)
                for url in preset["domain_urls"]:
                    lines = await self._fetch_lines(session, url)
                    c, d = self._split_cidrs_and_domains(lines)
                    vpn_cidrs.update(c)
                    vpn_domains.extend(d)
                vpn_domains.extend(preset.get("static_domains", []))

        self._base_vpn_cidrs = set(vpn_cidrs)
        self._base_direct_cidrs = set(direct_cidrs)

        resolved_vpn = await self._resolve_domains(vpn_domains, limit=1400)
        resolved_direct = await self._resolve_domains(direct_domains, limit=300)

        self._rolling_vpn_ips.update(resolved_vpn)
        # Cap rolling IP cache to 15000 entries to prevent unbounded growth
        if len(self._rolling_vpn_ips) > 15000:
            self._rolling_vpn_ips = set(list(self._rolling_vpn_ips)[-15000:])

        vpn_cidrs.update(self._rolling_vpn_ips)
        direct_cidrs.update(resolved_direct)
        # Ensure direct IPs are never overwritten by vpn_cidrs
        vpn_cidrs -= direct_cidrs

        self.active_vpn_cidrs = vpn_cidrs
        self.active_direct_cidrs = direct_cidrs
        self.last_refresh = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self.last_stats = {
            "vpn_cidrs": len(vpn_cidrs),
            "direct_cidrs": len(direct_cidrs),
            "domains_resolved": len(resolved_vpn) + len(resolved_direct),
        }
        self.save_state()
        return direct_cidrs, vpn_cidrs

    async def refresh_fast_domains(self) -> tuple[set[str], set[str]] | None:
        """Quickly re-resolve static & custom domains (for CDN/GeoDNS IP rotation) and merge."""
        if not self._base_vpn_cidrs and not self.active_vpn_cidrs:
            return None
        fast_domains: list[str] = []
        for svc in self.custom_services:
            if svc.get("enabled"):
                _, d = self._split_cidrs_and_domains(svc.get("entries", []))
                fast_domains.extend(d)
        _, cd = self._split_cidrs_and_domains(self.custom_vpn_entries)
        fast_domains.extend(cd)
        for key, preset in PRESET_SOURCES.items():
            if self.enabled_presets.get(key):
                fast_domains.extend(preset.get("static_domains", []))

        if not fast_domains:
            return None
        new_ips = await self._resolve_domains(fast_domains, limit=400)
        before = len(self._rolling_vpn_ips)
        self._rolling_vpn_ips.update(new_ips)
        if len(self._rolling_vpn_ips) == before:
            return None

        vpn_cidrs = set(self._base_vpn_cidrs or self.active_vpn_cidrs) | self._rolling_vpn_ips
        direct_cidrs = set(self.active_direct_cidrs)
        vpn_cidrs -= direct_cidrs
        self.active_vpn_cidrs = vpn_cidrs
        self.last_stats["vpn_cidrs"] = len(vpn_cidrs)
        return direct_cidrs, vpn_cidrs

    async def check_route(self, target: str) -> dict:
        """Resolve a domain or IP and determine whether it routes via Direct or VPN."""
        target = target.strip()
        ips: list[str] = []
        try:
            ip = ipaddress.ip_address(target)
            if ip.version == 4:
                ips = [str(ip)]
        except ValueError:
            loop = asyncio.get_running_loop()
            try:
                infos = await asyncio.wait_for(loop.getaddrinfo(target, None, family=2), timeout=4.0)
                ips = list(dict.fromkeys(info[4][0] for info in infos))
            except Exception as exc:
                return {"target": target, "ips": [], "route": "UNKNOWN", "detail": f"DNS ошибка: {exc}"}

        if not ips:
            return {"target": target, "ips": [], "route": "UNKNOWN", "detail": "IPv4 не найден"}

        direct_nets = [ipaddress.ip_network(c, strict=False) for c in self.active_direct_cidrs]
        vpn_nets = [ipaddress.ip_network(c, strict=False) for c in self.active_vpn_cidrs]

        first_ip = ipaddress.ip_address(ips[0])
        if first_ip.is_private or any(first_ip in n for n in direct_nets):
            route = "Direct (ens18)"
        elif any(first_ip in n for n in vpn_nets):
            route = "VPN (awg0)"
        else:
            route = "Direct (ens18, по умолчанию)"

        return {"target": target, "ips": ips, "route": route, "detail": ", ".join(ips[:4])}
