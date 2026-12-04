import asyncio
import logging
import subprocess
from pathlib import Path

from .config_parser import ParsedTunnelConfig

logger = logging.getLogger(__name__)

IFACE = "awg0"
ROUTE_TABLE = "100"
FWMARK = "0x100"
NFT_TABLE = "awg_split"


class RouterEngine:
    """Manages amneziawg-go interface, policy routing (table 100), and nftables split-tunneling."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.setconf_path = data_dir / "awg0.setconf"
        self._running = False
        self._last_error: str | None = None
        self._endpoint_ip: str | None = None

    @property
    def is_running(self) -> bool:
        return self._running and self._iface_exists()

    @property
    def last_error(self) -> str | None:
        return self._last_error

    def _run(self, cmd: list[str], check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd,
            input=input_text,
            text=True,
            capture_output=True,
            check=check,
        )

    def _iface_exists(self) -> bool:
        res = self._run(["ip", "link", "show", IFACE], check=False)
        return res.returncode == 0

    async def start(self, cfg: ParsedTunnelConfig) -> None:
        await self.stop()
        self._last_error = None
        self._endpoint_ip = cfg.endpoint_ip
        self.setconf_path.write_text(cfg.setconf_text, encoding="utf-8")

        try:
            # 1. Start userspace amneziawg-go daemon (backgrounds itself)
            self._run(["amneziawg-go", IFACE])
            for _ in range(20):
                if self._iface_exists():
                    break
                await asyncio.sleep(0.1)
            if not self._iface_exists():
                raise RuntimeError("Интерфейс awg0 не появился после запуска amneziawg-go")

            # 2. Apply AWG2 configuration
            self._run(["awg", "setconf", IFACE, str(self.setconf_path)])

            # 3. Assign IP, MTU, and bring interface up
            self._run(["ip", "-4", "address", "add", cfg.address_v4, "dev", IFACE])
            self._run(["ip", "link", "set", "mtu", str(cfg.mtu), "up", "dev", IFACE])
            self._run(["sysctl", "-w", f"net.ipv4.conf.{IFACE}.rp_filter=0"], check=False)

            # 4. Policy routing: fwmark 0x100 -> table 100 -> dev awg0
            self._run(["ip", "route", "replace", "default", "dev", IFACE, "table", ROUTE_TABLE])
            self._run(["ip", "rule", "del", "fwmark", FWMARK, "lookup", ROUTE_TABLE], check=False)
            self._run(["ip", "rule", "add", "fwmark", FWMARK, "lookup", ROUTE_TABLE, "priority", "100"])

            # 5. NAT masquerade for traffic leaving awg0 (host + Docker containers)
            self._run(["iptables", "-t", "nat", "-D", "POSTROUTING", "-o", IFACE, "-j", "MASQUERADE"], check=False)
            self._run(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", IFACE, "-j", "MASQUERADE"])

            # 6. Ensure nftables table & chains exist
            self.ensure_nft_skeleton()
            self._running = True
            logger.info("AWG tunnel %s started (endpoint %s:%s)", IFACE, cfg.endpoint_host, cfg.endpoint_port)
        except Exception as exc:
            self._last_error = str(exc)
            logger.exception("Failed to start AWG tunnel: %s", exc)
            await self.stop()
            raise

    async def stop(self) -> None:
        self._running = False
        self._run(["nft", "delete", "table", "inet", NFT_TABLE], check=False)
        self._run(["iptables", "-t", "nat", "-D", "POSTROUTING", "-o", IFACE, "-j", "MASQUERADE"], check=False)
        self._run(["ip", "rule", "del", "fwmark", FWMARK, "lookup", ROUTE_TABLE], check=False)
        self._run(["ip", "route", "flush", "table", ROUTE_TABLE], check=False)
        self._run(["ip", "link", "delete", IFACE], check=False)
        self._run(["pkill", "-f", f"amneziawg-go {IFACE}"], check=False)
        logger.info("AWG tunnel %s stopped", IFACE)

    def ensure_nft_skeleton(self) -> None:
        """Create nftables table cleanly without duplicating rules."""
        # Check if table already exists; if so, flush chains before re-adding rules
        exists = self._run(["nft", "list", "table", "inet", NFT_TABLE], check=False).returncode == 0
        flush_block = ""
        if exists:
            flush_block = f"""
flush chain inet {NFT_TABLE} prerouting
flush chain inet {NFT_TABLE} output
"""
        script = f"""
table inet {NFT_TABLE} {{
    set direct_cidrs {{
        type ipv4_addr
        flags interval
    }}
    set vpn_cidrs {{
        type ipv4_addr
        flags interval
        auto-merge
    }}
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
    }}
    chain output {{
        type route hook output priority mangle; policy accept;
    }}
}}
{flush_block}
add rule inet {NFT_TABLE} prerouting iifname {{ "lo", "{IFACE}" }} return
add rule inet {NFT_TABLE} prerouting ip daddr @direct_cidrs return
add rule inet {NFT_TABLE} prerouting ip daddr @vpn_cidrs meta mark set {FWMARK}

add rule inet {NFT_TABLE} output oifname {{ "lo", "{IFACE}" }} return
add rule inet {NFT_TABLE} output tcp sport 2222 return
add rule inet {NFT_TABLE} output tcp sport 8010 return
add rule inet {NFT_TABLE} output ip daddr @direct_cidrs return
add rule inet {NFT_TABLE} output ip daddr @vpn_cidrs meta mark set {FWMARK}
"""
        self._run(["nft", "-f", "-"], input_text=script)

    def apply_sets(self, direct_cidrs: set[str], vpn_cidrs: set[str]) -> None:
        """Atomically replace direct_cidrs and vpn_cidrs sets in nftables."""
        self.ensure_nft_skeleton()

        # Always keep RFC1918 + loopback + tunnel endpoint in direct_cidrs
        safe_direct = {
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        }
        if self._endpoint_ip:
            safe_direct.add(f"{self._endpoint_ip}/32")
        safe_direct.update(direct_cidrs)

        lines = [
            f"flush set inet {NFT_TABLE} direct_cidrs",
            f"flush set inet {NFT_TABLE} vpn_cidrs",
        ]
        if safe_direct:
            joined = ", ".join(sorted(safe_direct))
            lines.append(f"add element inet {NFT_TABLE} direct_cidrs {{ {joined} }}")

        # Batch vpn_cidrs in chunks of 1000 to avoid huge single-line commands
        vpn_list = sorted(vpn_cidrs)
        for i in range(0, len(vpn_list), 1000):
            chunk = ", ".join(vpn_list[i : i + 1000])
            lines.append(f"add element inet {NFT_TABLE} vpn_cidrs {{ {chunk} }}")

        self._run(["nft", "-f", "-"], input_text="\n".join(lines) + "\n")
        logger.info("Applied nftables sets: %d direct, %d vpn CIDRs", len(safe_direct), len(vpn_list))

    def get_awg_stats(self) -> dict:
        if not self._iface_exists():
            return {"up": False}
        res = self._run(["awg", "show", IFACE, "dump"], check=False)
        if res.returncode != 0:
            return {"up": True, "handshake_ts": 0, "rx_bytes": 0, "tx_bytes": 0, "endpoint": ""}
        lines = [ln for ln in res.stdout.strip().splitlines() if ln]
        if len(lines) < 2:
            return {"up": True, "handshake_ts": 0, "rx_bytes": 0, "tx_bytes": 0, "endpoint": ""}
        # Peer line format: pubkey \t psk \t endpoint \t allowed_ips \t latest_handshake \t rx \t tx \t keepalive
        parts = lines[1].split("\t")
        return {
            "up": True,
            "endpoint": parts[2] if len(parts) > 2 else "",
            "handshake_ts": int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 0,
            "rx_bytes": int(parts[5]) if len(parts) > 5 and parts[5].isdigit() else 0,
            "tx_bytes": int(parts[6]) if len(parts) > 6 and parts[6].isdigit() else 0,
        }
