import base64
import ipaddress
import json
import re
import socket
import zlib
from dataclasses import dataclass


@dataclass
class ParsedTunnelConfig:
    address_v4: str
    mtu: int
    endpoint_host: str
    endpoint_ip: str
    endpoint_port: int
    setconf_text: str
    raw_conf_text: str


def decode_vpn_uri(uri: str) -> str:
    """Decode AmneziaVPN vpn:// URI into a standard INI .conf string."""
    s = uri.strip()
    if not s.startswith("vpn://"):
        return s
    payload = s[6:]
    payload += "=" * (-len(payload) % 4)
    raw = base64.urlsafe_b64decode(payload)
    obj = json.loads(zlib.decompress(raw[4:]).decode("utf-8"))
    for cont in obj.get("containers", []):
        for val in cont.values():
            if isinstance(val, dict) and "last_config" in val:
                lc_raw = val.get("last_config")
                if lc_raw:
                    lc = json.loads(lc_raw) if isinstance(lc_raw, str) else lc_raw
                    if isinstance(lc, dict) and lc.get("config"):
                        return lc["config"]
    raise ValueError("Не удалось извлечь конфиг из vpn:// ссылки")


def parse_awg_config(raw_input: str) -> ParsedTunnelConfig:
    """Parse vpn:// URI or INI .conf into ip-level params + awg setconf text."""
    conf_text = decode_vpn_uri(raw_input)

    address_v4 = ""
    mtu = 1376
    endpoint_host = ""
    endpoint_port = 51820

    # Keys valid for `awg setconf` (strip Address, DNS, MTU, Table, PreUp, PostUp, etc.)
    strip_keys = {"address", "dns", "mtu", "table", "preup", "postup", "predown", "postdown", "saveconfig"}
    setconf_lines: list[str] = []

    for line in conf_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("["):
            setconf_lines.append(stripped)
            continue
        if "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        k_clean = k.strip()
        k_lower = k_clean.lower()
        v_clean = v.strip()

        if k_lower == "address":
            for part in v_clean.split(","):
                part = part.strip()
                try:
                    iface = ipaddress.ip_interface(part)
                    if iface.version == 4:
                        address_v4 = str(iface)
                        break
                except ValueError:
                    pass
        elif k_lower == "mtu":
            try:
                mtu = int(v_clean)
            except ValueError:
                pass
        elif k_lower == "endpoint":
            m = re.match(r"^\[?([^\]]+)\]?:(\d+)$", v_clean)
            if m:
                endpoint_host = m.group(1)
                endpoint_port = int(m.group(2))

        if k_lower not in strip_keys:
            setconf_lines.append(f"{k_clean} = {v_clean}")

    if not address_v4:
        raise ValueError("В конфиге не найден IPv4 Address")
    if not endpoint_host:
        raise ValueError("В конфиге не найден Endpoint")

    try:
        ipaddress.ip_address(endpoint_host)
        endpoint_ip = endpoint_host
    except ValueError:
        endpoint_ip = socket.gethostbyname(endpoint_host)

    return ParsedTunnelConfig(
        address_v4=address_v4,
        mtu=mtu,
        endpoint_host=endpoint_host,
        endpoint_ip=endpoint_ip,
        endpoint_port=endpoint_port,
        setconf_text="\n".join(setconf_lines) + "\n",
        raw_conf_text=conf_text,
    )
