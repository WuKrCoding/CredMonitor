"""Normalize saved configuration and pin outbound connections to approved IPs."""

import ipaddress
import os
import re
import socket
from urllib.parse import urlsplit

import dns.resolver
import socks

PROTOCOLS = {"socks5": socks.SOCKS5, "socks4": socks.SOCKS4, "http": socks.HTTP}
TIMEOUT = 8


def port_number(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("端口必须是 1 到 65535 的整数")
    return value


def host_name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 254:
        raise ValueError("请填写有效的域名或 IP")
    name = value.strip().removesuffix(".")
    if "%" in name:
        raise ValueError("不支持带区域标识的地址")
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        pass
    try:
        name = name.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("域名编码错误") from exc
    if len(name) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in name.split(".")
    ):
        raise ValueError("域名格式错误")
    return name


def parse_proxy(value):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("代理格式错误")
    value = value.strip()
    if not value:
        return None
    if any(c.isspace() for c in value) or any(c in value for c in "?#@"):
        raise ValueError("代理仅支持协议、地址和端口")
    try:
        parsed = urlsplit(value if "://" in value else "socks5://" + value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("代理地址或端口无效") from exc
    if parsed.scheme not in PROTOCOLS:
        raise ValueError("仅支持 socks5、socks4 和 http 代理，目标由本机解析")
    if parsed.path not in ("", "/") or parsed.netloc.endswith(":"):
        raise ValueError("代理地址或端口无效")
    host = host_name(parsed.hostname)
    if ":" in host:
        raise ValueError("代理服务器需使用 IPv4")
    default = 8080 if parsed.scheme == "http" else 1080
    return parsed.scheme, host, port_number(default if port is None else port)


def _networks(config):
    return tuple(
        ipaddress.ip_network(v.strip()) for v in config.split(",") if v.strip()
    )


# Preserve access to intranet services. A configured list replaces the defaults.
LAN = _networks("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7")
TARGETS = _networks(os.getenv("ALLOWED_NETWORKS", ""))
PROXIES = _networks(os.getenv("PROXY_NETWORKS", ""))
PORTS = {
    port_number(v.strip())
    for v in os.getenv("ALLOWED_PORTS", "").split(",")
    if v.strip()
}


def approved(ip, proxy=False):
    address = ipaddress.ip_address(ip)
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    networks = PROXIES if proxy else TARGETS
    if address.is_multicast or address.is_unspecified:
        return False
    if networks:
        return any(address in net for net in networks)
    if proxy and address.is_loopback:
        return True
    return address.is_global or any(address in net for net in LAN)


def _check_literal(host, proxy=False):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return
    if not approved(host, proxy):
        raise ValueError("地址不在允许的网络范围内")


def normalize(data):
    if not isinstance(data, dict):
        raise ValueError("请提交 JSON 对象")
    domain = host_name(data.get("domain_name"))
    kind = data.get("target_type", "dns")
    value = data.get("target_value")
    if kind not in ("dns", "ip", "cname"):
        raise ValueError("解析方式必须为 dns、ip 或 cname")
    if kind == "ip":
        try:
            value = str(ipaddress.ip_address(host_name(value)))
        except ValueError as exc:
            raise ValueError("请填写有效的目标 IP") from exc
    elif kind == "cname" and value not in (None, ""):
        value = host_name(value)
    else:
        value = None
    _check_literal(value or domain)
    port = port_number(data.get("port", 443))
    if PORTS and port not in PORTS:
        raise ValueError("目标端口不在允许范围内")
    proxy = parse_proxy(data.get("proxy"))
    if proxy:
        scheme, host, proxy_port = proxy
        _check_literal(host, True)
        proxy = f"{scheme}://{host}:{proxy_port}"
    return dict(
        domain_name=domain, target_type=kind, target_value=value, port=port, proxy=proxy
    )


def addresses(host, *, proxy=False, ipv4=False):
    family = socket.AF_INET if ipv4 else socket.AF_UNSPEC
    entries = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    ips = list(dict.fromkeys(entry[4][0] for entry in entries))
    if not ips or not all(approved(ip, proxy) for ip in ips):
        raise ValueError("解析结果不在允许的网络范围内")
    return ips


def endpoints(config):
    host = config["target_value"] or config["domain_name"]
    if config["target_type"] == "cname" and not config["target_value"]:
        answer = dns.resolver.resolve(host, "CNAME", lifetime=TIMEOUT)
        host = host_name(str(answer[0].target))
    proxy = parse_proxy(config["proxy"])
    if proxy:
        scheme, name, port = proxy
        proxy = (PROTOCOLS[scheme], addresses(name, proxy=True, ipv4=True)[0], port)
    return addresses(host, ipv4=bool(proxy)), proxy


def connect(ip, port, proxy, timeout):
    if not proxy:
        return socket.create_connection((ip, port), timeout=timeout)
    sock = socks.socksocket()
    try:
        sock.set_proxy(*proxy, rdns=False)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        return sock
    except Exception:
        sock.close()
        raise
