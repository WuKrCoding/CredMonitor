"""Collect certificate metadata independently of TLS identity and trust status."""

import ipaddress
import logging
import os
import ssl
import time
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from service_identity import CertificateError, VerificationError
from service_identity.cryptography import (
    verify_certificate_hostname,
    verify_certificate_ip_address,
)

import targets


def client_context():
    context = ssl.create_default_context()
    if bundle := os.getenv("CA_BUNDLE"):
        context.load_verify_locations(cafile=bundle)
    # OpenSSL validates the chain. Check the leaf SAN separately even for invalid chains.
    context.check_hostname = False
    return context


def matches(cert, name):
    try:
        ipaddress.ip_address(name)
    except ValueError:
        verify = verify_certificate_hostname
    else:
        verify = verify_certificate_ip_address
    try:
        verify(cert, name)
        return True
    except (VerificationError, CertificateError, ValueError):
        return False


def read_peer(config, ip, proxy, deadline, context):
    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    with targets.connect(ip, config["port"], proxy, remaining()) as raw:
        raw.settimeout(remaining())
        with context.wrap_socket(raw, server_hostname=config["domain_name"]) as tls:
            return x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))


def describe(cert, domain, trust_error=None):
    now = datetime.now(timezone.utc)
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    remaining = end - now
    if now < start:
        dates = "invalid"
    elif now >= end:
        dates = "expired"
    elif remaining.days < 30:
        dates = "warning"
    else:
        dates = "valid"
    hostname_valid = matches(cert, domain)
    status = dates
    if dates in ("warning", "valid") and (trust_error or not hostname_valid):
        status = "untrusted"
    fraction = remaining / (end - start) if end > start else 0
    result = dict(
        success=True,
        status=status,
        date_status=dates,
        hostname_valid=hostname_valid,
        chain_valid=trust_error is None,
        verification_error=trust_error,
        start_date=start,
        expiry_date=end,
        days_remaining=max(0, remaining.days),
        percentage=round(100 * min(1, max(0, fraction)), 2),
    )
    fields = {
        "cn": NameOID.COMMON_NAME,
        "o": NameOID.ORGANIZATION_NAME,
        "ou": NameOID.ORGANIZATIONAL_UNIT_NAME,
    }
    for prefix, name in (("subject", cert.subject), ("issuer", cert.issuer)):
        for key, oid in fields.items():
            attrs = name.get_attributes_for_oid(oid)
            result[f"{prefix}_{key}"] = attrs[0].value if attrs else None
    return result


def check_cert_expiry(
    domain, target_type="dns", target_value=None, port=443, proxy=None
):
    try:
        config = targets.normalize(
            dict(
                domain_name=domain,
                target_type=target_type,
                target_value=target_value,
                port=port,
                proxy=proxy,
            )
        )
        ips, tunnel = targets.endpoints(config)
        context = client_context()
        deadline = time.monotonic() + targets.TIMEOUT
        for ip in ips:
            try:
                cert = read_peer(config, ip, tunnel, deadline, context)
            except ssl.SSLCertVerificationError as exc:
                # Only collect the leaf from the same endpoint. Never trust this fallback.
                metadata = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                metadata.check_hostname = False
                metadata.verify_mode = ssl.CERT_NONE
                cert = read_peer(config, ip, tunnel, deadline, metadata)
                return describe(
                    cert, config["domain_name"], exc.verify_message or "证书验证失败"
                )
            except OSError:
                if ip == ips[-1]:
                    raise
                continue
            return describe(cert, config["domain_name"])
    except TimeoutError:
        error = "连接或 TLS 握手超时"
    except ValueError as exc:
        error = str(exc)
    except Exception:
        logging.getLogger(__name__).warning("证书检查失败 %s", domain, exc_info=True)
        error = "无法解析目标、连接代理或完成 TLS 握手"
    return {"success": False, "status": "error", "error": error}
